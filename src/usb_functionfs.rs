//! FunctionFS-based USB gadget for the head-unit (HU) side.
//!
//! Replaces the old `f_accessory` kernel module + external configfs
//! `default`/`accessory` gadgets (bound/unbound via [`crate::usb_gadget`],
//! now removed) + netlink uevent listener + `/dev/usb_accessory` char
//! device + `umtprd`. All of that is gone; the whole Android Open
//! Accessory (AOA) handshake and the bulk data pipes to the head unit are
//! now implemented here, in-process, on top of real FunctionFS
//! (`usb-gadget` crate, `Custom`/FFS function).
//!
//! Credit: the FunctionFS/AOA approach and the ep0 control-request
//! handling below are adapted from a work-in-progress rewrite of
//! AAWireless (`aawireless-rs`), whose author suggested this replacement
//! and gave permission to reuse the relevant bits ("you can get rid of
//! the umtprd and the f_accessory crap").
//!
//! ## Known limitation: `io-uring` feature
//! [`EndpointReceiver`]/[`EndpointSender`] from the `usb-gadget` crate are
//! backed by Linux AIO and driven through tokio's `AsyncFd` (feature
//! `tokio`). They are bound to whatever tokio runtime was active when
//! created. `tokio_main` (where gadget setup happens) always runs on the
//! normal multi-threaded tokio runtime, so that part is fine either way.
//! But `io_loop` (the actual HU/MD data-forwarding loop) runs on a
//! *separate* `tokio_uring` runtime when the `io-uring` feature is
//! active, and polling an `AsyncFd` registered against a different
//! runtime from there is not sound. Bridging the two (e.g. via a
//! socketpair + a forwarding task living in the tokio_main runtime) is
//! possible but needs on-target testing/benchmarking before it's worth
//! shipping, so for now: **the real HU-via-USB-gadget path only works in
//! builds without the `io-uring` feature.** `main.rs` checks this at
//! startup and refuses to run the USB-gadget path otherwise (DHU/TCP
//! head-unit-emulator mode is unaffected either way).

use crate::device_info;
use crate::ffs_io::{IntoSinkWriter, IntoStreamReader};
use crate::mtp::mtp_server::MtpServer;
use anyhow::{anyhow, Context, Result};
use simplelog::*;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::io::{SinkWriter, StreamReader};
use tokio_util::sync::CancellationToken;
use usb_gadget::function::custom::{
    Custom, Endpoint, EndpointDirection, EndpointReceiver, EndpointSender, Event, Interface,
    OsExtCompat, TransferType,
};
use usb_gadget::function::msd::Msd;
use usb_gadget::{udcs, Class, Config, Gadget, Id, RegGadget, Strings, Udc};

// module name for logging engine (matches the style of the other modules)
const NAME: &str = "<i><bright-black> ffs: </>";

// Android Open Accessory (AOA) vendor control requests.
// See: https://source.android.com/devices/accessories/aoa
const USB_TYPE_MASK: u8 = 0x60;
const USB_TYPE_VENDOR: u8 = 0x40;
const AOA_GET_PROTOCOL: u8 = 51;
const AOA_SEND_STRING: u8 = 52;
const AOA_START: u8 = 53;
const AOA_SET_AUDIO_MODE: u8 = 58;

// Standard Google AOA accessory VID/PID (same ones the phone-side/nusb code
// in `usb_stream.rs`/`aoa.rs` already looks for).
const AOA_ACCESSORY_VID: u16 = 0x18d1;
const AOA_ACCESSORY_PID: u16 = 0x2d00;
// VID/PID used only while presenting as a generic MTP-class device in the
// "legacy" pre-switch stage, so head units that insist on seeing a
// default-then-accessory dance get one; a real (if minimal) MTP responder
// (`crate::mtp`) is served behind it — see `run_mtp_stage`.
const MTP_STAGE_VID: u16 = 0x18d1;
const MTP_STAGE_PID: u16 = 0x4ee1;

/// Default of `usb_gadget_accessory_start_wait_secs`: how long one MTP stage (legacy mode) waits
/// for the head unit's ACCESSORY_START.
pub const DEFAULT_ACCESSORY_START_WAIT_SECS: u64 = 6;
/// Default of `usb_gadget_enable_wait_secs`: how long to wait for the head unit to enable
/// (configure) the re-enumerated accessory gadget.
pub const DEFAULT_ENABLE_WAIT_SECS: u64 = 5;
/// Number of MTP stage attempts (legacy mode) before giving up on ACCESSORY_START.
const MTP_STAGE_MAX_TRIES: u32 = 2;
/// How long `io_loop` waits for the accessory gadget with the default waits: below the transfer
/// stall timeout (`timeout_secs`, default 10 s), above the usual ~2-3 s gadget switch.
const DEFAULT_ACCESSORY_READY_TIMEOUT_SECS: u64 = 8;

/// `usb_gadget_accessory_start_wait_secs`, set once at startup from the config.
/// Some head units ask the driver first ("Enable Android Auto?", e.g. Ford SYNC 3) and send
/// ACCESSORY_START only after the answer, which takes longer than the default.
pub static ACCESSORY_START_WAIT_SECS: AtomicU64 = AtomicU64::new(DEFAULT_ACCESSORY_START_WAIT_SECS);
/// `usb_gadget_enable_wait_secs`, set once at startup from the config.
pub static ENABLE_WAIT_SECS: AtomicU64 = AtomicU64::new(DEFAULT_ENABLE_WAIT_SECS);

fn accessory_start_wait_secs() -> u64 {
    ACCESSORY_START_WAIT_SECS
        .load(Ordering::Relaxed)
        .clamp(DEFAULT_ACCESSORY_START_WAIT_SECS, 600)
}

fn enable_wait_secs() -> u64 {
    ENABLE_WAIT_SECS
        .load(Ordering::Relaxed)
        .clamp(DEFAULT_ENABLE_WAIT_SECS, 300)
}

/// How long `io_loop` waits for the switch to the accessory gadget: 8 s with the default waits,
/// plus however much longer the configured waits can make the switch.
pub fn accessory_ready_timeout() -> Duration {
    let extra = (accessory_start_wait_secs() - DEFAULT_ACCESSORY_START_WAIT_SECS)
        * u64::from(MTP_STAGE_MAX_TRIES)
        + (enable_wait_secs() - DEFAULT_ENABLE_WAIT_SECS);
    Duration::from_secs(DEFAULT_ACCESSORY_READY_TIMEOUT_SECS + extra)
}

/// Signalled when the car asks to start the Android Auto accessory (AOA start request), or
/// when the gadget goes to accessory mode without one. io_loop waits for it before talking
/// to the phone (AppConfig::early_md_wait_for_car); main.rs drains it at each new attempt.
pub fn car_aoa_requested() -> &'static tokio::sync::Notify {
    static CAR_AOA_REQUESTED: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    CAR_AOA_REQUESTED.get_or_init(tokio::sync::Notify::new)
}

/// Whether longer than default gadget waits are configured.
pub fn long_accessory_waits() -> bool {
    accessory_ready_timeout() > Duration::from_secs(DEFAULT_ACCESSORY_READY_TIMEOUT_SECS)
}

/// Read/write halves of the active accessory session, handed off to
/// `proxy::io_loop` once the AOA handshake has completed (or been given
/// up on, see `require_accessory_start`).
pub struct AccessorySession {
    pub reader: FfsRead,
    pub writer: FfsWrite,
}

/// Slot used to hand an [`AccessorySession`] from the gadget-setup code
/// (running in `tokio_main`) over to `proxy::io_loop`, replacing the old
/// "open /dev/usb_accessory after being notified" dance. The
/// `usb_accessory_ready` `Notify` is still used for the actual
/// wake-up/timing; this is just the payload.
pub type SharedAccessorySession = Arc<Mutex<Option<AccessorySession>>>;

type BoxedByteStream =
    Pin<Box<dyn futures::Stream<Item = std::io::Result<bytes::BytesMut>> + Send>>;
type BoxedByteSink = Pin<Box<dyn for<'a> futures::Sink<&'a [u8], Error = std::io::Error> + Send>>;

/// Read half of the Android Accessory bulk pipe to the head unit. Thin
/// wrapper so the type is nameable/storable (`into_stream_reader()`
/// itself returns an unnameable `impl Stream`) — the actual data path
/// (`crate::ffs_io::IntoStreamReader`) is the same POC-proven code the
/// MTP responder uses, not a separate implementation.
pub struct FfsRead {
    inner: StreamReader<BoxedByteStream, bytes::BytesMut>,
}

impl FfsRead {
    fn new(receiver: EndpointReceiver) -> std::io::Result<Self> {
        let stream: BoxedByteStream = Box::pin(receiver.into_stream_reader()?.into_inner());
        Ok(Self {
            inner: StreamReader::new(stream),
        })
    }

    /// Reads at least one byte into `buf`, returning the number of bytes
    /// read. A genuine disconnect surfaces as an `Err` here (matches the
    /// old file-based `/dev/usb_accessory` EOF-on-error convention well
    /// enough for `io_loop`'s error handling; this backend just doesn't
    /// have a real `0`-length-read EOF signal to begin with).
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf).await
    }
}

/// Write half of the Android Accessory bulk pipe to the head unit. Same
/// "thin nameable wrapper around the POC-proven `ffs_io` code" idea as
/// [`FfsRead`].
pub struct FfsWrite {
    inner: SinkWriter<BoxedByteSink>,
}

impl FfsWrite {
    fn new(sender: EndpointSender) -> std::io::Result<Self> {
        let sink: BoxedByteSink = Box::pin(sender.into_sink_writer()?.into_inner());
        Ok(Self {
            inner: SinkWriter::new(sink),
        })
    }

    pub async fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf).await?;
        self.inner.flush().await?;
        Ok(n)
    }
}

struct ActiveGadget {
    // Kept alive only to hold the UDC binding; dropping it (or calling
    // `.remove()`) tears the gadget down. Never read directly.
    _gadget: RegGadget,
    ep0_cancel: CancellationToken,
    ep0_task: JoinHandle<()>,
}

/// Upper bound for any single synchronous configfs/UDC operation we push to
/// the blocking pool. Unbinding a UDC with live FunctionFS endpoints is a
/// kernel call that can block for a very long time (or forever) on some
/// controllers; it must never run on a tokio worker thread, because on a
/// single-core SBC that is the *only* worker: the webserver, the signal
/// handlers and the whole proxy freeze with it (SIGTERM is never delivered to
/// the tokio handler, only SIGKILL helps).
const USB_BLOCKING_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs a synchronous gadget/configfs operation on the blocking pool and waits
/// for it at most [`USB_BLOCKING_TIMEOUT`]. Returns `None` if it panicked or
/// timed out (the blocking thread is then left to finish on its own).
async fn run_blocking_usb<T, F>(what: &'static str, f: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match timeout(USB_BLOCKING_TIMEOUT, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(v)) => Some(v),
        Ok(Err(e)) => {
            warn!("{} 🔌 USB Manager: {what}: blocking task failed: {e}", NAME);
            None
        }
        Err(_) => {
            error!(
                "{} 🔌 USB Manager: {what} did not finish within {}s (kernel/UDC stuck?), not waiting any longer",
                NAME,
                USB_BLOCKING_TIMEOUT.as_secs()
            );
            None
        }
    }
}

impl ActiveGadget {
    async fn teardown(self) {
        let ActiveGadget {
            _gadget,
            ep0_cancel,
            ep0_task,
        } = self;
        ep0_cancel.cancel();
        let _ = timeout(Duration::from_secs(5), ep0_task).await;
        // `RegGadget`'s Drop unbinds from the UDC and removes it from configfs
        // with synchronous I/O, so do it off the async worker threads.
        let _ = run_blocking_usb("gadget teardown", move || drop(_gadget)).await;
    }
}

/// Owns the lifecycle of the FunctionFS-based Android Accessory gadget
/// across the whole run of aa-proxy-rs: build it, wait for the head unit
/// to complete the AOA handshake, hand the resulting pipes to the proxy,
/// tear it down between sessions ("rearm"), repeat.
pub struct FfsGadget {
    legacy: bool,
    udc_name: Option<String>,
    manufacturer: String,
    product: String,
    serial: String,
    // VID/PID of the legacy MTP stage gadget.
    mtp_vendor_id: u16,
    mtp_product_id: u16,
    // MTP GetDeviceInfo "device version" string — same value as the old
    // umtprd.conf.in's FIRMWARE_VER (build date + git rev), not a USB
    // bcdDevice.
    firmware_version: String,
    // Backing file or block device for an optional mass-storage LUN
    // presented alongside the accessory interface (e.g. a FAT-formatted
    // disk image, or a raw partition like /dev/mmcblk0p5). `None` (the
    // default) keeps the old behavior exactly — no mass-storage function
    // is added at all.
    usb_stick: Option<PathBuf>,
    active: Option<ActiveGadget>,
}

impl FfsGadget {
    /// `legacy` mirrors the old config flag of the same name: present a
    /// generic MTP-class interface first and wait for the head unit to
    /// send AOA_START on *that* before switching to the real Android
    /// Accessory interface, for head units that need the "default then
    /// accessory" dance. When `false`, go straight to the Accessory
    /// interface (matches the old "non-legacy" behavior).
    ///
    /// `usb_stick`, when set, is the backing file or block device (e.g. a
    /// FAT-formatted disk image, or a raw partition like
    /// `/dev/mmcblk0p5`) for a USB mass-storage LUN added to the
    /// accessory gadget alongside the AOA interface, so the head unit
    /// sees a "USB stick" for the duration of the session. `None`/unset
    /// (the config default) reproduces the exact old behavior: no
    /// mass-storage function at all.
    ///
    /// Manufacturer/product/serial and the MTP-stage identity below are
    /// deliberately the exact same values the old `S92usb_gadget.in` /
    /// `umtprd.conf.in` templates used to fill in (same "aa-proxy{model}"
    /// naming, same VID/PID, same bcdDevice for the MTP-stage gadget) —
    /// this is proven, hardware-tested identity, not something to
    /// reinvent.
    ///
    /// `identity` overrides parts of that identity (see [`UsbGadgetIdentity`]); the fields it
    /// leaves unset keep the values above.
    pub fn new(
        legacy: bool,
        udc_name: Option<String>,
        usb_stick: Option<String>,
        identity: &UsbGadgetIdentity,
    ) -> Self {
        let model = device_info::get_sbc_model()
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        let manufacturer = identity
            .manufacturer
            .clone()
            .unwrap_or_else(|| "aa-proxy".to_string());
        let product = identity
            .product
            .clone()
            .unwrap_or_else(|| format!("aa-proxy{model}"));
        let serial = identity
            .serial
            .clone()
            .unwrap_or_else(|| read_serial_number().unwrap_or_else(|_| "0123456".to_string()));
        let mtp_vendor_id = identity.mtp_vendor_id.unwrap_or(MTP_STAGE_VID);
        let mtp_product_id = identity.mtp_product_id.unwrap_or(MTP_STAGE_PID);
        if !identity.is_default() {
            info!(
                "{} 🔌 USB identity from the config: manufacturer={manufacturer:?} product={product:?} serial={serial:?}, MTP stage vid={mtp_vendor_id:04x} pid={mtp_product_id:04x}",
                NAME
            );
        }
        let firmware_version = format!(
            "{}, git: {}-{}",
            env!("BUILD_DATE"),
            env!("GIT_DATE"),
            env!("GIT_HASH")
        );
        Self {
            legacy,
            udc_name,
            manufacturer,
            product,
            serial,
            mtp_vendor_id,
            mtp_product_id,
            firmware_version,
            usb_stick: usb_stick.map(PathBuf::from),
            active: None,
        }
    }

    /// Removes any leftover USB gadgets from a previous run. Cheap/no-op
    /// if there are none; call once at startup, like the old
    /// `UsbGadgetState::init()`.
    ///
    /// Async on purpose: this is also called at the top of every main-loop
    /// iteration, and `usb_gadget::remove_all()` does blocking UDC-unbind I/O.
    pub async fn init(&mut self) -> Result<()> {
        info!("{} 🔌 Initializing USB Manager (FunctionFS)", NAME);
        // Tear our own gadget down properly first (cancels ep0, unbinds off the
        // worker threads); remove_all() below then only sweeps leftovers.
        self.teardown_active().await;
        match run_blocking_usb("removing leftover USB gadgets", usb_gadget::remove_all).await {
            Some(res) => res.context("removing leftover USB gadgets"),
            None => Err(anyhow!(
                "removing leftover USB gadgets: timed out or failed"
            )),
        }
    }

    fn select_udc(&self) -> Result<Udc> {
        match &self.udc_name {
            Some(name) => udcs()
                .context("listing USB device controllers")?
                .into_iter()
                .find(|u| u.name().to_string_lossy() == name.as_str())
                .ok_or_else(|| anyhow!("configured UDC {name:?} not found")),
            None => usb_gadget::default_udc().context("no USB device controller (UDC) available"),
        }
    }

    async fn teardown_active(&mut self) {
        if let Some(active) = self.active.take() {
            active.teardown().await;
        }
    }

    /// A failed `Gadget::bind()`/`register()` can leave a partially-built
    /// gadget directory behind in configfs: registration happens in
    /// several small steps (mkdir, write descriptors, register the
    /// function...), and if it fails partway through, the crate hasn't
    /// constructed a `RegGadget` yet at that point, so there's nothing
    /// for `teardown_active()` (or that failed attempt's own `Drop`) to
    /// clean up. Left alone, these stray directories pile up across
    /// retries and can end up blocking the *next* bind attempt too, even
    /// a completely unrelated one (e.g. the accessory stage after a
    /// failed MTP stage) — so sweep them up after every failed attempt,
    /// not just between sessions.
    async fn sweep_stray_gadgets(&self) {
        if let Some(Err(e)) = run_blocking_usb("stray-gadget sweep", usb_gadget::remove_all).await {
            debug!("{} 🔌 USB Manager: stray-gadget sweep: {e:#}", NAME);
        }
    }

    /// Runs the AOA handshake (optionally preceded by the MTP-class
    /// "legacy" stage) and returns the resulting bulk read/write pipes.
    ///
    /// Only the MTP stage actually waits for `ACCESSORY_START` — that's
    /// the head unit's signal to switch from the MTP-class default
    /// interface to the real accessory interface, matching the
    /// AAWireless POC. If the MTP stage never sees it:
    /// - `require_accessory_start = true`: retries a couple of times,
    ///   then gives up and returns `None` (mirrors the old
    ///   `usb_gadget_require_accessory_start` behavior).
    /// - `require_accessory_start = false`: logs a warning and goes
    ///   straight to presenting the accessory interface anyway — some
    ///   head units work fine connecting directly to it (see this
    ///   project's own README on `legacy`/direct-accessory head units).
    pub async fn enable_default_and_wait_for_accessory(
        &mut self,
        require_accessory_start: bool,
    ) -> bool {
        self.wait_for_accessory_session(require_accessory_start)
            .await
            .is_some()
    }

    /// Same as [`Self::enable_default_and_wait_for_accessory`], but
    /// returns the session itself instead of a bool, so callers can hand
    /// it off to `io_loop`.
    pub async fn wait_for_accessory_session(
        &mut self,
        require_accessory_start: bool,
    ) -> Option<AccessorySession> {
        let mtp_wait_timeout = Duration::from_secs(accessory_start_wait_secs());
        const MAX_TRIES: u32 = MTP_STAGE_MAX_TRIES;
        // How long to wait after tearing a failed gadget down before trying
        // again. Deliberately generous (not just "a moment") — too short a
        // gap has been observed to leave old/slow UDC drivers (dwc2 on a
        // 4.4 kernel) in a stuck state after a few rapid rebind attempts.
        const RETRY_SETTLE_DELAY: Duration = Duration::from_millis(1000);

        self.teardown_active().await;
        self.sweep_stray_gadgets().await;

        let udc = match self.select_udc() {
            Ok(udc) => udc,
            Err(e) => {
                warn!("{} 🔌 USB Manager: {e:#}", NAME);
                return None;
            }
        };
        info!("{} 🔌 USB Manager: using UDC {:?}", NAME, udc.name());

        if self.legacy {
            let mut got_start = false;
            for try_n in 1..=MAX_TRIES {
                match self.run_mtp_stage(&udc, mtp_wait_timeout).await {
                    Ok(()) => {
                        got_start = true;
                        break;
                    }
                    Err(e) => {
                        warn!(
                            "{} 🔌 USB Manager: MTP stage failed (try {try_n}/{MAX_TRIES}): {e:#}",
                            NAME
                        );
                        self.teardown_active().await;
                        self.sweep_stray_gadgets().await;
                        // Old/slow UDC drivers (seen on a 4.4 kernel dwc2
                        // controller) can need real time to fully drop the
                        // previous gadget before a fresh bind attempt
                        // succeeds; a too-short gap here reproduced as a
                        // rapid connect/disconnect storm in dmesg that
                        // eventually left the controller stuck.
                        tokio::time::sleep(RETRY_SETTLE_DELAY).await;
                    }
                }
            }

            if !got_start {
                warn!(
                    "{} 🔌 USB Manager: no ACCESSORY_START seen in MTP stage after retries",
                    NAME
                );
                // The fallback below has not been seen to help such a car; the fix so far was
                // always a setting: the phone's USB identity or longer USB waits.
                warn!(
                    "{} 🔌 USB Manager: the head unit may check the USB identity or need longer USB waits, see https://aa-proxy.github.io/docs/head-units",
                    NAME
                );
                if require_accessory_start {
                    return None;
                }
                warn!(
                    "{} 🔌 USB Manager: proceeding straight to the accessory gadget anyway",
                    NAME
                );
                car_aoa_requested().notify_one();
                tokio::time::sleep(RETRY_SETTLE_DELAY).await;
            } else {
                info!("{} 🔌 USB Manager: switching to accessory gadget", NAME);
                // let the host perceive the interface change, same as the
                // 500ms settle delay the old code (and the AAWireless POC)
                // used between the MTP and accessory stages.
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }

        match self
            .run_accessory_stage(&udc, self.usb_stick.is_some())
            .await
        {
            Ok(session) => Some(session),
            Err(e) if self.usb_stick.is_some() => {
                // Could be the mass-storage LUN specifically (wrong
                // permissions, a write-protected/busy block device, etc.)
                // — that shouldn't take the whole Android Auto session down
                // with it. Retry once without it; if the accessory gadget
                // binds fine on its own, the LUN really was the problem.
                warn!(
                    "{} 🔌 USB Manager: failed to enable accessory gadget with usb_stick attached: {e:#}",
                    NAME
                );
                warn!(
                    "{} 🔌 USB Manager: retrying without the USB mass-storage LUN",
                    NAME
                );
                self.teardown_active().await;
                self.sweep_stray_gadgets().await;
                tokio::time::sleep(RETRY_SETTLE_DELAY).await;
                match self.run_accessory_stage(&udc, false).await {
                    Ok(session) => Some(session),
                    Err(e) => {
                        warn!(
                            "{} 🔌 USB Manager: failed to enable accessory gadget (without usb_stick too): {e:#}",
                            NAME
                        );
                        self.teardown_active().await;
                        self.sweep_stray_gadgets().await;
                        None
                    }
                }
            }
            Err(e) => {
                warn!(
                    "{} 🔌 USB Manager: failed to enable accessory gadget: {e:#}",
                    NAME
                );
                self.teardown_active().await;
                self.sweep_stray_gadgets().await;
                None
            }
        }
    }

    /// Tears down the current gadget and waits `cooldown` before the next
    /// session, mirroring the old `rearm_for_next_session`.
    pub async fn rearm_for_next_session(&mut self, cooldown: Duration) {
        info!(
            "{} 🔌 USB Manager: Re-arming USB gadget for next session (cooldown={}ms)",
            NAME,
            cooldown.as_millis()
        );
        self.teardown_active().await;
        if !cooldown.is_zero() {
            tokio::time::sleep(cooldown).await;
        }
    }

    /// Presents a generic MTP-class interface and runs a minimal MTP
    /// responder (`crate::mtp::mtp_server::MtpServer`, ported from the
    /// AAWireless POC) behind it, so head units that require seeing a
    /// working Android-phone-like default interface before probing for
    /// AOA support get one — same behavior as the POC, not just the same
    /// interface descriptor. Waits for the head unit to send
    /// `ACCESSORY_START` on ep0.
    async fn run_mtp_stage(&mut self, udc: &Udc, wait_timeout: Duration) -> Result<()> {
        let (mtp_ep1, mtp_ep1_dir) = EndpointDirection::host_to_device();
        let (mtp_ep2, mtp_ep2_dir) = EndpointDirection::device_to_host();
        let (_mtp_int, mtp_int_dir) = EndpointDirection::device_to_host();

        let mut builder = Custom::builder().with_interface(
            Interface::new(Class::new(0x06, 0x01, 0x01), "MTP")
                .with_endpoint(Endpoint::bulk(mtp_ep1_dir))
                .with_endpoint(Endpoint::bulk(mtp_ep2_dir))
                .with_endpoint(Endpoint::custom(mtp_int_dir, TransferType::Interrupt))
                .with_os_ext_compat(OsExtCompat::new(*b"MTP\0\0\0\0\0", [0u8; 8])),
        );
        builder.all_ctrl_recipient = true;
        builder.config0_setup = true;

        let (mut custom, handle) = builder.build();

        let mut gadget = Gadget::new(
            Class::INTERFACE_SPECIFIC,
            Id::new(self.mtp_vendor_id, self.mtp_product_id),
            Strings::new(&self.manufacturer, &self.product, &self.serial),
        )
        .with_config(Config::new("config").with_function(handle));
        // bcdDevice: matches the old umtprd.conf.in's `usb_dev_version 0x3008`
        // exactly (BCD-encoded — no nibble above 9), which is what the
        // hardware-tested setup reported here; the accessory-stage gadget
        // never set this explicitly, so we don't either.
        gadget.device_release = 0x3008;

        let reg = gadget.bind(udc).context("binding MTP-stage gadget")?;

        // Same manufacturer/product/serial/firmware-version the old,
        // hardware-tested umtprd.conf.in reported over MTP — deliberately
        // *not* the AAWireless POC's "Google"/"Nexus"/"1.0" placeholder
        // identity: this is the real, proven identity for this project,
        // no need to guess when we have it.
        let mut mtp_server_slot = Some(MtpServer::new(
            &self.manufacturer,
            &self.product,
            &self.firmware_version,
            &self.serial,
            &self.product,
        ));
        let mut mtp_endpoints = Some((mtp_ep1, mtp_ep2));
        let mut mtp_task: Option<JoinHandle<()>> = None;

        let deadline = tokio::time::Instant::now() + wait_timeout;
        let result = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break Err(anyhow!(
                    "no ACCESSORY_START seen in MTP stage within {wait_timeout:?}"
                ));
            }

            match timeout(remaining, custom.wait_event()).await {
                Ok(Ok(())) => match custom.event() {
                    Ok(event) => {
                        if matches!(&event, Event::Enable) {
                            if let (Some(mut server), Some((ep1, ep2))) =
                                (mtp_server_slot.take(), mtp_endpoints.take())
                            {
                                // Only start the MTP responder once the host
                                // has actually finished enumeration
                                // (FunctionFS FUNCTIONFS_ENABLE) — on a
                                // slow/old UDC driver, touching the bulk
                                // endpoints any earlier (their
                                // max_packet_size() specifically) has been
                                // observed to fail outright with ENODEV
                                // rather than just being slow (see the same
                                // fix in `run_accessory_stage`).
                                mtp_task = Some(tokio::spawn(async move {
                                    if let Err(e) = server.start(ep1, ep2).await {
                                        debug!("{} MTP responder stopped: {e}", NAME);
                                    }
                                }));
                            }
                        }
                        if handle_ep0_event(event) {
                            break Ok(());
                        }
                    }
                    Err(e) => debug!("{} MTP stage: event() error: {e}", NAME),
                },
                Ok(Err(e)) => break Err(e).context("MTP stage: wait_event() failed"),
                Err(_) => break Err(anyhow!("timeout waiting for MTP-stage event")),
            }
        };

        // Make sure the responder has really dropped its endpoint files before
        // unbinding (an aborted task is only dropped once it is polled again).
        if let Some(task) = mtp_task {
            task.abort();
            let _ = task.await;
        }
        // Unbinding a UDC with FunctionFS endpoints can block in the kernel for
        // a long time: never do it synchronously on a tokio worker thread.
        if let Some(Err(e)) = run_blocking_usb("MTP gadget removal", move || reg.remove()).await {
            debug!("{} 🔌 USB Manager: MTP gadget removal: {e:#}", NAME);
        }
        result
    }

    /// Binds the real Android Accessory interface (matching the AOA VID/PID
    /// the phone-side code in `aoa.rs`/`usb_stream.rs` also looks for) and
    /// returns the bulk pipes immediately. Unlike the MTP stage, this does
    /// *not* wait for `ACCESSORY_START` — matching the AAWireless POC: once
    /// a device already presents itself as the final `18d1:2d00` accessory
    /// interface, there's nothing left to negotiate on ep0 before bulk data
    /// can flow (`ACCESSORY_START` is what triggers switching *to* this
    /// interface in the first place, not something to wait for once you're
    /// already on it). A background task keeps servicing ep0 for the life
    /// of the session so the host's other control requests (there
    /// shouldn't normally be many) don't stall.
    ///
    /// `attempt_usb_stick`: whether to try attaching the configured
    /// `usb_stick` mass-storage LUN this time — see the retry-without-it
    /// logic in the caller (`wait_for_accessory_session`), which sets this
    /// to `false` on a second attempt if attaching it caused the whole
    /// gadget bind to fail.
    async fn run_accessory_stage(
        &mut self,
        udc: &Udc,
        attempt_usb_stick: bool,
    ) -> Result<AccessorySession> {
        let (ep_out, ep_out_dir) = EndpointDirection::host_to_device();
        let (ep_in, ep_in_dir) = EndpointDirection::device_to_host();

        let mut builder = Custom::builder().with_interface(
            Interface::new(
                Class::vendor_specific(0xff, 0),
                "Android Accessory Interface",
            )
            .with_endpoint(Endpoint::bulk(ep_out_dir))
            .with_endpoint(Endpoint::bulk(ep_in_dir)),
        );
        builder.all_ctrl_recipient = true;
        builder.config0_setup = true;

        let (mut custom, handle) = builder.build();

        let mut config = Config::new("config").with_function(handle);
        if attempt_usb_stick {
            if let Some(path) = &self.usb_stick {
                if !path.exists() {
                    warn!(
                        "{} 🔌 USB Manager: configured usb_stick path not found, skipping: {}",
                        NAME,
                        path.display()
                    );
                } else if let Some(mount_point) = currently_mounted_at(path) {
                    // Handing a block device (or its backing file) that's
                    // *currently mounted* to the mass-storage driver means
                    // two independent paths (the kernel's own filesystem
                    // and the USB host) can write to the same blocks at
                    // once. Best case: silent corruption; on some kernels
                    // it can also hang or reset the board. Refuse outright
                    // rather than attempt it.
                    warn!(
                        "{} 🔌 USB Manager: usb_stick {} is currently mounted at {} — refusing \
                         to also expose it as USB mass storage (this can corrupt data or crash \
                         the board); skipping",
                        NAME,
                        path.display(),
                        mount_point.display()
                    );
                } else {
                    match Msd::new(path) {
                        Ok((_msd, msd_handle)) => {
                            config = config.with_function(msd_handle);
                            info!(
                                "{} 🔌 attaching USB mass-storage LUN: {}",
                                NAME,
                                path.display()
                            );
                        }
                        Err(e) => {
                            warn!(
                                "{} 🔌 USB Manager: failed to set up mass-storage LUN ({}): {e:#}",
                                NAME,
                                path.display()
                            );
                        }
                    }
                }
            }
        }

        let gadget = Gadget::new(
            Class::INTERFACE_SPECIFIC,
            Id::new(AOA_ACCESSORY_VID, AOA_ACCESSORY_PID),
            Strings::new(&self.manufacturer, &self.product, &self.serial),
        )
        .with_config(config);

        let reg = gadget.bind(udc).context("binding accessory gadget")?;
        info!(
            "{} 🔌 accessory gadget bound (vid={:04x}, pid={:04x})",
            NAME, AOA_ACCESSORY_VID, AOA_ACCESSORY_PID
        );

        let enabled = Arc::new(Notify::new());
        let enabled_bg = enabled.clone();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        let ep0_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_bg.cancelled() => break,
                    res = custom.wait_event() => {
                        if res.is_err() {
                            warn!("{} accessory ep0: wait_event() failed, stopping", NAME);
                            break;
                        }
                        match custom.event() {
                            Ok(event) => {
                                if matches!(&event, Event::Enable) {
                                    enabled_bg.notify_one();
                                }
                                handle_ep0_event(event);
                            }
                            Err(e) => debug!("{} accessory ep0: event() error: {e}", NAME),
                        }
                    }
                }
            }
        });

        // Hand the gadget over to `self.active` right away, so that every early
        // return below (and the caller's `teardown_active()`) cleans up the
        // ep0 task and unbinds the gadget off the async worker threads.
        self.active = Some(ActiveGadget {
            _gadget: reg,
            ep0_cancel: cancel,
            ep0_task,
        });

        // The bulk endpoint files only become usable once the host has
        // finished enumerating this gadget (FunctionFS FUNCTIONFS_ENABLE,
        // i.e. `Event::Enable` above). Querying them earlier
        // (`FfsRead`/`FfsWrite` call `max_packet_size()`, an ioctl) either
        // fails with ENODEV (old kernels, e.g. 4.4) or - on newer kernels -
        // BLOCKS in `ffs_epfile_ioctl()` (wait_event_interruptible on
        // `epfile->ep`) until the host configures the device. That is a
        // synchronous wait on a tokio worker thread, which stalls the whole
        // runtime (webserver, Bluetooth, ...). So never "try anyway": if the
        // host does not enable the gadget in time, give up and let the caller
        // tear down and retry.
        // usb_gadget_enable_wait_secs: a slow head unit may configure the re-enumerated accessory late
        let enable_wait_timeout = Duration::from_secs(enable_wait_secs());
        if timeout(enable_wait_timeout, enabled.notified())
            .await
            .is_err()
        {
            return Err(anyhow!(
                "host did not enable the accessory gadget within {enable_wait_timeout:?}"
            ));
        }

        let reader = FfsRead::new(ep_out).context("setting up accessory read pipe")?;
        let writer = FfsWrite::new(ep_in).context("setting up accessory write pipe")?;
        info!("{} 🔌 accessory bulk pipes ready", NAME);

        Ok(AccessorySession { reader, writer })
    }
}

/// Returns the mount point if `path` (typically a block device like
/// `/dev/mmcblk0p3`) is currently mounted anywhere, by scanning
/// `/proc/mounts`. Best-effort: only catches the "it's a block device
/// that's an active mount source" case — the one that's actually
/// dangerous (the kernel's own filesystem and the USB host both writing
/// to the same blocks at once) — not loop-mounted disk image files traced
/// back to their mount.
fn currently_mounted_at(path: &std::path::Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(path).ok()?;
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(mount_point)) = (fields.next(), fields.next()) else {
            continue;
        };
        if std::fs::canonicalize(source).ok().as_deref() == Some(canonical.as_path()) {
            return Some(PathBuf::from(mount_point));
        }
    }
    None
}

/// Optional overrides of the USB identity the gadget presents to the head unit, from the
/// `usb_gadget_*` identity options. `None` keeps the default of that field.
///
/// Head units based on Android Automotive remember the "start Android Auto" choice per USB
/// device (serial number + vendor id + product id), so presenting the phone's identity can make
/// such a head unit start Android Auto by itself, as it does for the phone on a cable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsbGadgetIdentity {
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    /// Legacy mode only: the vendor id of the MTP stage gadget.
    pub mtp_vendor_id: Option<u16>,
    /// Legacy mode only: the product id of the MTP stage gadget.
    pub mtp_product_id: Option<u16>,
}

impl UsbGadgetIdentity {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Parses a USB vendor/product id given as up to 4 hex digits, with or without `0x` (e.g.
/// `4ee7`, `0x18D1`). Empty means "not set".
pub fn parse_usb_id(value: &str) -> Result<Option<u16>> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let hex = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    if hex.is_empty() || hex.len() > 4 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("{value:?} is not a 16-bit hex USB id (e.g. 4ee7)"));
    }
    Ok(Some(u16::from_str_radix(hex, 16)?))
}

/// Same file `main.rs::get_serial_number()` reads; duplicated here (rather
/// than reused) because that one lives in the binary crate and isn't
/// visible from library modules like this one.
fn read_serial_number() -> Result<String> {
    Ok(
        std::fs::read_to_string("/sys/firmware/devicetree/base/serial-number")
            .context("reading device serial number")?
            .trim_end_matches(char::from(0))
            .trim()
            .to_string(),
    )
}

/// Handles one ep0 control-request event. Returns `true` when it was
/// `ACCESSORY_START`. Ported from the AAWireless POC's
/// `handle_control_request`.
fn handle_ep0_event(event: Event) -> bool {
    match event {
        Event::SetupDeviceToHost(req) => {
            let ctrl_req = req.ctrl_req();
            let request_type = ctrl_req.request_type;
            let request = ctrl_req.request;
            let length = ctrl_req.length;

            if (request_type & USB_TYPE_MASK) == USB_TYPE_VENDOR {
                match request {
                    AOA_GET_PROTOCOL => {
                        info!("{} 🔌 car asked AOA GET_PROTOCOL (answering 2)", NAME);
                        let _ = req.send(&[0x02, 0x00]);
                    }
                    _ => {
                        // Unhandled IN/vendor request: empty response is
                        // safer than stalling, keeps the connection alive.
                        let empty = vec![0u8; length as usize];
                        let _ = req.send(&empty);
                    }
                }
            } else {
                let empty = vec![0u8; length as usize];
                let _ = req.send(&empty);
            }
        }

        Event::SetupHostToDevice(req) => {
            let ctrl_req = req.ctrl_req();
            let request_type = ctrl_req.request_type;
            let request = ctrl_req.request;
            let length = ctrl_req.length;

            if (request_type & USB_TYPE_MASK) == USB_TYPE_VENDOR {
                match request {
                    AOA_SEND_STRING => {
                        // The string's index is wIndex (this logged wValue, which is always 0)
                        let index = ctrl_req.index;
                        if let Ok(data) = req.recv_all() {
                            info!(
                                "{} 🔌 car AOA string {index}: {}",
                                NAME,
                                String::from_utf8_lossy(&data).trim_end_matches('\0')
                            );
                        }
                    }
                    AOA_START => {
                        let _ = req.recv_all();
                        info!("{} 🔌 received AOA start request", NAME);
                        car_aoa_requested().notify_one();
                        return true;
                    }
                    AOA_SET_AUDIO_MODE => {
                        let _ = req.recv_all();
                    }
                    _ => {
                        if length > 0 {
                            let _ = req.recv_all();
                        }
                    }
                }
            } else if length > 0 {
                let _ = req.recv_all();
            }
        }

        other => {
            // Bind/Enable/Disable/Suspend/Resume are a handful per session and say what the car did
            info!("{} 🔌 ep0 event: {other:?}", NAME);
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usb_id_accepts_hex_with_or_without_prefix() {
        assert_eq!(parse_usb_id("").unwrap(), None);
        assert_eq!(parse_usb_id("  ").unwrap(), None);
        assert_eq!(parse_usb_id("4ee7").unwrap(), Some(0x4ee7));
        assert_eq!(parse_usb_id("0x18D1").unwrap(), Some(0x18d1));
        assert_eq!(parse_usb_id(" 0X04e8 ").unwrap(), Some(0x04e8));
        assert!(parse_usb_id("0x").is_err());
        assert!(parse_usb_id("12345").is_err());
        assert!(parse_usb_id("zzzz").is_err());
        assert!(parse_usb_id("+4ee").is_err());
    }

    #[test]
    fn accessory_ready_timeout_follows_configured_waits() {
        // Defaults: unchanged 8 s, below the 10 s transfer stall timeout.
        assert_eq!(accessory_ready_timeout(), Duration::from_secs(8));
        assert!(!long_accessory_waits());

        // E.g. Ford SYNC 3: 90 s for ACCESSORY_START (two MTP stage tries), 30 s for the enable.
        ACCESSORY_START_WAIT_SECS.store(90, Ordering::Relaxed);
        ENABLE_WAIT_SECS.store(30, Ordering::Relaxed);
        assert_eq!(
            accessory_ready_timeout(),
            Duration::from_secs(8 + 84 * 2 + 25)
        );
        assert!(long_accessory_waits());

        // Out-of-range values are clamped.
        ACCESSORY_START_WAIT_SECS.store(1, Ordering::Relaxed);
        ENABLE_WAIT_SECS.store(100_000, Ordering::Relaxed);
        assert_eq!(accessory_start_wait_secs(), 6);
        assert_eq!(enable_wait_secs(), 300);

        ACCESSORY_START_WAIT_SECS.store(DEFAULT_ACCESSORY_START_WAIT_SECS, Ordering::Relaxed);
        ENABLE_WAIT_SECS.store(DEFAULT_ENABLE_WAIT_SECS, Ordering::Relaxed);
    }
}
