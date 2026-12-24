#[cfg(feature = "wasm-scripting")]
use crate::script_wasm::ScriptRegistry;
#[cfg(not(feature = "wasm-scripting"))]
type ScriptRegistry = ();
use crate::io_backend::NativeTcpStream;
use crate::listener_ref;
use crate::mitm::{
    ensure_static_media_tap_listeners, static_media_tap_aux_slot_count, MediaTapEndpointInfo,
    SharedCompanionIp, SharedMediaChannels, SharedMediaSinks, SharedMediaTapEndpoints,
    SharedServiceDiscoveryResponse,
};
use crate::spawn;
use crate::tcp_connect;
use crate::tcp_listener_bind;
use crate::tcp_shutdown;
use crate::usb_functionfs::{AccessorySession, SharedAccessorySession};
use crate::web::ServerEvent;
use bytesize::ByteSize;
use core::net::SocketAddr;
use humantime::format_duration;
use mac_address::MacAddress;
use simplelog::*;
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(feature = "io-uring")]
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::fs::File as TokioFile;
use tokio::io::{self, copy_bidirectional, AsyncBufReadExt, BufReader};
#[cfg(not(feature = "io-uring"))]
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream as TokioTcpStream;
use tokio::process::Command;
use tokio::sync::broadcast::Sender as BroadcastSender;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::{mpsc, Mutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
#[cfg(feature = "io-uring")]
use tokio_uring;
#[cfg(feature = "io-uring")]
use tokio_uring::net::TcpStream;
use tokio_util::sync::CancellationToken;

// module name for logging engine
const NAME: &str = "<i><bright-black> proxy: </>";

// Just a generic Result type to ease error handling for us. Errors in multithreaded
// async contexts needs some extra restrictions
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const BUFFER_LEN: usize = 16 * 1024;
const TCP_CLIENT_TIMEOUT: Duration = Duration::new(30, 0);
const COMP_APP_TCP_PORT: u16 = 9999;
const COMP_APP_TCP_PORT_WS: u16 = 9998;
const COMP_APP_TCP_PORT_SWUPDATE: u16 = 9997;
// Original queue depth was 10. Keep this small to avoid queue-induced latency.
const MITM_QUEUE_CAPACITY: usize = 10;

use crate::battery_runtime::BatteryRuntime;
use crate::config::{Action, SharedConfig};
use crate::config::{TCP_DHU_PORT, TCP_SERVER_PORT};
use crate::ev::spawn_ev_client_task;
use crate::ev::BatteryData;
use crate::ev::EvTaskCommand;
use crate::mitm::endpoint_reader;
use crate::mitm::proxy;
use crate::mitm::Packet;
use crate::mitm::ProxyType;
use crate::ssl::TlsBackend;
use crate::usb_stream;

async fn transfer_monitor(
    stats_interval: Option<Duration>,
    usb_bytes_written: Arc<AtomicUsize>,
    tcp_bytes_written: Arc<AtomicUsize>,
    read_timeout: Duration,
    config: SharedConfig,
) -> Result<()> {
    let mut usb_bytes_out_last: usize = 0;
    let mut tcp_bytes_out_last: usize = 0;
    let mut stall_usb_bytes_last: usize = 0;
    let mut stall_tcp_bytes_last: usize = 0;
    let mut report_time = Instant::now();
    let mut stall_check = Instant::now();

    info!(
        "{} ⚙️ Showing transfer statistics: <b><blue>{}</>",
        NAME,
        match stats_interval {
            Some(d) => format_duration(d).to_string(),
            None => "disabled".to_string(),
        }
    );

    loop {
        // load current total transfer from AtomicUsize:
        let usb_bytes_out = usb_bytes_written.load(Ordering::Relaxed);
        let tcp_bytes_out = tcp_bytes_written.load(Ordering::Relaxed);

        // Stats printing
        if stats_interval.is_some() && report_time.elapsed() > stats_interval.unwrap() {
            // compute USB transfer
            usb_bytes_out_last = usb_bytes_out - usb_bytes_out_last;
            let usb_transferred_total = ByteSize::b(usb_bytes_out.try_into().unwrap());
            let usb_transferred_last = ByteSize::b(usb_bytes_out_last.try_into().unwrap());
            let usb_speed: u64 =
                (usb_bytes_out_last as f64 / report_time.elapsed().as_secs_f64()).round() as u64;
            let usb_speed = ByteSize::b(usb_speed);

            // compute TCP transfer
            tcp_bytes_out_last = tcp_bytes_out - tcp_bytes_out_last;
            let tcp_transferred_total = ByteSize::b(tcp_bytes_out.try_into().unwrap());
            let tcp_transferred_last = ByteSize::b(tcp_bytes_out_last.try_into().unwrap());
            let tcp_speed: u64 =
                (tcp_bytes_out_last as f64 / report_time.elapsed().as_secs_f64()).round() as u64;
            let tcp_speed = ByteSize::b(tcp_speed);

            info!(
                "{} {} {: >9} ({: >9}/s), {: >9} total | {} {: >9} ({: >9}/s), {: >9} total",
                NAME,
                "phone -> car 🔺",
                usb_transferred_last.to_string_as(true),
                usb_speed.to_string_as(true),
                usb_transferred_total.to_string_as(true),
                "car -> phone 🔻",
                tcp_transferred_last.to_string_as(true),
                tcp_speed.to_string_as(true),
                tcp_transferred_total.to_string_as(true),
            );

            // save values for next iteration
            report_time = Instant::now();
            usb_bytes_out_last = usb_bytes_out;
            tcp_bytes_out_last = tcp_bytes_out;
        }

        // transfer stall detection
        if stall_check.elapsed() > read_timeout {
            // compute delta since last check
            stall_usb_bytes_last = usb_bytes_out - stall_usb_bytes_last;
            stall_tcp_bytes_last = tcp_bytes_out - stall_tcp_bytes_last;

            if stall_usb_bytes_last == 0 || stall_tcp_bytes_last == 0 {
                return Err("unexpected transfer stall".into());
            }

            // save values for next iteration
            stall_check = Instant::now();
            stall_usb_bytes_last = usb_bytes_out;
            stall_tcp_bytes_last = tcp_bytes_out;
        }

        // check pending action
        let action = config.read().await.action_requested.clone();
        if let Some(action) = action {
            // check if we need to restart or reboot
            if action == Action::Reconnect {
                config.write().await.action_requested = None;
            }
            return Err(format!("action request: {:?}", action).into());
        }

        sleep(Duration::from_millis(100)).await;
    }
}

async fn flatten<T>(handle: &mut JoinHandle<Result<T>>) -> Result<T> {
    match handle.await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("handling failed".into()),
    }
}

async fn tcp_bridge(
    label: &'static str,
    remote_addr: &str,
    local_addr: &str,
    cancel: CancellationToken,
    require_local_before_remote: bool,
) {
    let mut local_unavailable_attempts: u64 = 0;
    let mut remote_unavailable: bool = false;

    loop {
        if require_local_before_remote {
            let local_probe = tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("{} tcp_bridge[{}]: cancelled before local preflight ({})", NAME, label, local_addr);
                    return;
                }
                result = timeout(Duration::from_millis(500), TokioTcpStream::connect(local_addr)) => result,
            };

            match local_probe {
                Ok(Ok(_probe)) => {
                    if local_unavailable_attempts > 0 {
                        info!(
                            "{} tcp_bridge[{}]: local server {} is available again after {} skipped attempt(s); remote bridge will resume",
                            NAME, label, local_addr, local_unavailable_attempts
                        );
                    }
                    local_unavailable_attempts = 0;
                }
                Err(_) => {
                    local_unavailable_attempts += 1;
                    if local_unavailable_attempts == 1 || local_unavailable_attempts % 6 == 0 {
                        warn!(
                            "{} tcp_bridge[{}]: local server {} is not reachable yet; skipping remote {} connect to avoid reconnect loop (skipped={})",
                            NAME, label, local_addr, remote_addr, local_unavailable_attempts
                        );
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            debug!("{} tcp_bridge[{}]: cancelled during local-unavailable backoff ({})", NAME, label, local_addr);
                            return;
                        }
                        _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    }
                    continue;
                }
                Ok(Err(e)) => {
                    local_unavailable_attempts += 1;
                    if local_unavailable_attempts == 1 || local_unavailable_attempts % 6 == 0 {
                        warn!(
                            "{} tcp_bridge[{}]: local server {} unavailable ({}); skipping remote {} connect to avoid reconnect loop (skipped={})",
                            NAME, label, local_addr, e, remote_addr, local_unavailable_attempts
                        );
                    }
                    tokio::select! {
                        _ = cancel.cancelled() => {
                            debug!("{} tcp_bridge[{}]: cancelled during local-unavailable backoff ({})", NAME, label, local_addr);
                            return;
                        }
                        _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    }
                    continue;
                }
            }
        }

        debug!(
            "{} tcp_bridge[{}]: connecting remote={} local={}",
            NAME, label, remote_addr, local_addr
        );

        let connect_result = tokio::select! {
            _ = cancel.cancelled() => {
                debug!("{} tcp_bridge[{}]: cancelled before remote connect ({})", NAME, label, remote_addr);
                return;
            }
            result = timeout(Duration::from_secs(3), TokioTcpStream::connect(remote_addr)) => result,
        };

        match connect_result {
            Err(_) => {
                if !remote_unavailable {
                    remote_unavailable = true;
                    info!(
                        "{} tcp_bridge[{}]: remote server {} unavailable (timeout)",
                        NAME, label, remote_addr
                    );
                } else {
                    debug!(
                        "{} tcp_bridge[{}]: timeout connecting to remote server {}",
                        NAME, label, remote_addr
                    );
                }
            }
            Ok(Err(e)) => {
                if !remote_unavailable {
                    remote_unavailable = true;
                    info!(
                        "{} tcp_bridge[{}]: remote server {} unavailable ({})",
                        NAME, label, remote_addr, e
                    );
                } else {
                    debug!(
                        "{} tcp_bridge[{}]: failed to connect to remote server {}: {}",
                        NAME, label, remote_addr, e
                    );
                }
            }
            Ok(Ok(mut remote)) => {
                if remote_unavailable {
                    info!(
                        "{} tcp_bridge[{}]: remote server {} available again",
                        NAME, label, remote_addr
                    );
                    remote_unavailable = false;
                }

                debug!(
                    "{} tcp_bridge[{}]: remote connected: {}",
                    NAME, label, remote_addr
                );

                let local_result = tokio::select! {
                    _ = cancel.cancelled() => {
                        debug!("{} tcp_bridge[{}]: cancelled before local connect ({})", NAME, label, local_addr);
                        return;
                    }
                    result = timeout(Duration::from_secs(3), TokioTcpStream::connect(local_addr)) => result,
                };

                match local_result {
                    Err(_) => {
                        warn!(
                            "{} tcp_bridge[{}]: timeout connecting to local server {} after remote connected",
                            NAME, label, local_addr
                        );
                    }
                    Ok(Err(e)) => {
                        warn!(
                            "{} tcp_bridge[{}]: failed to connect to local server {} after remote connected: {}",
                            NAME, label, local_addr, e
                        );
                    }
                    Ok(Ok(mut local)) => {
                        debug!(
                            "{} tcp_bridge[{}]: local connected: {}; starting bidirectional transfer",
                            NAME, label, local_addr
                        );
                        tokio::select! {
                            _ = cancel.cancelled() => {
                                debug!("{} tcp_bridge[{}]: cancelled during transfer ({})", NAME, label, remote_addr);
                                return;
                            }
                            res = copy_bidirectional(&mut remote, &mut local) => {
                                match res {
                                    Ok((from_remote, from_local)) => {
                                        debug!(
                                            "{} tcp_bridge[{}]: closed, remote->local={} local->remote={}",
                                            NAME, label, from_remote, from_local
                                        );
                                    }
                                    Err(e) => {
                                        warn!("{} tcp_bridge[{}]: error during bidirectional copy: {}", NAME, label, e);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Wait before retry, but bail immediately if cancelled. SWUPDATE is optional and
        // may have no local 8080 server, so keep its retry cadence much lower.
        let retry_sleep = if require_local_before_remote {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(1)
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                debug!("{} tcp_bridge[{}]: cancelled during retry wait ({})", NAME, label, remote_addr);
                return;
            }
            _ = tokio::time::sleep(retry_sleep) => {}
        }
    }
}

pub async fn media_tap_reverse_bridge_once(
    android_ip: IpAddr,
    endpoint: MediaTapEndpointInfo,
) -> io::Result<()> {
    let remote_addr = format!("{}:{}", android_ip, endpoint.port);
    let local_addr = format!("127.0.0.1:{}", endpoint.local_port);

    info!(
        "{} starting on-demand media reverse bridge {} ({}) remote={} local={}",
        NAME, endpoint.label, endpoint.endpoint_id, remote_addr, local_addr
    );

    let mut remote = match timeout(
        Duration::from_secs(3),
        TokioTcpStream::connect(&remote_addr),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            error!(
                "{} media reverse bridge failed to connect remote {}: {}",
                NAME, remote_addr, e
            );
            return Err(e);
        }
        Err(e) => {
            let err = io::Error::new(
                io::ErrorKind::TimedOut,
                format!("media reverse bridge timeout connecting remote {remote_addr}: {e}"),
            );
            error!("{} {}", NAME, err);
            return Err(err);
        }
    };

    let mut local =
        match timeout(Duration::from_secs(3), TokioTcpStream::connect(&local_addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                error!(
                    "{} media reverse bridge failed to connect local {}: {}",
                    NAME, local_addr, e
                );
                return Err(e);
            }
            Err(e) => {
                let err = io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("media reverse bridge timeout connecting local {local_addr}: {e}"),
                );
                error!("{} {}", NAME, err);
                return Err(err);
            }
        };

    info!(
        "{} on-demand media reverse bridge connected {} ({}), starting transfer",
        NAME, endpoint.label, endpoint.endpoint_id
    );

    match copy_bidirectional(&mut remote, &mut local).await {
        Ok((from_remote, from_local)) => {
            info!(
                "{} media reverse bridge closed {} ({}): remote->local={} local->remote={}",
                NAME, endpoint.label, endpoint.endpoint_id, from_remote, from_local
            );
            Ok(())
        }
        Err(e) => {
            error!(
                "{} media reverse bridge transfer error {} ({}): {}",
                NAME, endpoint.label, endpoint.endpoint_id, e
            );
            Err(e)
        }
    }
}

/// Async lookup MAC from IPv4 using /proc/net/arp
pub async fn mac_from_ipv4(addr: SocketAddr) -> io::Result<Option<MacAddress>> {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => return Ok(None),
    };

    let file = TokioFile::open("/proc/net/arp").await?;
    let reader = BufReader::new(file);
    let mut lines = reader.lines();

    // Skip header
    lines.next_line().await?;

    while let Some(line) = lines.next_line().await? {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == ip.to_string() {
            if let Ok(mac) = cols[3].parse::<MacAddress>() {
                return Ok(Some(mac));
            }
        }
    }

    Ok(None)
}

/// Asynchronously wait for an inbound TCP connection
/// returning TcpStream of first client connected
macro_rules! impl_tcp_wait_for_connection {
    ($listener_type:ty, $stream_type:ty) => {
        async fn tcp_wait_for_connection(
            listener: $listener_type,
            start_companion_bridges: bool,
            _media_tap_endpoints: SharedMediaTapEndpoints,
            companion_ip: SharedCompanionIp,
        ) -> Result<($stream_type, SocketAddr, CancellationToken)> {
    let retval = listener.accept();
    let (stream, addr) = match timeout(TCP_CLIENT_TIMEOUT, retval)
        .await
        .map_err(|e| std::io::Error::other(e))
    {
        Ok(Ok((stream, addr))) => (stream, addr),
        Err(e) | Ok(Err(e)) => {
            error!("{} 📵 TCP server: {}, restarting...", NAME, e);
            return Err(Box::new(e));
        }
    };
    info!(
        "{} 📳 TCP server: new client connected: <b>{:?}</b>",
        NAME, addr
    );

    // One CancellationToken per session — cancelled when the session ends,
    // which stops all tcp_bridge tasks spawned for this client.
    let cancel = CancellationToken::new();

    // this is creating a reverse tcp bridge for Android.
    // Direct connection to the device side is not allowed. It is only meaningful
    // for MD/phone connections; DHU emulator clients must not start these bridges.
    if start_companion_bridges {
        if !addr.ip().is_loopback() {
            *companion_ip.write().await = Some(addr.ip());
            let c = cancel.clone();
            tokio::spawn(async move {
                info!(
                    "{} starting companion reverse bridge HTTP, Android IP: {}, remote={}:{} local=127.0.0.1:80",
                    NAME,
                    addr.ip(),
                    addr.ip(),
                    COMP_APP_TCP_PORT
                );
                // FIXME use port configured by user for webserver
                // or ignore when webserver disabled...
                tcp_bridge(
                    "HTTP",
                    &format!("{}:{}", addr.ip(), COMP_APP_TCP_PORT),
                    "127.0.0.1:80",
                    c,
                    false,
                )
                .await;
            });
        } else {
            debug!(
                "{} skipping reverse tcp_bridge for localhost MD client ({})",
                NAME, addr
            );
        }

        let c = cancel.clone();
        tokio::spawn(async move {
            info!(
                "{} starting companion reverse bridge WS, Android IP: {}, remote={}:{} local=127.0.0.1:80",
                NAME,
                addr.ip(),
                addr.ip(),
                COMP_APP_TCP_PORT_WS
            );
            // FIXME use port configured by user for webserver
            // or ignore when webserver disabled...
            tcp_bridge(
                "WS",
                &format!("{}:{}", addr.ip(), COMP_APP_TCP_PORT_WS),
                "127.0.0.1:80",
                c,
                false,
            )
            .await;
        });

        let c = cancel.clone();
        tokio::spawn(async move {
            info!(
                "{} starting companion reverse bridge SWUPDATE, Android IP: {}, remote={}:{} local=127.0.0.1:8080",
                NAME,
                addr.ip(),
                addr.ip(),
                COMP_APP_TCP_PORT_SWUPDATE
            );
            // FIXME use port configured by user for webserver
            // or ignore when webserver disabled...
            tcp_bridge(
                "SWUPDATE",
                &format!("{}:{}", addr.ip(), COMP_APP_TCP_PORT_SWUPDATE),
                "127.0.0.1:8080",
                c,
                true,
            )
            .await;
        });

        debug!(
            "{} media reverse bridges are opened on demand through /media-taps/:endpoint_id/open",
            NAME
        );
    } else {
        debug!(
            "{} skipping companion reverse tcp_bridge for non-MD client ({})",
            NAME, addr
        );
    }

    // disable Nagle algorithm, so segments are always sent as soon as possible,
    // even if there is only a small amount of data
    stream.set_nodelay(true)?;
    set_phone_socket_priority(&stream);

    Ok((stream, addr, cancel))
}
};}

#[cfg(feature = "io-uring")]
impl_tcp_wait_for_connection!(&mut tokio_uring::net::TcpListener, TcpStream);

#[cfg(not(feature = "io-uring"))]
impl_tcp_wait_for_connection!(&tokio::net::TcpListener, TokioTcpStream);

/// Connects to Android Auto Head Unit Server directly on the MD/phone side.
/// This is used only when `aa_server_tcp_addr` is set. It intentionally does
/// not start the companion reverse TCP bridges, because there is no inbound
/// phone client address in this mode.
async fn tcp_connect_to_aa_server(addr: &str) -> Result<NativeTcpStream> {
    let addr = addr.trim();
    let socket_addr: SocketAddr = addr.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid aa_server_tcp_addr {addr:?}: {e}"),
        )
    })?;

    info!(
        "{} 🛰️ MD direct TCP: connecting to Android Auto Head Unit Server at <u>{}</u>...",
        NAME, socket_addr
    );

    let stream = match timeout(TCP_CLIENT_TIMEOUT, tcp_connect!(socket_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            error!(
                "{} 📵 MD direct TCP: connect failed to <u>{}</u>: {}",
                NAME, socket_addr, e
            );
            return Err(Box::new(e));
        }
        Err(e) => {
            let err = std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("MD direct TCP connect timeout to {socket_addr}: {e}"),
            );
            error!("{} 📵 {}", NAME, err);
            return Err(Box::new(err));
        }
    };

    stream.set_nodelay(true)?;
    set_phone_socket_priority(&stream);
    info!(
        "{} 📳 MD direct TCP: connected to Android Auto Head Unit Server at <u>{}</u>",
        NAME, socket_addr
    );

    Ok(stream)
}

/// Phone refreshes in a row after a failed early version exchange or TLS handshake, before
/// falling back to a full restart.
#[cfg(not(feature = "io-uring"))]
const MAX_EARLY_PHONE_REFRESHES: u32 = 3;

/// Whether a failed early version exchange or TLS handshake may reconnect only the phone
/// (AppConfig::early_md_refresh_secs) instead of asking main.rs for a full restart. Before the
/// car has started the accessory (the caller checks that), main.rs is still in the USB wait and
/// would see a restart request only when that wait ends: minutes with the long waits these
/// options need.
#[cfg(not(feature = "io-uring"))]
fn early_failure_can_refresh(config: &crate::config::AppConfig, refreshes: u32) -> bool {
    config.early_md_refresh_secs > 0
        && refreshes < MAX_EARLY_PHONE_REFRESHES
        && !config.bt_wireless_proxy
        && config.wired.is_none()
        && !config.change_usb_order
}

/// Early version exchange (see AppConfig::early_version_exchange): send the phone our own
/// VERSION_REQUEST right after its TCP connection arrives and return its VERSION_RESPONSE,
/// which the MD proxy later hands to the car as the answer to the car's own request.
#[cfg(not(feature = "io-uring"))]
async fn early_version_exchange(
    stream: &mut TokioTcpStream,
    config: &crate::config::AppConfig,
) -> Result<Packet> {
    use crate::mitm::{FRAME_TYPE_MASK, HEADER_LENGTH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let version = crate::mitm::LAST_HU_VERSION.load(Ordering::Relaxed);
    let mut request =
        crate::mitm::build_raw_version_request((version >> 16) as u16, version as u16);
    crate::mitm::maybe_override_raw_control_protocol_version(
        ProxyType::MobileDevice,
        "early version exchange",
        &mut request,
        config,
    );
    let mut frame = vec![
        request.channel,
        request.flags,
        0,
        request.payload.len() as u8,
    ];
    frame.extend_from_slice(&request.payload);
    let started = Instant::now();
    stream.write_all(&frame).await?;
    info!(
        "{} 🤝 early version exchange: sent the phone {}",
        NAME,
        crate::mitm::describe_raw_version_frame(&request)
    );

    let reply = timeout(Duration::from_secs(5), async {
        let mut header = [0u8; HEADER_LENGTH];
        stream.read_exact(&mut header).await?;
        let (channel, flags) = (header[0], header[1]);
        if flags & FRAME_TYPE_MASK != FRAME_TYPE_MASK {
            return Err(io::Error::other(format!(
                "phone sent a fragmented frame (flags {:#04x})",
                flags
            )));
        }
        let mut payload = vec![0u8; u16::from_be_bytes([header[2], header[3]]) as usize];
        stream.read_exact(&mut payload).await?;
        Ok::<Packet, io::Error>(Packet {
            channel,
            flags,
            final_length: None,
            payload,
        })
    })
    .await
    .map_err(|_| "no reply from the phone within 5 s")??;

    match crate::mitm::raw_version_frame(&reply) {
        Some(v) if !v.is_request => {
            info!(
                "{} 🤝 early version exchange: phone replied {} after {} ms",
                NAME,
                crate::mitm::describe_raw_version_frame(&reply),
                started.elapsed().as_millis()
            );
            Ok(reply)
        }
        _ => Err(format!(
            "unexpected reply from the phone: {}",
            crate::mitm::describe_raw_version_frame(&reply)
        )
        .into()),
    }
}

/// Resolves when the phone's socket is closed (true) or has data waiting (false).
#[cfg(not(feature = "io-uring"))]
async fn phone_socket_closed(stream: Option<&TokioTcpStream>) -> bool {
    let Some(stream) = stream else {
        return true;
    };
    let mut byte = [0u8; 1];
    match stream.peek(&mut byte).await {
        Ok(0) => true,
        Ok(_) => false,
        Err(_) => true,
    }
}

/// Resolves when the phone's socket is readable (keepalive); never resolves without a socket.
#[cfg(not(feature = "io-uring"))]
async fn phone_readable(stream: Option<&TokioTcpStream>) -> std::io::Result<()> {
    match stream {
        Some(stream) => stream.readable().await,
        None => std::future::pending().await,
    }
}

/// Writes all of `data` to the phone through a shared reference (keepalive).
#[cfg(not(feature = "io-uring"))]
async fn phone_write_all(stream: &TokioTcpStream, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(feature = "io-uring"))]
fn keepalive_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Phone keepalive state while waiting for the car (see AppConfig::early_md_keepalive_secs).
#[cfg(not(feature = "io-uring"))]
struct PhoneKeepalive {
    buf: Vec<u8>,
    /// What the phone sent besides pings (after an early AUTH_COMPLETE: its
    /// SERVICE_DISCOVERY_REQUEST), decrypted, for the MD proxy to pass on to the car.
    held: Vec<Packet>,
    byebye_acked: bool,
    sent: u64,
    pongs: u64,
    last_answer: Instant,
}

#[cfg(not(feature = "io-uring"))]
impl PhoneKeepalive {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            held: Vec::new(),
            byebye_acked: false,
            sent: 0,
            pongs: 0,
            last_answer: Instant::now(),
        }
    }

    /// A ping frame for the phone, encrypted on the early TLS session.
    fn frame(
        tls: &mut (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
        response: bool,
    ) -> Result<Vec<u8>> {
        crate::mitm::early_md_ping_frame(&mut tls.0, &mut tls.1, response, keepalive_timestamp())
    }

    async fn ping(
        &mut self,
        stream: &TokioTcpStream,
        tls: &mut (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
    ) -> Result<()> {
        let frame = Self::frame(tls, false)?;
        phone_write_all(stream, &frame).await?;
        self.sent += 1;
        Ok(())
    }

    /// Reads what the phone sent and handles every complete frame. Ok(false): the phone closed.
    async fn read(
        &mut self,
        stream: &TokioTcpStream,
        tls: &mut (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
    ) -> Result<bool> {
        let mut tmp = [0u8; 4096];
        match stream.try_read(&mut tmp) {
            Ok(0) => return Ok(false),
            Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(true),
            Err(e) => return Err(e.into()),
        }
        loop {
            if self.buf.len() < crate::mitm::HEADER_LENGTH {
                return Ok(true);
            }
            let flags = self.buf[1];
            if flags & crate::mitm::FRAME_TYPE_MASK != crate::mitm::FRAME_TYPE_MASK {
                return Err(format!(
                    "phone sent a fragmented frame during the keepalive (flags {:#04x})",
                    flags
                )
                .into());
            }
            let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            if self.buf.len() < crate::mitm::HEADER_LENGTH + len {
                return Ok(true);
            }
            let frame: Vec<u8> = self.buf.drain(..crate::mitm::HEADER_LENGTH + len).collect();
            let channel = frame[0];
            let payload = &frame[crate::mitm::HEADER_LENGTH..];
            let plain = if flags & crate::mitm::ENCRYPTED == crate::mitm::ENCRYPTED {
                crate::mitm::early_md_decrypt(&mut tls.0, &mut tls.1, flags, payload)?
            } else {
                payload.to_vec()
            };
            let msg = if plain.len() >= 2 {
                u16::from_be_bytes([plain[0], plain[1]])
            } else {
                0
            };
            match (channel, msg) {
                (0, 0x000C) => {
                    self.pongs += 1;
                    self.last_answer = Instant::now();
                    if self.pongs == 1 {
                        info!(
                            "{} 💓 phone answered the first keepalive ping; keeping it connected until the car asks",
                            NAME
                        );
                    }
                }
                (0, 0x0010) => {
                    self.byebye_acked = true;
                }
                (0, 0x000B) => {
                    self.last_answer = Instant::now();
                    let reply = Self::frame(tls, true)?;
                    phone_write_all(stream, &reply).await?;
                }
                _ => {
                    info!(
                        "{} 💓 phone sent channel {} message {:#06x} ({} bytes) during the keepalive; holding it for the car",
                        NAME,
                        channel,
                        msg,
                        plain.len()
                    );
                    self.held.push(Packet {
                        channel,
                        flags,
                        final_length: None,
                        payload: plain,
                    });
                }
            }
        }
    }

    /// Before a phone refresh: tell the phone its session is over (BYEBYE_REQUEST) and wait
    /// briefly for its BYEBYE_RESPONSE, so it starts the next session at once instead of
    /// ignoring Bluetooth for minutes after a connection that just vanished.
    async fn byebye(
        &mut self,
        stream: &TokioTcpStream,
        tls: &mut (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
    ) {
        let frame = match crate::mitm::early_md_byebye_frame(&mut tls.0, &mut tls.1) {
            Ok(frame) => frame,
            Err(e) => {
                warn!("{} 👋 bye-bye frame failed: {}", NAME, e);
                return;
            }
        };
        if let Err(e) = phone_write_all(stream, &frame).await {
            info!("{} 👋 couldn't send the phone BYEBYE_REQUEST: {}", NAME, e);
            return;
        }
        let until = Instant::now() + Duration::from_millis(1500);
        while !self.byebye_acked && Instant::now() < until {
            match timeout(until - Instant::now(), stream.readable()).await {
                Ok(Ok(())) => match self.read(stream, tls).await {
                    Ok(true) => {}
                    _ => break,
                },
                _ => break,
            }
        }
        info!(
            "{} 👋 sent the phone BYEBYE_REQUEST before reconnecting it ({})",
            NAME,
            if self.byebye_acked {
                "it confirmed"
            } else {
                "no answer"
            }
        );
    }

    /// Before handing the phone to the proxy: wait briefly for the answers to pings in flight,
    /// so no half-read frame is left behind.
    async fn drain(
        &mut self,
        stream: &TokioTcpStream,
        tls: &mut (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
    ) {
        let until = Instant::now() + Duration::from_millis(600);
        while (self.pongs < self.sent || !self.buf.is_empty()) && Instant::now() < until {
            match timeout(until - Instant::now(), stream.readable()).await {
                Ok(Ok(())) => match self.read(stream, tls).await {
                    Ok(true) => {}
                    _ => break,
                },
                _ => break,
            }
        }
        if !self.buf.is_empty() {
            warn!(
                "{} 💓 {} bytes of a phone frame were left after the keepalive",
                NAME,
                self.buf.len()
            );
        }
        info!(
            "{} 💓 keepalive done: {} pings sent, {} answered",
            NAME, self.sent, self.pongs
        );
    }
}

pub async fn io_loop(
    need_restart: BroadcastSender<Option<Action>>,
    tcp_start: Arc<Notify>,
    tcp_phone_connected: Arc<Notify>,
    tcp_phone_connection_seq: Arc<AtomicU64>,
    config: SharedConfig,
    tx: Arc<Mutex<Option<Sender<Packet>>>>,
    sensor_channel: Arc<Mutex<Option<u8>>>,
    input_channel: Arc<Mutex<Option<u8>>>,
    last_battery: Arc<RwLock<Option<BatteryData>>>,
    battery_runtime: BatteryRuntime,
    last_speed: Arc<RwLock<Option<i32>>>,
    last_service_discovery_response: SharedServiceDiscoveryResponse,
    media_tap_endpoints: SharedMediaTapEndpoints,
    companion_ip: SharedCompanionIp,
    usb_connected: Arc<AtomicBool>,
    usb_accessory_ready: Arc<Notify>,
    phone_refresh: Arc<Notify>,
    hu_accessory: SharedAccessorySession,
    script_registry: Option<Arc<ScriptRegistry>>,
    ws_event_tx: BroadcastSender<ServerEvent>,
    shared_media_channels: SharedMediaChannels,
) -> Result<()> {
    #[cfg(feature = "io-uring")]
    let _ = &phone_refresh;
    let shared_config = config.clone();
    #[allow(unused_variables)]
    let (client_handler, ev_tx) = spawn_ev_client_task().await;

    // prepare/bind needed TCP listeners
    info!("{} 🛰️ Starting TCP server for MD...", NAME);
    let bind_addr = format!("0.0.0.0:{}", TCP_SERVER_PORT)
        .parse::<SocketAddr>()
        .unwrap();
    let mut md_listener = tcp_listener_bind!(TCP_SERVER_PORT);
    info!("{} 🛰️ MD TCP server bound to: <u>{}</u>", NAME, bind_addr);
    info!("{} 🛰️ Starting TCP server for DHU...", NAME);
    let bind_addr = format!("0.0.0.0:{}", TCP_DHU_PORT)
        .parse::<SocketAddr>()
        .unwrap();
    let mut dhu_listener = tcp_listener_bind!(TCP_DHU_PORT);
    info!("{} 🛰️ DHU TCP server bound to: <u>{}</u>", NAME, bind_addr);

    // Shared media tap sink registry. Static tap listeners are opened immediately
    // when media_dump_base_port is configured, then SDR processing binds channels
    // to the fixed offsets as sinks become available.
    let media_tap_startup_config = config.read().await.clone();
    if media_tap_startup_config.media_dump_base_port.is_some() && !media_tap_startup_config.mitm {
        error!("<red>media_dump_base_port is set but mitm = false — media tap disabled!</>");
    }
    let persistent_media_sinks: SharedMediaSinks = Arc::new(Mutex::new(HashMap::new()));
    let startup_media_base_port = if media_tap_startup_config.mitm {
        media_tap_startup_config.media_dump_base_port
    } else {
        None
    };
    let startup_aux_tap_slots = static_media_tap_aux_slot_count(&media_tap_startup_config);
    ensure_static_media_tap_listeners(
        persistent_media_sinks.clone(),
        startup_media_base_port,
        media_tap_startup_config.media_wait_for_live_idr,
        startup_aux_tap_slots,
    )
    .await;
    // Shared with AppState (see web::AppState::shared_media_channels) so the web UI
    // can pull a still frame from a channel's cached IDR for the margins preview.
    let persistent_media_channels: SharedMediaChannels = shared_media_channels;

    // Phone refreshes in a row after a failed early version exchange or TLS handshake.
    #[cfg(not(feature = "io-uring"))]
    let mut early_phone_refreshes: u32 = 0;
    // continue 'session is only used by the early phone code, which io-uring builds leave out.
    #[cfg_attr(feature = "io-uring", allow(unused_labels))]
    'session: loop {
        // reload new config
        let config = config.read().await.clone();

        if config.runtime_mitm_failed {
            warn!(
                "{} 🔄 running in <yellow>passthrough</> mode: MITM was disabled for the rest of this boot after an earlier SSL/certificate error",
                NAME
            );
        } else if !config.mitm {
            info!(
                "{} 🔄 running in <b>passthrough</> mode (MITM disabled in config)",
                NAME
            );
        } else {
            if !cfg!(feature = "openssl-backend")
                && config.tls_backend.trim().eq_ignore_ascii_case("openssl")
            {
                warn!(
                    "{} tls_backend = \"openssl\" needs a build with the <b>openssl-backend</> feature, using rustls",
                    NAME
                );
            }
            info!(
                "{} 🔐 running in <b><blue>MITM</> mode (TLS backend: <b><blue>{}</>)",
                NAME,
                TlsBackend::from_config(&config.tls_backend).as_str()
            );
        }

        // generate Durations from configured seconds
        let stats_interval = {
            if config.stats_interval == 0 {
                None
            } else {
                Some(Duration::from_secs(config.stats_interval.into()))
            }
        };
        let read_timeout = Duration::from_secs(config.timeout_secs.into());

        let mut client_mac: Option<MacAddress> = None;
        let mut md_tcp: Option<NativeTcpStream> = None;
        let mut md_usb = None; // type inferred from usb_stream::new()
        let mut hu_tcp: Option<NativeTcpStream> = None;
        let mut hu_ffs: Option<AccessorySession> = None;
        let mut usb_used = false;
        // CancellationToken for tcp_bridge tasks spawned for this session
        let mut bridge_cancel: Option<CancellationToken> = None;
        #[cfg(feature = "wasm-scripting")]
        let mut app_phone_ip: Option<IpAddr> = None;

        let aa_server_tcp_addr = config.aa_server_tcp_addr.trim().to_string();
        let aa_server_tcp_enabled = !aa_server_tcp_addr.is_empty();

        if aa_server_tcp_enabled {
            // Direct Android Auto Head Unit Server mode replaces the MD/phone-side
            // USB/Bluetooth/Wi-Fi transport only. Do not connect yet: open the
            // HU/DHU side first, then create a fresh MD TCP connection immediately
            // before starting the proxy so DHU's first version frame is not sent
            // over a stale idle socket.
            info!(
                "{} 🛰️ MD direct TCP mode enabled, delaying MD connect until HU/DHU is ready: <u>{}</u>",
                NAME, aa_server_tcp_addr
            );
            usb_connected.store(false, Ordering::Relaxed);
        } else if config.wired.is_some() {
            info!("{} 💤 waiting for USB or bluetooth handshake...", NAME);

            let wired_clone = config.wired.clone();
            let usb_future = async move {
                loop {
                    if let Ok(s) = usb_stream::new(wired_clone.clone()).await {
                        return s;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };

            tokio::select! {
                usb_res = usb_future => {
                    info!("{} 🔌 USB device connected, disabling wireless...", NAME);
                    usb_connected.store(true, Ordering::Relaxed);
                    usb_used = true;
                    md_usb = Some(usb_res);
                }
                _ = tcp_start.notified() => {
                    info!("{} 🛰️ MD TCP server: listening for phone connection...", NAME);
                    if let Ok((s, ip, cancel)) = tcp_wait_for_connection(
                            listener_ref!(md_listener),
                            true,
                            media_tap_endpoints.clone(),
                            companion_ip.clone(),
                        )
                        .await {
                        md_tcp = Some(s);
                        client_mac = mac_from_ipv4(ip).await.unwrap_or(None);
                        bridge_cancel = Some(cancel);
                        #[cfg(feature = "wasm-scripting")]
                        { app_phone_ip = Some(ip.ip()); }
                        let seq = tcp_phone_connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
                        info!(
                            "{} 🧪 bt-wireless-proxy car-wifi-mitm: PHONE TCP accepted on MD listener; commit barrier seq={}",
                            NAME,
                            seq
                        );
                        tcp_phone_connected.notify_one();
                    } else {
                        let _ = need_restart.send(None);
                        continue;
                    }
                }
            }
        } else {
            info!("{} 💤 waiting for bluetooth handshake...", NAME);
            tcp_start.notified().await;

            info!(
                "{} 🛰️ MD TCP server: listening for phone connection...",
                NAME
            );
            if let Ok((s, ip, cancel)) = tcp_wait_for_connection(
                listener_ref!(md_listener),
                true,
                media_tap_endpoints.clone(),
                companion_ip.clone(),
            )
            .await
            {
                md_tcp = Some(s);
                // Get MAC address of the connected client for later disassociation
                client_mac = mac_from_ipv4(ip).await.unwrap_or(None);
                usb_connected.store(false, Ordering::Relaxed);
                bridge_cancel = Some(cancel);
                #[cfg(feature = "wasm-scripting")]
                {
                    app_phone_ip = Some(ip.ip());
                }
                let seq = tcp_phone_connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
                info!(
                    "{} 🧪 bt-wireless-proxy car-wifi-mitm: PHONE TCP accepted on MD listener; commit barrier seq={}",
                    NAME,
                    seq
                );
                tcp_phone_connected.notify_one();
            } else {
                // notify main loop to restart
                let _ = need_restart.send(None);
                continue;
            }
        }

        // Wait for the car before talking to the phone (see AppConfig::early_md_wait_for_car).
        // The phone waits a long time on an idle connection, but only ~10 s after each
        // handshake step, so start the version exchange and TLS when the car asks for
        // Android Auto. A phone that drops the idle connection meanwhile is reconnected.
        #[allow(unused_mut)]
        let mut accessory_already_ready = false;
        #[cfg(not(feature = "io-uring"))]
        {
            if config.early_md_wait_for_car
                && config.early_version_exchange
                && !aa_server_tcp_enabled
                && !config.bt_wireless_proxy
                && config.wired.is_none()
                && !config.change_usb_order
                && md_tcp.is_some()
            {
                const MAX_IDLE_REFRESHES: u32 = 8;
                let mut refreshes: u32 = 0;
                let mut phone_since = Instant::now();
                let mut deadline = phone_since + crate::usb_functionfs::accessory_ready_timeout();
                let mut watch_socket = true;
                info!(
                    "{} ⏳ phone connected; holding the version exchange until the car asks for Android Auto",
                    NAME
                );
                loop {
                    tokio::select! {
                        _ = crate::usb_functionfs::car_aoa_requested().notified() => {
                            info!(
                                "{} 🚗 car asked for Android Auto {:.1}s after the phone connected: starting the phone exchange",
                                NAME,
                                phone_since.elapsed().as_secs_f32()
                            );
                            break;
                        }
                        _ = usb_accessory_ready.notified() => {
                            info!(
                                "{} 🚗 USB accessory ready {:.1}s after the phone connected: starting the phone exchange",
                                NAME,
                                phone_since.elapsed().as_secs_f32()
                            );
                            accessory_already_ready = true;
                            break;
                        }
                        _ = tokio::time::sleep_until(deadline.into()) => {
                            warn!(
                                "{} ⏳ the car hasn't asked for Android Auto; starting the phone exchange anyway",
                                NAME
                            );
                            break;
                        }
                        closed = phone_socket_closed(md_tcp.as_ref()), if watch_socket => {
                            if !closed {
                                // the phone sent data unasked: stop peeking, keep waiting
                                watch_socket = false;
                                continue;
                            }
                            let idle_for = phone_since.elapsed().as_secs_f32();
                            if let Some(cancel) = bridge_cancel.take() {
                                cancel.cancel();
                            }
                            drop(md_tcp.take());
                            if let Some(mac) = client_mac.take() {
                                let _ = Command::new("/usr/bin/hostapd_cli")
                                    .args(&["disassociate", &mac.to_string()])
                                    .spawn();
                            }
                            if config.early_md_refresh_secs == 0 || refreshes >= MAX_IDLE_REFRESHES {
                                error!(
                                    "{} 🔴 phone dropped its idle connection after {:.1}s waiting for the car (refreshes used: {})",
                                    NAME, idle_for, refreshes
                                );
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                let _ = need_restart.send(None);
                                continue 'session;
                            }
                            refreshes += 1;
                            info!(
                                "{} 🔁 phone dropped its idle connection after {:.1}s waiting for the car: reconnecting only the phone (refresh {}/{})",
                                NAME, idle_for, refreshes, MAX_IDLE_REFRESHES
                            );
                            phone_refresh.notify_one();
                            let wait = Duration::from_secs(150);
                            let accepted = timeout(wait, async {
                                tcp_start.notified().await;
                                info!(
                                    "{} 🛰️ MD TCP server: listening for the refreshed phone connection...",
                                    NAME
                                );
                                tcp_wait_for_connection(
                                    listener_ref!(md_listener),
                                    true,
                                    media_tap_endpoints.clone(),
                                    companion_ip.clone(),
                                )
                                .await
                            })
                            .await;
                            let (stream, ip, cancel) = match accepted {
                                Ok(Ok(v)) => v,
                                Ok(Err(e)) => {
                                    error!("{} 🔴 refreshed phone never connected: {}", NAME, e);
                                    let _ = need_restart.send(None);
                                    continue 'session;
                                }
                                Err(_) => {
                                    error!(
                                        "{} 🔴 refreshed phone never connected within {:?}",
                                        NAME, wait
                                    );
                                    let _ = need_restart.send(None);
                                    continue 'session;
                                }
                            };
                            md_tcp = Some(stream);
                            client_mac = mac_from_ipv4(ip).await.unwrap_or(None);
                            bridge_cancel = Some(cancel);
                            let seq = tcp_phone_connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
                            info!(
                                "{} 🔁 phone back on an idle connection (seq={}); still waiting for the car",
                                NAME, seq
                            );
                            tcp_phone_connected.notify_one();
                            phone_since = Instant::now();
                            deadline = phone_since + crate::usb_functionfs::accessory_ready_timeout();
                            watch_socket = true;
                        }
                    }
                }
            }
        }

        // Early version exchange (see AppConfig::early_version_exchange): ask the phone for
        // its version now, before waiting on the car, and keep the reply for the MD proxy.
        #[allow(unused_mut)]
        let mut early_version_response: Option<Packet> = None;
        #[cfg(not(feature = "io-uring"))]
        {
            if config.early_version_exchange && !aa_server_tcp_enabled {
                if let Some(stream) = md_tcp.as_mut() {
                    match early_version_exchange(stream, &config).await {
                        Ok(reply) => early_version_response = Some(reply),
                        Err(e) => {
                            error!(
                                "{} 🔴 early version exchange with the phone failed: {}",
                                NAME, e
                            );
                            if let Some(cancel) = bridge_cancel.take() {
                                cancel.cancel();
                            }
                            drop(md_tcp.take());
                            if let Some(mac) = client_mac {
                                let _ = Command::new("/usr/bin/hostapd_cli")
                                    .args(&["disassociate", &mac.to_string()])
                                    .spawn();
                            }
                            if early_failure_can_refresh(&config, early_phone_refreshes)
                                && hu_accessory.lock().await.is_none()
                            {
                                early_phone_refreshes += 1;
                                info!(
                                    "{} 🔁 reconnecting only the phone after the failed version exchange (refresh {}/{})",
                                    NAME, early_phone_refreshes, MAX_EARLY_PHONE_REFRESHES
                                );
                                phone_refresh.notify_one();
                                continue;
                            }
                            early_phone_refreshes = 0;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            let _ = need_restart.send(None);
                            continue;
                        }
                    }
                }
            }
        }

        // Early phone-side TLS (see AppConfig::early_md_tls): finish the MITM's TLS handshake
        // with the phone now too, so the phone never waits on a car that starts late.
        // With the keepalive on (AppConfig::early_md_keepalive_secs), the phone also gets
        // AUTH_COMPLETE right away: it ignores pings until then.
        #[allow(unused_mut)]
        let mut early_md_tls: Option<(crate::ssl::AaConnection, crate::ssl::SslMemBuf)> = None;
        // Some(..) once the phone got AUTH_COMPLETE early: what it sent since, for the car.
        #[allow(unused_mut)]
        let mut early_md_held: Option<Vec<Packet>> = None;
        #[cfg(not(feature = "io-uring"))]
        {
            if config.early_md_tls
                && config.mitm
                && !config.runtime_mitm_failed
                && early_version_response.is_some()
            {
                if let Some(stream) = md_tcp.as_mut() {
                    match crate::mitm::early_md_tls_handshake(stream, &config).await {
                        Ok(tls) => {
                            early_md_tls = Some(tls);
                            early_phone_refreshes = 0;
                            if config.early_md_keepalive_secs > 0 {
                                use tokio::io::AsyncWriteExt;
                                match crate::mitm::early_md_auth_complete_frame() {
                                    Ok(frame) => match stream.write_all(&frame).await {
                                        Ok(()) => {
                                            early_md_held = Some(Vec::new());
                                            info!(
                                                "{} 🔐 sent the phone AUTH_COMPLETE early, so it answers pings while waiting for the car",
                                                NAME
                                            )
                                        }
                                        Err(e) => warn!(
                                            "{} 🔴 early AUTH_COMPLETE write failed: {}",
                                            NAME, e
                                        ),
                                    },
                                    Err(e) => {
                                        warn!("{} 🔴 early AUTH_COMPLETE frame failed: {}", NAME, e)
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            error!("{} 🔴 early phone TLS handshake failed: {}", NAME, e);
                            if let Some(cancel) = bridge_cancel.take() {
                                cancel.cancel();
                            }
                            drop(md_tcp.take());
                            if let Some(mac) = client_mac {
                                let _ = Command::new("/usr/bin/hostapd_cli")
                                    .args(&["disassociate", &mac.to_string()])
                                    .spawn();
                            }
                            if early_failure_can_refresh(&config, early_phone_refreshes)
                                && hu_accessory.lock().await.is_none()
                            {
                                early_phone_refreshes += 1;
                                info!(
                                    "{} 🔁 reconnecting only the phone after the failed TLS handshake (refresh {}/{})",
                                    NAME, early_phone_refreshes, MAX_EARLY_PHONE_REFRESHES
                                );
                                phone_refresh.notify_one();
                                continue;
                            }
                            early_phone_refreshes = 0;
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            let _ = need_restart.send(None);
                            continue;
                        }
                    }
                }
            }
        }

        let bt_car_wifi_mitm_hu_tcp = config.bt_wireless_proxy
            && matches!(
                config
                    .bt_wireless_proxy_mode
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "car-wifi-mitm" | "wifi-mitm"
            );

        if config.dhu || bt_car_wifi_mitm_hu_tcp {
            if bt_car_wifi_mitm_hu_tcp && !config.dhu {
                info!(
                    "{} 🧪 bt-wireless-proxy car-wifi-mitm: using DHU TCP listener as the HU-side endpoint for the normal MITM path",
                    NAME
                );
            }
            info!(
                "{} 🛰️ DHU TCP server: listening for `Desktop Head Unit` connection...",
                NAME
            );
            if let Ok((s, _, _)) = tcp_wait_for_connection(
                listener_ref!(dhu_listener),
                false,
                media_tap_endpoints.clone(),
                companion_ip.clone(),
            )
            .await
            {
                hu_tcp = Some(s);
            } else {
                // notify main loop to restart
                let _ = need_restart.send(None);
                continue;
            }
        } else {
            // The USB gadget switch to accessory mode (done by tokio_main /
            // usb_functionfs.rs) runs concurrently on a separate runtime and can
            // take a couple of seconds. Taking the accessory session before that
            // switch completes means no bytes ever reach the real UDC, which
            // trips the stall-detection timeout above every single session.
            // Wait for the "switched" signal first, bounded so a failed/skipped
            // gadget switch elsewhere can't hang this loop forever (8 s by default, below the
            // transfer-stall timeout; longer with longer configured USB waits).
            #[allow(unused_mut)]
            let mut accessory_waited = accessory_already_ready;
            // Phone refresh (see AppConfig::early_md_refresh_secs): while the car is slow to
            // start the accessory, keep the phone side fresh. When the phone has been idle
            // after its TLS handshake for too long, or closes its socket, drop only the phone
            // side and ask the main loop for a new Bluetooth handshake; the USB side stays up.
            #[cfg(not(feature = "io-uring"))]
            {
                let refresh_interval =
                    crate::config::early_md_refresh_interval(config.early_md_refresh_secs)
                        .unwrap_or_default();
                if !refresh_interval.is_zero()
                    && !accessory_waited
                    && early_md_tls.is_some()
                    && !config.bt_wireless_proxy
                    && config.wired.is_none()
                    && !config.change_usb_order
                {
                    accessory_waited = true;
                    const MAX_PHONE_REFRESHES: u32 = 8;
                    let mut refreshes: u32 = 0;
                    let mut phone_ready_at = Instant::now();
                    let mut deadline =
                        phone_ready_at + crate::usb_functionfs::accessory_ready_timeout();
                    let mut watch_socket = true;
                    let keepalive_interval =
                        crate::config::early_md_keepalive_interval(config.early_md_keepalive_secs);
                    let keepalive_on = keepalive_interval.is_some();
                    let keepalive_interval = keepalive_interval.unwrap_or(Duration::from_secs(1));
                    let mut keepalive = PhoneKeepalive::new();
                    let mut ping_tick = tokio::time::interval(keepalive_interval);
                    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        let refresh_at = phone_ready_at + refresh_interval;
                        let can_refresh = refreshes < MAX_PHONE_REFRESHES;
                        let reason: &str = tokio::select! {
                            _ = usb_accessory_ready.notified() => break,
                            _ = ping_tick.tick(), if keepalive_on && can_refresh => {
                                if keepalive.last_answer.elapsed() > 5 * keepalive_interval {
                                    "stopped answering keepalive pings"
                                } else {
                                    let (Some(stream), Some(tls)) =
                                        (md_tcp.as_ref(), early_md_tls.as_mut())
                                    else {
                                        break;
                                    };
                                    match keepalive.ping(stream, tls).await {
                                        Ok(()) => continue,
                                        Err(e) => {
                                            warn!("{} 💓 keepalive ping failed: {}", NAME, e);
                                            "failed a keepalive ping"
                                        }
                                    }
                                }
                            }
                            r = phone_readable(md_tcp.as_ref()), if keepalive_on && can_refresh => {
                                let (Some(stream), Some(tls)) =
                                    (md_tcp.as_ref(), early_md_tls.as_mut())
                                else {
                                    break;
                                };
                                match r {
                                    Ok(()) => match keepalive.read(stream, tls).await {
                                        Ok(true) => continue,
                                        Ok(false) => "closed its connection",
                                        Err(e) => {
                                            warn!("{} 💓 keepalive read failed: {}", NAME, e);
                                            "broke the keepalive"
                                        }
                                    },
                                    Err(_) => "closed its connection",
                                }
                            }
                            _ = tokio::time::sleep_until(deadline.into()) => {
                                warn!(
                                    "{} ⏳ Timed out waiting for USB gadget accessory-switch signal; checking anyway",
                                    NAME
                                );
                                break;
                            }
                            _ = tokio::time::sleep_until(refresh_at.into()), if can_refresh && !keepalive_on => "idle too long",
                            closed = phone_socket_closed(md_tcp.as_ref()), if watch_socket && can_refresh && !keepalive_on => {
                                if closed {
                                    "closed its connection"
                                } else {
                                    // the phone sent data: stop peeking, rely on the timer
                                    watch_socket = false;
                                    continue;
                                }
                            }
                        };
                        if let (Some(stream), Some(tls)) = (md_tcp.as_ref(), early_md_tls.as_mut())
                        {
                            keepalive.byebye(stream, tls).await;
                        }
                        refreshes += 1;
                        info!(
                            "{} 🔁 phone {} {:.1}s after it connected and the car hasn't started Android Auto: reconnecting only the phone (refresh {}/{})",
                            NAME,
                            reason,
                            phone_ready_at.elapsed().as_secs_f32(),
                            refreshes,
                            MAX_PHONE_REFRESHES
                        );
                        if let Some(cancel) = bridge_cancel.take() {
                            cancel.cancel();
                        }
                        drop(early_md_tls.take());
                        drop(early_version_response.take());
                        drop(md_tcp.take());
                        if let Some(mac) = client_mac.take() {
                            let _ = Command::new("/usr/bin/hostapd_cli")
                                .args(&["disassociate", &mac.to_string()])
                                .spawn();
                        }
                        // A reconnected phone that drops right away is retried here (counting
                        // as a refresh) rather than restarting everything: a full restart waits
                        // for the USB side, which leaves the phone unconnected for minutes.
                        let (stream, (reply, tls)) = loop {
                            phone_refresh.notify_one();

                            let wait = Duration::from_secs(150);
                            let accepted = timeout(wait, async {
                                tcp_start.notified().await;
                                info!(
                                    "{} 🛰️ MD TCP server: listening for the refreshed phone connection...",
                                    NAME
                                );
                                tcp_wait_for_connection(
                                    listener_ref!(md_listener),
                                    true,
                                    media_tap_endpoints.clone(),
                                    companion_ip.clone(),
                                )
                                .await
                            })
                            .await;
                            let (mut stream, ip, cancel) = match accepted {
                                Ok(Ok(v)) => v,
                                Ok(Err(e)) => {
                                    error!("{} 🔴 refreshed phone never connected: {}", NAME, e);
                                    let _ = need_restart.send(None);
                                    continue 'session;
                                }
                                Err(_) => {
                                    error!(
                                        "{} 🔴 refreshed phone never connected within {:?}",
                                        NAME, wait
                                    );
                                    let _ = need_restart.send(None);
                                    continue 'session;
                                }
                            };
                            client_mac = mac_from_ipv4(ip).await.unwrap_or(None);
                            bridge_cancel = Some(cancel);
                            let seq = tcp_phone_connection_seq.fetch_add(1, Ordering::Relaxed) + 1;
                            info!(
                                "{} 🔁 refreshed phone TCP accepted; commit barrier seq={}",
                                NAME, seq
                            );
                            tcp_phone_connected.notify_one();

                            let step: Result<(
                                Packet,
                                (crate::ssl::AaConnection, crate::ssl::SslMemBuf),
                            )> = async {
                                let reply = early_version_exchange(&mut stream, &config).await?;
                                let tls = crate::mitm::early_md_tls_handshake(&mut stream, &config)
                                    .await?;
                                if config.early_md_keepalive_secs > 0 {
                                    use tokio::io::AsyncWriteExt;
                                    let frame = crate::mitm::early_md_auth_complete_frame()?;
                                    stream.write_all(&frame).await?;
                                    info!(
                                        "{} 🔐 sent the refreshed phone AUTH_COMPLETE early",
                                        NAME
                                    );
                                }
                                Ok((reply, tls))
                            }
                            .await;
                            match step {
                                Ok(v) => break (stream, v),
                                Err(e) => {
                                    error!(
                                        "{} 🔴 refreshed phone failed the version/TLS exchange: {}",
                                        NAME, e
                                    );
                                    if let Some(cancel) = bridge_cancel.take() {
                                        cancel.cancel();
                                    }
                                    drop(stream);
                                    if let Some(mac) = client_mac.take() {
                                        let _ = Command::new("/usr/bin/hostapd_cli")
                                            .args(&["disassociate", &mac.to_string()])
                                            .spawn();
                                    }
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    if refreshes >= MAX_PHONE_REFRESHES {
                                        let _ = need_restart.send(None);
                                        continue 'session;
                                    }
                                    refreshes += 1;
                                    info!(
                                        "{} 🔁 reconnecting the phone again (refresh {}/{})",
                                        NAME, refreshes, MAX_PHONE_REFRESHES
                                    );
                                }
                            }
                        };
                        early_md_held = (config.early_md_keepalive_secs > 0).then(Vec::new);
                        early_version_response = Some(reply);
                        early_md_tls = Some(tls);
                        md_tcp = Some(stream);
                        info!(
                            "{} 🔁 phone refreshed and ready again; still waiting for the car",
                            NAME
                        );
                        phone_ready_at = Instant::now();
                        deadline =
                            phone_ready_at + crate::usb_functionfs::accessory_ready_timeout();
                        watch_socket = true;
                        keepalive = PhoneKeepalive::new();
                        ping_tick.reset();
                    }
                    if keepalive_on && keepalive.sent > 0 {
                        if let (Some(stream), Some(tls)) = (md_tcp.as_ref(), early_md_tls.as_mut())
                        {
                            keepalive.drain(stream, tls).await;
                        }
                    }
                    if let Some(held) = early_md_held.as_mut() {
                        held.append(&mut keepalive.held);
                    }
                }
            }
            if !accessory_waited
                && timeout(
                    crate::usb_functionfs::accessory_ready_timeout(),
                    usb_accessory_ready.notified(),
                )
                .await
                .is_err()
            {
                warn!(
                    "{} ⏳ Timed out waiting for USB gadget accessory-switch signal; checking anyway",
                    NAME
                );
            }

            match hu_accessory.lock().await.take() {
                Some(session) => {
                    info!("{} 🔌 Using FunctionFS accessory session", NAME);
                    hu_ffs = Some(session);
                }
                None => {
                    error!(
                        "{} 🔴 No USB accessory session available (gadget setup failed)",
                        NAME
                    );
                    // Mirrors the delay the old EBUSY handling used: without it, the main
                    // loop immediately fires another BT handshake, causing rapid-fire
                    // "Connecting to Android Auto" notifications on the phone.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    // notify main loop to restart
                    let _ = need_restart.send(None);
                    continue;
                }
            }
        }

        if aa_server_tcp_enabled {
            match tcp_connect_to_aa_server(&aa_server_tcp_addr).await {
                Ok(s) => {
                    if let Ok(socket_addr) = aa_server_tcp_addr.parse::<SocketAddr>() {
                        *companion_ip.write().await = Some(socket_addr.ip());
                    }
                    md_tcp = Some(s);
                }
                Err(e) => {
                    error!(
                        "{} 🔴 MD direct TCP unavailable after HU/DHU became ready: {}",
                        NAME, e
                    );
                    let _ = need_restart.send(None);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            }
        }

        // Independent app services on inbound wireless sessions, or explicitly
        // opted-in DHU direct TCP lab sessions. Cancel with the AA session.
        #[cfg(feature = "wasm-scripting")]
        let app_cancel = CancellationToken::new();
        #[cfg(feature = "wasm-scripting")]
        let _app_guard = app_cancel.clone().drop_guard();
        #[cfg(feature = "wasm-scripting")]
        if config.mitm && !config.runtime_mitm_failed {
            let reverse_ip = if bridge_cancel.is_some() {
                app_phone_ip.filter(|ip| !ip.is_loopback())
            } else if config.app_services_direct_tcp_enabled
                && config.developer_mode
                && config.dhu
                && aa_server_tcp_enabled
            {
                aa_server_tcp_addr
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| addr.ip())
                    .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
            } else {
                None
            };
            if let (Some(registry), Some(ip)) = (script_registry.clone(), reverse_ip) {
                tokio::spawn(crate::app_services::run(registry, ip, app_cancel.clone()));
            }
        }
        info!("{} ♾️ Starting to proxy data between HU and MD...", NAME);
        let started = Instant::now();

        // `read` and `write` take owned buffers (more on that later), and
        // there's no "per-socket" buffer, so they actually take `&self`.
        // which means we don't need to split them into a read half and a
        // write half like we'd normally do with "regular tokio". Instead,
        // we can send a reference-counted version of it. also, since a
        // tokio-uring runtime is single-threaded, we can use `Rc` instead of
        // `Arc`.
        let file_bytes = Arc::new(AtomicUsize::new(0));
        let stream_bytes = Arc::new(AtomicUsize::new(0));

        let mut from_file;
        let mut from_stream;
        let mut reader_hu;
        let mut reader_md;
        // these will be used for cleanup
        #[cfg(feature = "io-uring")]
        let mut md_tcp_stream: Option<Rc<NativeTcpStream>> = None;
        #[cfg(not(feature = "io-uring"))]
        let mut md_tcp_stream: Option<Arc<Mutex<OwnedWriteHalf>>> = None;
        #[cfg(feature = "io-uring")]
        let mut hu_tcp_stream: Option<Rc<NativeTcpStream>> = None;
        #[cfg(not(feature = "io-uring"))]
        let mut hu_tcp_stream: Option<Arc<Mutex<OwnedWriteHalf>>> = None;

        // MITM/proxy mpsc channels:
        // Keep enough in-flight capacity so reader tasks do not stall under bursty
        // media traffic and starve control-channel forwarding.
        let (tx_hu, rx_md): (Sender<Packet>, Receiver<Packet>) = mpsc::channel(MITM_QUEUE_CAPACITY);
        let (tx_md, rx_hu): (Sender<Packet>, Receiver<Packet>) = mpsc::channel(MITM_QUEUE_CAPACITY);
        let (txr_hu, rxr_md): (Sender<Packet>, Receiver<Packet>) =
            mpsc::channel(MITM_QUEUE_CAPACITY);
        let (txr_md, rxr_hu): (Sender<Packet>, Receiver<Packet>) =
            mpsc::channel(MITM_QUEUE_CAPACITY);

        // selecting I/O device for reading and writing
        // and creating desired objects for proxy functions
        let hu_r;
        let md_r;
        let hu_w;
        let md_w;
        let mut usb_dev = None;

        #[cfg(feature = "io-uring")]
        {
            use crate::io_uring::IoDevice;
            use std::cell::RefCell;
            use std::marker::PhantomData;

            // MD transfer device
            if let Some(md) = md_usb {
                // MD over wired USB
                let (dev, usb_r, usb_w) = md;
                usb_dev = Some(dev);
                let usb_r = Rc::new(RefCell::new(usb_r));
                let usb_w = Rc::new(RefCell::new(usb_w));
                md_r = IoDevice::UsbReader(usb_r, PhantomData::<TcpStream>);
                md_w = IoDevice::UsbWriter(usb_w, PhantomData::<TcpStream>);
            } else {
                // MD using TCP stream (wireless)
                let md = Rc::new(md_tcp.unwrap());
                md_r = IoDevice::EndpointIo(md.clone());
                md_w = IoDevice::EndpointIo(md.clone());
                md_tcp_stream = Some(md.clone());
            }
            // HU transfer device: real USB-gadget FunctionFS mode isn't supported in
            // io-uring builds yet (main.rs refuses to start it — see
            // src/usb_functionfs.rs), so this arm only ever sees the TCP emulator.
            {
                // Head Unit Emulator via TCP
                let hu = Rc::new(hu_tcp.unwrap());
                hu_r = IoDevice::<TcpStream>::TcpStreamIo(hu.clone());
                hu_w = IoDevice::<TcpStream>::TcpStreamIo(hu.clone());
                hu_tcp_stream = Some(hu.clone());
            }
        }
        #[cfg(not(feature = "io-uring"))]
        {
            use crate::io_tokio::IoDevice;

            // MD transfer device
            if let Some(md) = md_usb {
                // MD over wired USB
                let (dev, usb_r, usb_w) = md;
                usb_dev = Some(dev);
                md_r = IoDevice::UsbReader(Arc::new(Mutex::new(usb_r)));
                md_w = IoDevice::UsbWriter(Arc::new(Mutex::new(usb_w)));
            } else {
                // MD using TCP stream (wireless)
                let stream = md_tcp.unwrap();
                let (read_half, write_half) = stream.into_split();
                md_r = IoDevice::TcpRead(Arc::new(Mutex::new(read_half)));
                let write_half = Arc::new(Mutex::new(write_half));
                md_w = IoDevice::TcpWrite(write_half.clone());

                // save for cleanup/shutdown later
                md_tcp_stream = Some(write_half);
            }
            // HU transfer device
            if let Some(hu) = hu_ffs {
                // HU connected via the FunctionFS accessory gadget
                hu_r = IoDevice::FfsReader(Arc::new(Mutex::new(hu.reader)));
                hu_w = IoDevice::FfsWriter(Arc::new(Mutex::new(hu.writer)));
            } else {
                // Head Unit Emulator via TCP
                let stream = hu_tcp.unwrap();
                let (read_half, write_half) = stream.into_split();
                hu_r = IoDevice::TcpRead(Arc::new(Mutex::new(read_half)));
                let write_half = Arc::new(Mutex::new(write_half));
                hu_w = IoDevice::TcpWrite(write_half.clone());

                // save for cleanup/shutdown later
                hu_tcp_stream = Some(write_half);
            }
        }

        // handling battery/input injection in JSON/REST
        if config.mitm {
            let mut tx_lock = tx.lock().await;
            *tx_lock = Some(tx_hu.clone());
            battery_runtime.start_session();
        }

        // dedicated reading threads:
        reader_hu = spawn!(endpoint_reader(hu_r, txr_hu, true));
        reader_md = spawn!(endpoint_reader(md_r, txr_md, false));
        // main processing threads:
        from_file = spawn!(proxy(
            ProxyType::HeadUnit,
            hu_w,
            file_bytes.clone(),
            tx_hu.clone(),
            rx_hu,
            rxr_md,
            shared_config.clone(),
            sensor_channel.clone(),
            input_channel.clone(),
            last_battery.clone(),
            last_speed.clone(),
            last_service_discovery_response.clone(),
            ev_tx.clone(),
            Some(tx_hu.clone()),
            script_registry.clone(),
            persistent_media_sinks.clone(),
            persistent_media_channels.clone(),
            media_tap_endpoints.clone(),
            ws_event_tx.clone(),
            None,
            None,
            None,
        ));
        from_stream = spawn!(proxy(
            ProxyType::MobileDevice,
            md_w,
            stream_bytes.clone(),
            tx_md.clone(),
            rx_md,
            rxr_hu,
            shared_config.clone(),
            sensor_channel.clone(),
            input_channel.clone(),
            last_battery.clone(),
            last_speed.clone(),
            last_service_discovery_response.clone(),
            ev_tx.clone(),
            Some(tx_md.clone()),
            script_registry.clone(),
            persistent_media_sinks.clone(),
            persistent_media_channels.clone(),
            media_tap_endpoints.clone(),
            ws_event_tx.clone(),
            early_version_response.take(),
            early_md_tls.take(),
            early_md_held.take(),
        ));

        // Thread for monitoring transfer
        let mut monitor = tokio::spawn(transfer_monitor(
            stats_interval,
            file_bytes,
            stream_bytes,
            read_timeout,
            shared_config.clone(),
        ));

        // Background task to interrupt wireless session if USB is plugged in
        let wired_clone = config.wired.clone();
        let mut usb_monitor = tokio::spawn(async move {
            if let Some(wired) = wired_clone {
                if !usb_used {
                    loop {
                        if usb_stream::is_present(&Some(wired.clone())) {
                            return Err("USB device detected during wireless session".into());
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            let pending: std::future::Pending<Result<()>> = std::future::pending();
            pending.await
        });

        // Stop as soon as one of them errors
        let res = tokio::try_join!(
            flatten(&mut reader_hu),
            flatten(&mut reader_md),
            flatten(&mut from_file),
            flatten(&mut from_stream),
            flatten(&mut monitor),
            flatten(&mut usb_monitor)
        );
        if let Err(e) = res {
            error!("{} 🔴 Connection error: {}", NAME, e);
            if let Some(dev) = usb_dev {
                info!("{} 🔌 Resetting USB device for next try...", NAME);
                let _ = dev.reset().await;
            }
        }

        battery_runtime.end_session();
        #[cfg(feature = "wasm-scripting")]
        app_cancel.cancel();
        // Cancel all tcp_bridge tasks spawned for this session before cleanup
        if let Some(cancel) = bridge_cancel.take() {
            cancel.cancel();
        }
        media_tap_endpoints.write().await.clear();

        // Make sure the reference count drops to zero and the socket is
        // freed by aborting both tasks (which both hold a `Rc<TcpStream>`
        // for each direction)
        reader_hu.abort();
        reader_md.abort();
        from_file.abort();
        from_stream.abort();
        monitor.abort();
        usb_monitor.abort();

        // Restore the console scanout and release all per-session DRM buffers before the
        // reconnect loop can configure another output.
        crate::drm_output::disable();

        // make sure TCP connections are closed before next connection attempts
        tcp_shutdown!(md_tcp_stream);
        tcp_shutdown!(hu_tcp_stream);

        // Disassociate a client from the WiFi AP.
        // Mainly needed when a button was used to switch to the next device,
        // or when the stop_on_disconnect option was used.
        // Otherwise, the WiFi/AA connection remains hanging and the phone
        // won't switch back to the regular WiFi.
        if let Some(mac) = client_mac {
            info!("{} disassociating WiFi client: {}", NAME, mac);

            let _ = Command::new("/usr/bin/hostapd_cli")
                .args(&["disassociate", &mac.to_string()])
                .spawn();
        }

        // set webserver context EV stuff to None
        let mut tx_lock = tx.lock().await;
        *tx_lock = None;
        let mut sc_lock = sensor_channel.lock().await;
        *sc_lock = None;
        let mut ic_lock = input_channel.lock().await;
        *ic_lock = None;
        // stop EV battery logger if neded
        if config.ev_battery_logger.is_some() {
            ev_tx.send(EvTaskCommand::Stop).await?;
        }

        info!(
            "{} ⌛ session time: {}",
            NAME,
            format_duration(started.elapsed()).to_string()
        );
        // obtain action for passing it to broadcast sender
        let action = shared_config.read().await.action_requested.clone();
        // stream(s) closed, notify main loop to restart
        let _ = need_restart.send(action);

        // Reset usb_connected so main loop can resume wireless broadcasting
        usb_connected.store(false, Ordering::Relaxed);
    }

    #[allow(unreachable_code)]
    // terminate ev client handler
    ev_tx.send(EvTaskCommand::Terminate).await?;
    client_handler.await?;
}

/// 802.1d priority 5 (WMM AC_VI) for the phone socket. brcmfmac uses skb->priority 1..7 as is
/// (brcmfmac/core.c), so our AA messages and the TCP ACKs that pace the video from the phone win airtime.
fn set_phone_socket_priority(stream: &impl std::os::fd::AsRawFd) {
    let prio: libc::c_int = 5;
    // SAFETY: the fd is valid for the lifetime of `stream`, and the pointer and length describe one c_int
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PRIORITY,
            &prio as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        warn!(
            "{} SO_PRIORITY 5 on the phone socket failed: {}",
            NAME,
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(all(test, not(feature = "io-uring")))]
mod early_phone_tests {
    use super::*;

    #[test]
    fn early_failure_refreshes_only_with_the_refresh_option() {
        let mut config = crate::config::AppConfig::default();
        assert!(!early_failure_can_refresh(&config, 0));
        config.early_md_refresh_secs = 15;
        assert!(early_failure_can_refresh(&config, 0));
        assert!(early_failure_can_refresh(
            &config,
            MAX_EARLY_PHONE_REFRESHES - 1
        ));
        assert!(!early_failure_can_refresh(
            &config,
            MAX_EARLY_PHONE_REFRESHES
        ));
        config.change_usb_order = true;
        assert!(!early_failure_can_refresh(&config, 0));
    }
}
