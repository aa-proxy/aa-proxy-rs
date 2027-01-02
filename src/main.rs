use aa_proxy_rs::battery_runtime::BatteryRuntime;
use aa_proxy_rs::bluetooth;
use aa_proxy_rs::boot_config;
use aa_proxy_rs::bt_sco::{self, BtScoOptions};
use aa_proxy_rs::bt_sco_echo::BtScoEchoSettings;
use aa_proxy_rs::button::button_handler;
use aa_proxy_rs::config::SharedConfig;
use aa_proxy_rs::config::SharedConfigJson;
use aa_proxy_rs::config::WifiConfig;
use aa_proxy_rs::config::{
    validate_wpa_passphrase, Action, AppConfig, IDENTITY_NAME, TCP_SERVER_PORT,
};
use aa_proxy_rs::crash;
use aa_proxy_rs::device_info;
use aa_proxy_rs::ev::{spawn_battery_topic_collector, BatteryData};
use aa_proxy_rs::led::{LedManager, LedStatus};
use aa_proxy_rs::mitm::send_byebye;
use aa_proxy_rs::mitm::OdometerData;
use aa_proxy_rs::mitm::Packet;
use aa_proxy_rs::mitm::SharedCompanionIp;
use aa_proxy_rs::mitm::SharedMediaChannels;
use aa_proxy_rs::mitm::SharedMediaTapEndpoints;
use aa_proxy_rs::mitm::SharedServiceDiscoveryResponse;
use aa_proxy_rs::mitm::TirePressureData;
use aa_proxy_rs::proxy::io_loop;
use aa_proxy_rs::run_io_loop;
#[cfg(feature = "wasm-scripting")]
use aa_proxy_rs::script_wasm::start_wasm_engine;
#[cfg(feature = "wasm-scripting")]
use aa_proxy_rs::script_wasm::{ScriptParameters, ScriptRegistry};
#[cfg(feature = "wasm-scripting")]
use aa_proxy_rs::wasm_config::WasmConfigStore;
#[cfg(not(feature = "wasm-scripting"))]
type ScriptRegistry = ();
use aa_proxy_rs::config_types::UsbId;
use aa_proxy_rs::usb_functionfs::{FfsGadget, SharedAccessorySession};
use aa_proxy_rs::usb_stream;
use aa_proxy_rs::web;
use aa_proxy_rs::web::ServerEvent;
use clap::Parser;
use humantime::format_duration;
use simplelog::*;
use time::macros::format_description;

use std::collections::HashMap;
use std::fs;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tokio::runtime::Builder;
use tokio::sync::broadcast;
use tokio::sync::broadcast::Sender as BroadcastSender;
use tokio::sync::mpsc::Sender;
use tokio::sync::Mutex;
use tokio::sync::Notify;
use tokio::time::Instant;

use std::net::SocketAddr;
use tokio::sync::RwLock;

// Just a generic Result type to ease error handling for us. Errors in multithreaded
// async contexts needs some extra restrictions
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

// module name for logging engine
const NAME: &str = "<i><bright-black> main: </>";
const HOSTAPD_CONF_IN: &str = "/etc/hostapd.conf.in";
const HOSTAPD_CONF_OUT: &str = "/var/run/hostapd.conf";
const DNSMASQ_CONF_IN: &str = "/etc/dnsmasq.conf.in";
const DNSMASQ_CONF_OUT: &str = "/var/run/dnsmasq.conf";
const INTERFACES_IN: &str = "/etc/network/interfaces.in";
const INTERFACES_OUT: &str = "/var/run/interfaces";
const REBOOT_CMD: &str = "/sbin/reboot";
const DEFAULT_KERNEL_MODULE_PATH: &str = "/data/aa-proxy-rs/firmware";
const FIRMWARE_CLASS_PATH_PARAM: &str = "/sys/module/firmware_class/parameters/path";

/// AndroidAuto wired/wireless proxy
#[derive(Parser, Debug)]
#[clap(version, long_about = None, about = format!(
    "🛸 aa-proxy-rs, build: {}, git: {}-{}",
    env!("BUILD_DATE"),
    env!("GIT_DATE"),
    env!("GIT_HASH")
))]
struct Args {
    /// Config file path
    #[clap(
        short,
        long,
        value_parser,
        default_value = concat!(aa_proxy_rs::base_config_dir!(), "/config.toml")
    )]
    config: PathBuf,

    /// Generate system config and exit
    #[clap(short, long)]
    generate_system_config: bool,
    /// Generate hostapd config and exit
    #[clap(short = 'o', long)]
    generate_hostapd: bool,

    /// Serve only the web interface (skip USB/Bluetooth/proxy), optionally
    /// overriding the configured `webserver` bind address
    #[clap(long, value_name = "BIND_ADDR")]
    web_only: Option<Option<String>>,
}

fn configure_kernel_module_path_for_config(cfg: &AppConfig) {
    let configured_path = cfg.kernel_module_path.trim();
    let kernel_module_path = if configured_path.is_empty() {
        DEFAULT_KERNEL_MODULE_PATH
    } else {
        configured_path
    };

    let firmware_dir = std::path::Path::new(kernel_module_path);
    if !firmware_dir.is_dir() {
        if !configured_path.is_empty() {
            warn!(
                "{} 🧩 configured kernel_module_path {} is not a directory; kernel firmware search path was not changed",
                NAME, kernel_module_path
            );
        }
        return;
    }

    let has_firmware_files = match fs::read_dir(firmware_dir) {
        Ok(entries) => entries.flatten().any(|entry| entry.path().is_file()),
        Err(e) => {
            warn!(
                "{} 🧩 failed to read kernel_module_path {}: {}",
                NAME, kernel_module_path, e
            );
            false
        }
    };

    if !has_firmware_files {
        if !configured_path.is_empty() {
            warn!(
                "{} 🧩 configured kernel_module_path {} has no files; kernel firmware search path was not changed",
                NAME, kernel_module_path
            );
        }
        return;
    }

    let firmware_param = std::path::Path::new(FIRMWARE_CLASS_PATH_PARAM);
    if !firmware_param.exists() {
        warn!(
            "{} 🧩 kernel_module_path {} exists, but kernel firmware_class path parameter {} is not available",
            NAME, kernel_module_path, FIRMWARE_CLASS_PATH_PARAM
        );
        return;
    }

    let current = fs::read_to_string(firmware_param).unwrap_or_default();
    if current.trim() == kernel_module_path {
        info!(
            "{} 🧩 kernel firmware search path already points to kernel_module_path {}",
            NAME, kernel_module_path
        );
        return;
    }

    match fs::write(firmware_param, kernel_module_path) {
        Ok(()) => {
            info!(
                "{} 🧩 kernel firmware search path set to kernel_module_path {}",
                NAME, kernel_module_path
            );
        }
        Err(e) => {
            warn!(
                "{} 🧩 failed to set kernel firmware search path {} to kernel_module_path {}: {}",
                NAME, FIRMWARE_CLASS_PATH_PARAM, kernel_module_path, e
            );
        }
    }
}

fn is_kernel_module_name_safe(module: &str) -> bool {
    !module.is_empty()
        && module
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_preload_kernel_modules(value: &str) -> Vec<String> {
    let mut modules = Vec::new();
    for raw in value.split(',') {
        let module = raw.trim();
        if module.is_empty() {
            continue;
        }
        if !modules.iter().any(|existing: &String| existing == module) {
            modules.push(module.to_string());
        }
    }
    modules
}

fn is_external_ap_phone_wifi_mode(value: &str) -> bool {
    let phone_wifi_mode = value.trim().to_ascii_lowercase();
    matches!(
        phone_wifi_mode.as_str(),
        "external_ap" | "external-ap" | "externalap" | "external_proxy_ap" | "external-proxy-ap"
    )
}

fn is_bt_wireless_proxy_car_wifi_mitm_mode(value: &str) -> bool {
    let proxy_mode = value.trim().to_ascii_lowercase();
    matches!(proxy_mode.as_str(), "car-wifi-mitm" | "wifi-mitm")
}

fn bt_wireless_proxy_external_ap_enabled(cfg: &AppConfig) -> bool {
    cfg.bt_wireless_proxy
        && is_bt_wireless_proxy_car_wifi_mitm_mode(&cfg.bt_wireless_proxy_mode)
        && is_external_ap_phone_wifi_mode(&cfg.bt_wireless_proxy_phone_wifi_mode)
}

fn effective_preload_kernel_modules(cfg: &AppConfig) -> Vec<String> {
    parse_preload_kernel_modules(&cfg.preload_kernel_modules)
}

fn should_prepare_kernel_firmware_path(cfg: &AppConfig) -> bool {
    !effective_preload_kernel_modules(cfg).is_empty() || bt_wireless_proxy_external_ap_enabled(cfg)
}

fn preload_kernel_modules_for_config(cfg: &AppConfig) {
    let modules = effective_preload_kernel_modules(cfg);
    if modules.is_empty() {
        return;
    }

    for module in modules {
        if !is_kernel_module_name_safe(&module) {
            warn!(
                "{} 🧩 Skipping unsafe preload_kernel_modules entry {:?}; allowed characters are A-Z a-z 0-9 _ -",
                NAME, module
            );
            continue;
        }

        info!(
            "{} 🧩 Loading kernel module with modprobe: {}",
            NAME, module
        );
        match Command::new("modprobe").arg(&module).output() {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                if !stdout.trim().is_empty() || !stderr.trim().is_empty() {
                    info!(
                        "{} 🧩 modprobe {} completed stdout={} stderr={}",
                        NAME,
                        module,
                        stdout.trim(),
                        stderr.trim()
                    );
                }
            }
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                warn!(
                    "{} 🧩 modprobe {} failed status={} stdout={} stderr={}",
                    NAME,
                    module,
                    output.status,
                    stdout.trim(),
                    stderr.trim()
                );
            }
            Err(e) => {
                warn!("{} 🧩 failed to run modprobe {}: {}", NAME, module, e);
            }
        }
    }
}

fn iface_exists_sync(iface: &str) -> bool {
    let iface = iface.trim();
    if iface.is_empty() {
        return false;
    }
    matches!(
        Command::new("ip")
            .args(["link", "show", "dev", iface])
            .output(),
        Ok(output) if output.status.success()
    )
}

fn push_unique_iface(out: &mut Vec<String>, iface: &str, exclude_iface: &str) {
    let iface = iface.trim();
    if iface.is_empty() || iface == exclude_iface || !iface.starts_with("wl") {
        return;
    }
    if !iface_exists_sync(iface) {
        return;
    }
    if !out.iter().any(|existing| existing == iface) {
        out.push(iface.to_string());
    }
}

fn iface_device_path_looks_usb(iface: &str) -> bool {
    let path = std::path::Path::new("/sys/class/net")
        .join(iface)
        .join("device");
    match fs::canonicalize(path) {
        Ok(real) => real.to_string_lossy().contains("/usb"),
        Err(_) => false,
    }
}

fn usb_wlan_ifaces_sync(exclude_iface: &str) -> Vec<String> {
    let exclude_iface = exclude_iface.trim();
    let mut out = Vec::<String>::new();

    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().trim().to_string();
            if iface_device_path_looks_usb(&iface) {
                push_unique_iface(&mut out, &iface, exclude_iface);
            }
        }
    }

    if let Ok(devices) = fs::read_dir("/sys/bus/usb/devices") {
        for dev in devices.flatten() {
            let net_dir = dev.path().join("net");
            let Ok(entries) = fs::read_dir(net_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let iface = entry.file_name().to_string_lossy().trim().to_string();
                push_unique_iface(&mut out, &iface, exclude_iface);
            }
        }
    }

    out.sort();
    out
}

fn external_ap_phone_ap_iface_for_config(cfg: &AppConfig) -> String {
    let configured_ap = cfg.bt_wireless_proxy_car_wifi_ap_iface.trim();
    if !configured_ap.is_empty() {
        return configured_ap.to_string();
    }

    let base_iface = cfg.bt_wireless_proxy_car_wifi_base_iface.trim();
    if !base_iface.is_empty() {
        return base_iface.to_string();
    }

    let global_iface = cfg.iface.trim();
    if !global_iface.is_empty() {
        global_iface.to_string()
    } else {
        "wlan0".to_string()
    }
}

fn external_ap_startup_sta_iface(cfg: &AppConfig) -> Option<String> {
    let configured = cfg.bt_wireless_proxy_car_wifi_sta_iface.trim();
    if !configured.is_empty() {
        return Some(configured.to_string());
    }

    let phone_ap_iface = external_ap_phone_ap_iface_for_config(cfg);
    usb_wlan_ifaces_sync(&phone_ap_iface).into_iter().next()
}

fn bring_external_ap_sta_iface_up_for_config(cfg: &AppConfig) {
    if !bt_wireless_proxy_external_ap_enabled(cfg) {
        return;
    }

    let configured_sta_iface = cfg.bt_wireless_proxy_car_wifi_sta_iface.trim().to_string();
    let mut last_iface = String::new();

    for attempt in 1..=40 {
        let Some(iface) = external_ap_startup_sta_iface(cfg) else {
            thread::sleep(Duration::from_millis(250));
            continue;
        };
        last_iface = iface.clone();

        if !configured_sta_iface.is_empty() && !iface_exists_sync(&iface) {
            thread::sleep(Duration::from_millis(250));
            continue;
        }

        if attempt == 1 {
            info!(
                "{} 🧪 bt-wireless-proxy external_ap: early bring-up for car STA iface {}",
                NAME, iface
            );
        } else {
            info!(
                "{} 🧪 bt-wireless-proxy external_ap: early bring-up for car STA iface {} after detect attempt {}",
                NAME, iface, attempt
            );
        }

        match Command::new("ip")
            .args(["link", "set", "dev", iface.as_str(), "up"])
            .output()
        {
            Ok(output) if output.status.success() => {
                info!(
                    "{} 🧪 bt-wireless-proxy external_ap: car STA iface {} is up",
                    NAME, iface
                );
                return;
            }
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                warn!(
                    "{} 🧪 bt-wireless-proxy external_ap: failed to bring car STA iface {} up on attempt {} status={} stdout={} stderr={}",
                    NAME,
                    iface,
                    attempt,
                    output.status,
                    stdout.trim(),
                    stderr.trim()
                );
            }
            Err(e) => {
                warn!(
                    "{} 🧪 bt-wireless-proxy external_ap: failed to run ip link for car STA iface {}: {}",
                    NAME, iface, e
                );
                return;
            }
        }

        thread::sleep(Duration::from_millis(250));
    }

    if configured_sta_iface.is_empty() {
        warn!(
            "{} 🧪 bt-wireless-proxy external_ap: no stable USB car STA iface found during early startup; Bluetooth bootstrap will auto-detect later",
            NAME
        );
    } else if last_iface.is_empty() {
        warn!(
            "{} 🧪 bt-wireless-proxy external_ap: configured car STA iface {} was not visible during early startup",
            NAME, configured_sta_iface
        );
    } else {
        warn!(
            "{} 🧪 bt-wireless-proxy external_ap: configured car STA iface {} was detected but could not be brought up during early startup; ensure the required firmware is present under kernel_module_path or the system firmware directory",
            NAME, last_iface
        );
    }
}

fn init_wifi_config(cfg: &AppConfig) -> Result<WifiConfig> {
    let mut ip_addr = format!("{}.1", cfg.wlan_subnet);

    // Get UP interface and IP
    for ifa in netif::up()? {
        match ifa.name() {
            val if val == cfg.iface => {
                debug!("Found interface: {:?}", ifa);

                // IPv4 Address contains None scope_id, while IPv6 contains Some
                if ifa.scope_id().is_none() {
                    ip_addr = ifa.address().to_string();
                    break;
                }
            }
            _ => (),
        }
    }

    let bssid = mac_address::mac_address_by_name(&cfg.iface)?
        .ok_or("No MAC address found")?
        .to_string();

    Ok(WifiConfig {
        ip_addr,
        port: TCP_SERVER_PORT,
        ssid: cfg.ssid.clone(),
        bssid,
        wpa_key: cfg.effective_wpa_passphrase().to_string(),
        static_ap: cfg.wifi_static_ap,
    })
}

fn logging_init(config: &AppConfig) {
    let debug = config.debug;
    let disable_console_debug = config.disable_console_debug;
    let log_path = &config.logfile;
    aa_proxy_rs::log_buffer::init(
        config.log_buffer_kib,
        config.log_buffer_entries,
        config.log_ram_only,
        config.log_console_enabled,
    );

    let conf = ConfigBuilder::new()
        .set_time_format_custom(format_description!(
            "[year]-[month]-[day], [hour]:[minute]:[second].[subsecond digits:3]"
        ))
        .set_write_log_enable_colors(true)
        .build();

    let mut loggers = vec![];

    let requested_level = if debug {
        LevelFilter::Debug
    } else {
        LevelFilter::Info
    };

    let console_logger: Box<dyn SharedLogger> = TermLogger::new(
        {
            if disable_console_debug {
                LevelFilter::Info
            } else {
                requested_level
            }
        },
        conf.clone(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );
    if config.log_console_enabled {
        loggers.push(console_logger);
    }
    let ring_conf = ConfigBuilder::new()
        .set_time_format_custom(format_description!(
            "[year]-[month]-[day], [hour]:[minute]:[second].[subsecond digits:3]"
        ))
        .set_write_log_enable_colors(false)
        .build();
    loggers.push(WriteLogger::new(
        requested_level,
        ring_conf,
        aa_proxy_rs::log_buffer::RingWriter::default(),
    ));

    let mut logfile_error: Option<String> = None;
    if !config.log_ram_only {
        let logfile = OpenOptions::new().create(true).append(true).open(log_path);
        match logfile {
            Ok(logfile) => {
                loggers.push(WriteLogger::new(requested_level, conf, logfile));
            }
            Err(e) => {
                logfile_error = Some(format!(
                    "Error creating/opening log file: {:?}: {:?}",
                    log_path, e
                ));
            }
        }
    }
    CombinedLogger::init(loggers).expect("Cannot initialize logging subsystem");
    if logfile_error.is_some() {
        error!("{} {}", NAME, logfile_error.unwrap());
        warn!("{} RAM log history remains available", NAME);
    }
}

async fn enable_usb_if_present(
    usb: &mut Option<FfsGadget>,
    hu_accessory: &SharedAccessorySession,
    require_accessory_start: bool,
) -> bool {
    if let Some(ref mut usb) = usb {
        match usb
            .wait_for_accessory_session(require_accessory_start)
            .await
        {
            Some(session) => {
                *hu_accessory.lock().await = Some(session);
                return true;
            }
            None => return false,
        }
    }
    true
}

async fn rearm_usb_if_present(usb: &mut Option<FfsGadget>, enabled: bool, cooldown_ms: u64) {
    if !enabled {
        return;
    }
    if let Some(ref mut usb) = usb {
        usb.rearm_for_next_session(Duration::from_millis(cooldown_ms))
            .await;
    }
}

async fn action_handler(config: &mut SharedConfig) {
    // check pending action
    let action = config.read().await.action_requested.clone();
    if let Some(action) = action {
        // check if we need to reboot
        if action == Action::Reboot {
            config.write().await.action_requested = None;
            info!("{} 🔁 Rebooting now!", NAME);
            let _ = Command::new(REBOOT_CMD).spawn();
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    }
}

fn monotonic_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid pointer to a local timespec
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

/// Plain OS thread (independent of tokio) that notices when the runtime stops
/// ticking and logs *where* the process threads are stuck in the kernel
/// (`wchan`, and the kernel stack when available). A frozen runtime cannot log
/// about itself, so without this a hang leaves no trace after the last line.
fn spawn_stall_watchdog(heartbeat: Arc<AtomicU64>) {
    const STALL_AFTER_MS: u64 = 8_000;
    let _ = thread::Builder::new()
        .name("aa-proxy-watchdog".into())
        .spawn(move || {
            let mut stalled_since: Option<u64> = None;
            loop {
                thread::sleep(Duration::from_secs(2));
                let last = heartbeat.load(Ordering::Relaxed);
                if last == 0 {
                    continue; // probe not started yet
                }
                let now = monotonic_ms();
                let age = now.saturating_sub(last);
                if age >= STALL_AFTER_MS {
                    if stalled_since.is_none() {
                        stalled_since = Some(last);
                        error!(
                            "watchdog: tokio runtime has not ticked for {} ms - dumping thread state",
                            age
                        );
                        if let Ok(dir) = fs::read_dir("/proc/self/task") {
                            for entry in dir.flatten() {
                                let path = entry.path();
                                let rd = |f: &str| {
                                    fs::read_to_string(path.join(f))
                                        .unwrap_or_default()
                                        .trim()
                                        .replace('\n', " | ")
                                };
                                error!(
                                    "watchdog: tid={} comm={} state={} wchan={} stack={}",
                                    entry.file_name().to_string_lossy(),
                                    rd("comm"),
                                    rd("stat").split_whitespace().nth(2).unwrap_or("?"),
                                    rd("wchan"),
                                    rd("stack"),
                                );
                            }
                        }
                    }
                } else if let Some(since) = stalled_since.take() {
                    warn!(
                        "watchdog: runtime recovered after ~{} ms",
                        now.saturating_sub(since)
                    );
                }
            }
        });
}

async fn clean_disconnect_and_exit(
    tx: Arc<Mutex<Option<Sender<Packet>>>>,
    config: SharedConfig,
    reason: &str,
) -> ! {
    info!("{} {}: initiating clean disconnect", NAME, reason);

    if let Some(sender) = tx.lock().await.clone() {
        if let Err(e) = send_byebye(sender).await {
            warn!("{} {}: ByeBye send failed: {}", NAME, reason, e);
        }
        // Give the BYEBYE exchange a short head start before forcing reconnect.
        tokio::time::sleep(Duration::from_millis(200)).await;
    } else {
        info!("{} {}: no active session tx, skipping ByeBye", NAME, reason);
    }

    // Trigger normal io_loop teardown (TCP shutdown + USB reset + context cleanup).
    config.write().await.action_requested = Some(Action::Reconnect);

    // Wait for io_loop cleanup to clear the active tx context, but don't hang forever.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if tx.lock().await.is_none() {
            break;
        }
        if Instant::now() >= deadline {
            warn!(
                "{} {}: teardown did not complete before deadline, exiting anyway",
                NAME, reason
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    info!("{} {}: exiting process after teardown", NAME, reason);
    std::process::exit(0);
}

async fn wait_for_wired_usb(wired: Option<UsbId>) {
    let Some(wired) = wired else {
        std::future::pending::<()>().await;
        return;
    };

    loop {
        if usb_stream::is_present(&Some(wired.clone())) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn tokio_main(
    config: SharedConfig,
    config_json: SharedConfigJson,
    restart_tx: BroadcastSender<Option<Action>>,
    tcp_start: Arc<Notify>,
    tcp_phone_connected: Arc<Notify>,
    tcp_phone_connection_seq: Arc<AtomicU64>,
    config_file: PathBuf,
    tx: Arc<Mutex<Option<Sender<Packet>>>>,
    sensor_channel: Arc<Mutex<Option<u8>>>,
    input_channel: Arc<Mutex<Option<u8>>>,
    last_battery_data: Arc<RwLock<Option<BatteryData>>>,
    battery_runtime: BatteryRuntime,
    last_odometer_data: Arc<RwLock<Option<OdometerData>>>,
    last_speed: Arc<RwLock<Option<i32>>>,
    last_service_discovery_response: SharedServiceDiscoveryResponse,
    media_tap_endpoints: SharedMediaTapEndpoints,
    shared_media_channels: SharedMediaChannels,
    companion_ip: SharedCompanionIp,
    last_tire_pressure_data: Arc<RwLock<Option<TirePressureData>>>,
    led_support: bool,
    button_support: bool,
    profile_connected: Arc<AtomicBool>,
    usb_connected: Arc<AtomicBool>,
    usb_accessory_ready: Arc<Notify>,
    phone_refresh: Arc<Notify>,
    hu_accessory: SharedAccessorySession,
    ws_event_tx: broadcast::Sender<ServerEvent>,
    script_registry: Option<Arc<ScriptRegistry>>,
    web_only: bool,
) -> Result<()> {
    // Set by the signal handler before it starts tearing the process down, so the
    // main connection loop below knows to stop instead of starting a new session.
    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let shutdown_requested_signal = shutdown_requested.clone();
    let state = web::AppState {
        config: config.clone(),
        config_json: config_json.clone(),
        config_file: config_file.into(),
        tx: tx.clone(),
        sensor_channel,
        input_channel,
        last_battery_data,
        battery_runtime,
        last_odometer_data,
        last_speed,
        last_service_discovery_response,
        media_tap_endpoints,
        shared_media_channels,
        companion_ip: companion_ip.clone(),
        last_tire_pressure_data,
        ws_event_tx,
        script_registry,
    };

    // Handle process-exit signals with a protocol-clean teardown.
    let tx_signal = tx.clone();
    let config_signal = config.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};

            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    warn!("{} signal handler init failed (SIGTERM): {}", NAME, e);
                    return;
                }
            };
            let mut sigquit = match signal(SignalKind::quit()) {
                Ok(s) => s,
                Err(e) => {
                    warn!("{} signal handler init failed (SIGQUIT): {}", NAME, e);
                    return;
                }
            };

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("{} received Ctrl+C/SIGINT, attempting clean disconnect...", NAME);
                }
                _ = sigterm.recv() => {
                    info!("{} received SIGTERM, attempting clean disconnect...", NAME);
                }
                _ = sigquit.recv() => {
                    info!("{} received SIGQUIT, attempting clean disconnect...", NAME);
                }
            }
        }

        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_ok() {
                info!("{} received Ctrl+C, attempting clean disconnect...", NAME);
            }
        }

        // Flag the main connection loop before we start the (potentially blocking)
        // teardown sequence, so it won't race us into starting a fresh USB/Bluetooth
        // session while we're on our way out.
        shutdown_requested_signal.store(true, Ordering::Relaxed);

        clean_disconnect_and_exit(tx_signal, config_signal, "signal exit").await;
    });

    // LED support: RGB LEDs on AAWireless, otherwise a single LED labeled
    // "aa-proxy" in the device tree, if the board has one
    let mut led_manager = if led_support {
        Some(LedManager::new(100))
    } else {
        LedManager::new_single(100)
    };

    let mut cfg = config.read().await.clone();
    let aa_server_tcp_enabled = !cfg.aa_server_tcp_addr.trim().is_empty();
    if aa_server_tcp_enabled {
        info!(
            "{} 🛰️ Android Auto Head Unit Server direct TCP mode enabled: <u>{}</u>",
            NAME,
            cfg.aa_server_tcp_addr.trim()
        );
    }

    aa_proxy_rs::bt_sco_media_bridge::START_ON_TIMEOUT.store(
        cfg.bt_sco_media_bridge_start_on_timeout,
        std::sync::atomic::Ordering::Relaxed,
    );
    aa_proxy_rs::bluetooth::BT_CONNECT_ATTEMPT_TIMEOUT_SECS.store(
        cfg.bt_connect_attempt_timeout_secs as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    aa_proxy_rs::bluetooth::BT_CONNECT_MAX_DELAY_SECS.store(
        cfg.bt_connect_max_delay_secs as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
    if cfg.bt_hfp_guard && cfg.bt_sco {
        warn!(
            "{} bt_hfp_guard is not used together with bt_sco (calls go through aa-proxy-rs)",
            NAME
        );
    }
    aa_proxy_rs::hfp_guard::ENABLED.store(
        cfg.bt_hfp_guard && !cfg.bt_sco,
        std::sync::atomic::Ordering::Relaxed,
    );
    aa_proxy_rs::bluetooth::BT_SCO_HSP_RESPONDER.store(
        cfg.bt_sco && cfg.bt_sco_hsp_responder,
        std::sync::atomic::Ordering::Relaxed,
    );
    if cfg.bt_sco && !web_only {
        match bt_sco::spawn(BtScoOptions {
            bridge_aa_media_pcm: cfg.bt_sco_media_bridge,
            bridge_ring_capacity: cfg.bt_sco_media_bridge_ring_capacity,
            media_resampler: cfg.bt_sco_media_bridge_resampler,
            bridge_sco_uplink_pcm: cfg.bt_sco_mic_bridge,
            sco_uplink_ring_capacity: cfg.bt_sco_mic_uplink_ring_capacity,
            echo_settings: BtScoEchoSettings {
                control: cfg.bt_sco_mic_echo_control,
                mic_gain_percent: cfg.bt_sco_mic_gain_percent,
                duck_threshold: cfg.bt_sco_mic_duck_threshold,
                duck_percent: cfg.bt_sco_mic_duck_percent,
                duck_hold_ms: cfg.bt_sco_mic_duck_hold_ms,
            },
        }) {
            Ok(_) => {
                info!(
                    "{} Bluetooth SCO listener started, media_bridge={}, mic_bridge={}",
                    NAME, cfg.bt_sco_media_bridge, cfg.bt_sco_mic_bridge
                );
            }
            Err(e) => {
                warn!("{} Bluetooth SCO listener failed to start: {}", NAME, e);
            }
        }
    }

    if cfg.bt_a2dp_sink_enabled && !web_only {
        bluetooth::spawn_a2dp_sink_registration(cfg.dongle_mode);
    }

    if let Some(ref bindaddr) = cfg.webserver {
        // preparing AppState and starting webserver
        let app = web::app(state.clone().into());

        match bindaddr.parse::<SocketAddr>() {
            Ok(addr) => {
                let server = hyper::Server::bind(&addr).serve(app.into_make_service());

                // run webserver in separate task
                tokio::spawn(async move {
                    if let Err(e) = server.await {
                        error!("{} webserver starting error: {}", NAME, e);
                    }
                });

                info!("{} webserver running at http://{addr}/", NAME);
            }
            Err(e) => {
                error!("{} webserver address/port parse: {}", NAME, e);
            }
        }
    }

    if web_only {
        info!(
            "{} 🌐 web-only mode: webserver started, skipping USB/Bluetooth/proxy startup",
            NAME
        );
        return Ok(());
    }

    let wifi_config = init_wifi_config(&cfg)
        .map_err(|e| {
            error!("{} WiFi config init failed: {}", NAME, e);
            e
        })
        .ok();
    let mut usb = None;
    if !cfg.dhu {
        let usb_id = |key: &str, value: &Option<String>| {
            aa_proxy_rs::usb_functionfs::parse_usb_id(value.as_deref().unwrap_or_default())
                .unwrap_or_else(|e| {
                    warn!("{} {key}: {e:#}, using the default", NAME);
                    None
                })
        };
        let identity = aa_proxy_rs::usb_functionfs::UsbGadgetIdentity {
            serial: cfg.usb_gadget_serial.clone(),
            manufacturer: cfg.usb_gadget_manufacturer.clone(),
            product: cfg.usb_gadget_product.clone(),
            mtp_vendor_id: usb_id("usb_gadget_mtp_vendor_id", &cfg.usb_gadget_mtp_vendor_id),
            mtp_product_id: usb_id("usb_gadget_mtp_product_id", &cfg.usb_gadget_mtp_product_id),
        };
        if !cfg.legacy && (identity.mtp_vendor_id.is_some() || identity.mtp_product_id.is_some()) {
            warn!(
                "{} usb_gadget_mtp_vendor_id/usb_gadget_mtp_product_id only apply in legacy USB mode",
                NAME
            );
        }
        usb = Some(FfsGadget::new(
            cfg.legacy,
            cfg.udc.clone(),
            cfg.usb_stick.clone(),
            &identity,
        ));
    }

    if button_support {
        // spawn a background task for button events
        let mut config_cloned = config.clone();
        let _ = tokio::spawn(async move {
            if let Err(e) = button_handler(&mut config_cloned).await {
                error!("{} button_handler: {}", NAME, e);
            }
        });
    }

    // spawn a background task for reboot detection
    let mut config_cloned = config.clone();
    let _ = tokio::spawn(async move {
        loop {
            action_handler(&mut config_cloned).await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    // initial bluetooth setup
    let mut bluetooth = None;
    if aa_server_tcp_enabled {
        info!(
            "{} 🛰️ Skipping Bluetooth AA setup because aa_server_tcp_addr is set",
            NAME
        );
    } else {
        let proxy_mode = cfg.bt_wireless_proxy_mode.trim().to_ascii_lowercase();
        let bt_proxy_probe_only = cfg.bt_wireless_proxy && proxy_mode == "probe";
        let register_aa_wireless_profile = !bt_proxy_probe_only;
        if bt_proxy_probe_only {
            info!(
                "{} 🧪 bt_wireless_proxy probe mode: skipping local AA Wireless server profile registration to avoid UUID collision",
                NAME
            );
        }

        let mut bt_init_attempt = 0u32;
        loop {
            match bluetooth::init(
                cfg.btalias.clone(),
                cfg.advertise,
                cfg.dongle_mode,
                register_aa_wireless_profile,
            )
            .await
            {
                Ok(mut result) => {
                    if cfg.wired.is_some() && usb_stream::is_present(&cfg.wired) {
                        result.suppress_aa_wireless_profile();
                    }
                    bluetooth = Some(result);
                    break;
                }
                Err(e) => {
                    bt_init_attempt += 1;
                    // Right after boot this is usually a race with bluetoothd
                    // (hci0 not exposed on the system bus yet), so log it as a
                    // warning and only escalate if the adapter stays missing.
                    if bt_init_attempt <= 10 {
                        warn!(
                            "{} Bluetooth adapter not ready yet (attempt {}): {}; retrying",
                            NAME, bt_init_attempt, e
                        );
                    } else {
                        error!(
                            "{} Bluetooth setup still failing (attempt {}): {}; retrying",
                            NAME, bt_init_attempt, e
                        );
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            }
        }
        if cfg.bt_wireless_proxy {
            if let Some(ref mut bluetooth) = bluetooth {
                if let Err(e) = bluetooth
                    .register_phone_like_sdp_profiles(
                        cfg.bt_wireless_proxy_phone_like_sdp_profiles,
                        &cfg.bt_wireless_proxy_phone_like_sdp_profile_set,
                    )
                    .await
                {
                    warn!(
                        "{} bt_wireless_proxy phone-like SDP registration failed: {}",
                        NAME, e
                    );
                }
            }
        }

        if let Some(ref mut bluetooth) = bluetooth {
            if let Err(e) = bluetooth
                .start_companion_bt(state.clone(), cfg.enable_companion_bt)
                .await
            {
                warn!("{} Error starting Companion Classic BT: {}", NAME, e);
            }
        }

        // bt_wireless_proxy needs the configured HU paired/trusted before the USB/phone flow.
        // If the HU is not paired yet, open a short BlueZ agent window that only accepts the
        // configured HU MAC, then continue once it is trusted.
        if cfg.bt_wireless_proxy && !cfg.bt_wireless_proxy_hu_mac.trim().is_empty() {
            if let Some(ref mut bluetooth) = bluetooth {
                loop {
                    match bluetooth
                        .ensure_hu_pairing_agent(
                            &cfg.bt_wireless_proxy_hu_mac,
                            cfg.bt_wireless_proxy_pairing_window_secs,
                            cfg.bt_wireless_proxy_phone_like_pairing,
                            &cfg.bt_wireless_proxy_phone_like_pairing_alias,
                            &cfg.bt_wireless_proxy_phone_like_pairing_class,
                        )
                        .await
                    {
                        Ok(()) => break,
                        Err(e) => {
                            warn!(
                                "{} bt_wireless_proxy HU pairing window failed: {}; retrying before USB/phone flow",
                                NAME, e
                            );
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        }
                    }
                }
            }
        }
    }

    // main connection loop
    let mut need_restart = restart_tx.subscribe();
    // an iteration that doesn't reach the connected state ended on a `continue`
    // (USB/Bluetooth/handshake failure): show the error until we connect
    let mut iteration_completed = true;
    let mut led_error = false;
    // sessions in a row that ended right after they started (see SHORT_SESSION)
    let mut short_sessions = 0u32;
    loop {
        if shutdown_requested.load(Ordering::Relaxed) {
            info!(
                "{} 🛑 shutdown in progress, exiting main connection loop without reconnecting",
                NAME
            );
            break Ok(());
        }
        if !iteration_completed {
            led_error = true;
        }
        iteration_completed = false;
        if let Some(ref mut leds) = led_manager {
            leds.set_status(if led_error {
                LedStatus::Error
            } else {
                LedStatus::Waiting
            })
            .await;
        }
        // Discard restart notifications left over from the session that just
        // ended. The Bluetooth keep-alive task sends its own `restart_tx` event
        // when its handshake restart fails (bluetooth.rs), right after the
        // io_loop already woke us up; with a capacity-1 broadcast channel that
        // second event stays queued, so the *next* `need_restart.recv()` would
        // return instantly, tear down the freshly bound USB gadget in the middle
        // of the new session and restart it again.
        drain_restart_events(&mut need_restart);
        if let Some(ref mut usb) = usb {
            if let Err(e) = usb.init().await {
                error!("{} 🔌 USB init error: {}", NAME, e);
            }
        }
        // init() just removed every gadget, so an accessory session (and its
        // "ready" signal) left over from a previous iteration that restarted
        // before io_loop took it now refers to a dead gadget. Drop both, or
        // the next phone connection would be relayed to dead endpoints.
        *hu_accessory.lock().await = None;
        let _ = tokio::time::timeout(Duration::ZERO, usb_accessory_ready.notified()).await;
        // same for a phone-refresh request io_loop sent to an earlier iteration
        let _ = tokio::time::timeout(Duration::ZERO, phone_refresh.notified()).await;
        let _ = tokio::time::timeout(
            Duration::ZERO,
            aa_proxy_rs::usb_functionfs::car_aoa_requested().notified(),
        )
        .await;

        let wired_usb_present = cfg.wired.is_some() && usb_stream::is_present(&cfg.wired);
        if let Some(ref mut bluetooth) = bluetooth {
            if wired_usb_present {
                bluetooth.suppress_aa_wireless_profile();
            } else if let Err(e) = bluetooth.restore_aa_wireless_profile().await {
                error!("{} failed to restore AA Wireless profile: {}", NAME, e);
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        }

        if cfg.change_usb_order {
            if !enable_usb_if_present(
                &mut usb,
                &hu_accessory,
                cfg.usb_gadget_require_accessory_start,
            )
            .await
            {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            usb_accessory_ready.notify_one();
        }

        // run only if not handling this in handshake task
        let aa_server_tcp_enabled = !cfg.aa_server_tcp_addr.trim().is_empty();
        if aa_server_tcp_enabled {
            // Direct MD TCP mode does not use the Bluetooth/Wi-Fi AA handshake.
            // io_loop will connect to aa_server_tcp_addr after the HU/DHU side is ready.
        } else if cfg.bt_wireless_proxy {
            if !wired_usb_present {
                if let Some(ref mut bluetooth) = bluetooth {
                    let proxy_mode = cfg.bt_wireless_proxy_mode.trim().to_ascii_lowercase();
                    let wired = cfg.wired.clone();
                    let outcome = tokio::select! {
                            result = async {
                                if proxy_mode == "probe" {
                        bluetooth
                            .aa_wireless_probe_proxy(
                                cfg.bt_wireless_proxy_hu_mac.clone(),
                                cfg.bt_wireless_proxy_hu_channel,
                                cfg.bt_wireless_proxy_tcp_probe,
                            )
                            .await
                    } else if proxy_mode == "car-wifi-mitm" || proxy_mode == "wifi-mitm" {
                        let car_wifi_base_iface =
                            if cfg.bt_wireless_proxy_car_wifi_base_iface.trim().is_empty() {
                                cfg.iface.clone()
                            } else {
                                cfg.bt_wireless_proxy_car_wifi_base_iface.clone()
                            };
                        bluetooth
                            .aa_wireless_car_wifi_mitm_proxy(
                                cfg.connect.clone(),
                                bluetooth::CarWifiMitmProxyOptions {
                                    hu_mac: cfg.bt_wireless_proxy_hu_mac.clone(),
                                    hu_channel: cfg.bt_wireless_proxy_hu_channel,
                                    rendezvous_mode: cfg.bt_wireless_proxy_rendezvous_mode.clone(),
                                    iface: car_wifi_base_iface,
                                    join_cmd: cfg.bt_wireless_proxy_car_wifi_join_cmd.clone(),
                                    auto_join: cfg.bt_wireless_proxy_car_wifi_auto_join,
                                    join_control: cfg.bt_wireless_proxy_wifi_join_control.clone(),
                                    keep_ap: cfg.bt_wireless_proxy_car_wifi_keep_ap,
                                    sta_iface: cfg.bt_wireless_proxy_car_wifi_sta_iface.clone(),
                                    sta_phy: cfg.bt_wireless_proxy_car_wifi_sta_phy.clone(),
                                    ap_iface: cfg.bt_wireless_proxy_car_wifi_ap_iface.clone(),
                                    phone_wifi_mode: cfg.bt_wireless_proxy_phone_wifi_mode.clone(),
                                    phone_ap_ssid: cfg.ssid.clone(),
                                    phone_ap_key: cfg.effective_wpa_passphrase().to_string(),
                                    phone_ap_ip: format!("{}.1", cfg.wlan_subnet),
                                    phone_ap_channel: cfg.channel,
                                    rewrite_ip: cfg.bt_wireless_proxy_rewrite_ip.clone(),
                                    listen_port: cfg.bt_wireless_proxy_listen_port,
                                    tcp_start: tcp_start.clone(),
                                    tcp_phone_connected: tcp_phone_connected.clone(),
                                    tcp_phone_connection_seq: tcp_phone_connection_seq.clone(),
                                    use_version_projection_fallback: cfg
                                        .bt_wireless_proxy_use_version_projection_fallback,
                                    protocol_version_override_enabled: cfg
                                        .protocol_version_override_enabled,
                                    protocol_version_override_major: cfg
                                        .protocol_version_override_major,
                                    protocol_version_override_minor: cfg
                                        .protocol_version_override_minor,
                                    wpp_keepalive: cfg.bt_wireless_proxy_wpp_keepalive,
                                    wpp_keepalive_interval: Duration::from_millis(
                                        cfg.bt_wireless_proxy_wpp_keepalive_interval_ms.max(250),
                                    ),
                                    wpactrl_socket_timeout: Duration::from_secs(
                                        cfg.bt_wireless_proxy_wpactrl_socket_timeout_secs.max(1),
                                    ),
                                    wifi_association_timeout: Duration::from_secs(
                                        cfg.bt_wireless_proxy_wifi_association_timeout_secs.max(1),
                                    ),
                                    dhcp_timeout: Duration::from_secs(
                                        cfg.bt_wireless_proxy_dhcp_timeout_secs.max(1),
                                    ),
                                    hu_first_wait_phone_timeout: Duration::from_secs(
                                        cfg.bt_wireless_proxy_hu_first_wait_phone_secs.max(1),
                                    ),
                                    bt_timeout: Duration::from_secs(cfg.bt_timeout_secs.into()),
                                    stopped: cfg.action_requested == Some(Action::Stop),
                                },
                            )
                            .await
                    } else {
                        bluetooth
                            .aa_wireless_bridge_proxy(
                                cfg.connect.clone(),
                                cfg.bt_wireless_proxy_hu_mac.clone(),
                                cfg.bt_wireless_proxy_hu_channel,
                                Duration::from_secs(cfg.bt_timeout_secs.into()),
                                cfg.action_requested == Some(Action::Stop),
                            )
                            .await
                                }
                            } => Some(result),
                            _ = wait_for_wired_usb(wired) => None,
                        };

                    if let Some(result) = outcome {
                        if let Err(e) = result {
                            let err_msg = e.to_string();
                            error!("{} bt_wireless_proxy error: {}", NAME, err_msg);
                            if proxy_mode == "car-wifi-mitm" || proxy_mode == "wifi-mitm" {
                                bluetooth
                                    .recover_after_car_wifi_mitm_error(
                                        &cfg.connect,
                                        &cfg.bt_wireless_proxy_hu_mac,
                                        &err_msg,
                                    )
                                    .await;
                            } else {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            }
                            continue;
                        }
                    } else {
                        bluetooth.suppress_aa_wireless_profile();
                        info!(
                            "{} 🔌 Wired USB detected — stopped AA Wireless Bluetooth advertising",
                            NAME
                        );
                    }
                } else {
                    warn!(
                        "{} bt_wireless_proxy requested but Bluetooth was not initialized; restart after clearing aa_server_tcp_addr",
                        NAME
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            }
        } else if let Some(ref wifi_conf) = wifi_config {
            if !usb_connected.load(Ordering::Relaxed)
                && (!(cfg.quick_reconnect && profile_connected.load(Ordering::Relaxed))
                    || cfg.action_requested == Some(Action::Stop))
            {
                if let Some(ref mut bluetooth) = bluetooth {
                    // bluetooth handshake
                    let wired = cfg.wired.clone();
                    let outcome = tokio::select! {
                        result = bluetooth.aa_handshake(
                            cfg.connect.clone(),
                            wifi_conf.clone(),
                            tcp_start.clone(),
                            Duration::from_secs(cfg.bt_timeout_secs.into()),
                            cfg.action_requested == Some(Action::Stop),
                            cfg.quick_reconnect,
                            cfg.bt_poweroff,
                            cfg.bt_sco,
                            cfg.bt_sco_keep_bluetooth_alive,
                            restart_tx.subscribe(),
                            restart_tx.clone(),
                            profile_connected.clone(),
                            config.clone(),
                        ) => Some(result),
                        _ = wait_for_wired_usb(wired) => None,
                    };

                    match outcome {
                        Some(Ok(())) => {
                            // A restart event sent while the handshake ran belongs to the
                            // previous session: the quick_reconnect task of that session sends
                            // one when it exits, after unregistering HSP (hundreds of ms after
                            // the drain at the top of this loop). Left queued it would tear
                            // down the new session right after it starts, again and again.
                            drain_restart_events(&mut need_restart);
                        }
                        Some(Err(e)) => {
                            error!("{} bluetooth AA handshake error: {}", NAME, e);
                            // With the early phone options (AppConfig::early_version_exchange)
                            // the phone has just dropped a session it held for minutes and needs
                            // a few seconds; retrying every 200 ms made it stop answering for the
                            // rest of the drive (VW ID. Buzz, Galaxy S23 Ultra).
                            let pause = if cfg.early_version_exchange {
                                std::time::Duration::from_secs(3)
                            } else {
                                std::time::Duration::from_millis(200)
                            };
                            tokio::time::sleep(pause).await;
                            continue;
                        }
                        None => {
                            bluetooth.suppress_aa_wireless_profile();
                            info!(
                                "{} 🔌 Wired USB detected — stopped AA Wireless Bluetooth advertising",
                                NAME
                            );
                        }
                    }
                } else {
                    warn!(
                        "{} Bluetooth AA handshake requested but Bluetooth was not initialized; restart after clearing aa_server_tcp_addr",
                        NAME
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            }
        }

        // handshake done, only the USB side is left
        if let Some(ref mut leds) = led_manager {
            leds.set_status(LedStatus::Connecting).await;
        }
        if !cfg.change_usb_order {
            // While the car is slow to start the accessory, io_loop may ask for the phone side
            // to be refreshed (AppConfig::early_md_refresh_secs): run a new Bluetooth
            // handshake then, without touching the USB wait.
            let refresh_capable = cfg.early_md_refresh_secs > 0
                && !cfg.bt_wireless_proxy
                && wifi_config.is_some()
                && bluetooth.is_some();
            let usb_fut = enable_usb_if_present(
                &mut usb,
                &hu_accessory,
                cfg.usb_gadget_require_accessory_start,
            );
            tokio::pin!(usb_fut);
            let usb_ok = loop {
                tokio::select! {
                    ok = &mut usb_fut => break ok,
                    _ = phone_refresh.notified(), if refresh_capable => {
                        let (Some(bt), Some(wifi_conf)) = (bluetooth.as_mut(), wifi_config.as_ref()) else {
                            continue;
                        };
                        info!(
                            "{} 🔁 phone refresh requested while waiting for the car: new Bluetooth handshake, USB side kept",
                            NAME
                        );
                        // The phone refuses a new session for a few seconds after the last one
                        // dropped ("connection abort" at stage #1), so pause first and retry.
                        // Keep polling the USB future throughout: it answers the car's requests.
                        let mut usb_done = None;
                        for attempt in 1..=3u32 {
                            let pause_until = tokio::time::Instant::now()
                                + Duration::from_secs(if attempt == 1 { 4 } else { 6 });
                            loop {
                                tokio::select! {
                                    _ = tokio::time::sleep_until(pause_until) => break,
                                    ok = &mut usb_fut, if usb_done.is_none() => usb_done = Some(ok),
                                }
                            }
                            let handshake = bt.aa_handshake(
                                cfg.connect.clone(),
                                wifi_conf.clone(),
                                tcp_start.clone(),
                                Duration::from_secs(cfg.bt_timeout_secs.into()),
                                false,
                                cfg.quick_reconnect,
                                cfg.bt_poweroff,
                                cfg.bt_sco,
                                cfg.bt_sco_keep_bluetooth_alive,
                                restart_tx.subscribe(),
                                restart_tx.clone(),
                                profile_connected.clone(),
                                config.clone(),
                            );
                            tokio::pin!(handshake);
                            let result = loop {
                                tokio::select! {
                                    r = &mut handshake => break Some(r),
                                    ok = &mut usb_fut, if usb_done.is_none() => usb_done = Some(ok),
                                    _ = tokio::time::sleep(Duration::from_secs(90)) => break None,
                                }
                            };
                            match result {
                                Some(Ok(())) => {
                                    info!("{} 🔁 phone refresh: Bluetooth handshake done (try {}/3)", NAME, attempt);
                                    break;
                                }
                                Some(Err(e)) => warn!("{} 🔁 phone refresh: Bluetooth handshake failed (try {}/3): {}", NAME, attempt, e),
                                None => warn!("{} 🔁 phone refresh: Bluetooth handshake timed out (try {}/3)", NAME, attempt),
                            }
                        }
                        if let Some(ok) = usb_done {
                            break ok;
                        }
                    }
                }
            };
            if !usb_ok {
                if aa_proxy_rs::usb_functionfs::long_accessory_waits() {
                    // io_loop may wait minutes for usb_accessory_ready: wake it, it finds no
                    // session, drops the phone connection and sends the one restart for this
                    // iteration. Wait for that restart here, so it cannot land in (and tear
                    // down) the NEXT iteration's session.
                    usb_accessory_ready.notify_one();
                    let _ =
                        tokio::time::timeout(Duration::from_secs(20), need_restart.recv()).await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                continue;
            }
            usb_accessory_ready.notify_one();
        }

        // inform via LED about successful connection
        iteration_completed = true;
        led_error = false;
        if let Some(ref mut leds) = led_manager {
            leds.set_status(LedStatus::Connected).await;
        }
        // wait for restart notification
        let session_started = Instant::now();
        let _ = need_restart.recv().await;
        bluetooth::session_ended(session_started.elapsed());
        if session_started.elapsed() < SHORT_SESSION {
            short_sessions += 1;
        } else {
            short_sessions = 0;
        }

        if shutdown_requested.load(Ordering::Relaxed) {
            info!(
                "{} 🛑 shutdown in progress, exiting main connection loop without reconnecting",
                NAME
            );
            break Ok(());
        }

        // Re-read config before reconnect handling so runtime config changes apply immediately.
        let restart_cfg = config.read().await.clone();
        rearm_usb_if_present(
            &mut usb,
            restart_cfg.usb_gadget_rearm_on_disconnect,
            restart_cfg.usb_gadget_rearm_cooldown_ms,
        )
        .await;

        if short_sessions >= SHORT_SESSIONS_LIMIT
            && restart_cfg.quick_reconnect
            && profile_connected.load(Ordering::Relaxed)
        {
            // Quick restarts keep failing: start over with a full Bluetooth handshake, so
            // whatever state keeps breaking the sessions (a stale connection or event) is gone.
            warn!(
                "{} 🔁 {} sessions in a row ended within {:?}: dropping the Bluetooth connection for a full reconnect",
                NAME, short_sessions, SHORT_SESSION
            );
            short_sessions = 0;
            let _ = restart_tx.send(Some(Action::Stop));
            let deadline = Instant::now() + Duration::from_secs(5);
            while profile_connected.load(Ordering::Relaxed) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            profile_connected.store(false, Ordering::Relaxed);
        }
        if !(restart_cfg.quick_reconnect && profile_connected.load(Ordering::Relaxed)) {
            info!(
                "{} 📵 TCP/USB connection closed or not started, trying again...",
                NAME
            );
            if !restart_cfg.usb_gadget_rearm_on_disconnect {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        } else {
            info!(
                "{} 📵 TCP/USB connection closed or not started, quick restart...",
                NAME
            );
        }

        // TODO: make proper main loop with cancelation
        cfg = restart_cfg;
    }
}

/// A session that ends sooner than this after it started counts as failed right away.
const SHORT_SESSION: Duration = Duration::from_secs(2);
/// After this many such sessions in a row, quick_reconnect is not used for the next one.
const SHORT_SESSIONS_LIMIT: u32 = 3;

/// Drop all queued restart events (see the callers for why they are stale).
fn drain_restart_events(rx: &mut broadcast::Receiver<Option<Action>>) {
    loop {
        match rx.try_recv() {
            Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
}

/// Returns the full device serial number from Device Tree
pub fn get_serial_number() -> Result<String> {
    Ok(
        fs::read_to_string("/sys/firmware/devicetree/base/serial-number")?
            .trim_end_matches(char::from(0))
            .trim()
            .to_string(),
    )
}

fn render_template(template: &str, vars: &[(&str, &str)]) -> String {
    let mut output = template.to_string();
    for (key, value) in vars {
        let placeholder = format!("{{{{{}}}}}", key);
        output = output.replace(&placeholder, value);
    }
    output
}

/// Logs an error when `wpa_passphrase` is not usable by hostapd, so it is
/// visible why the default password is used instead.
fn check_wpa_passphrase(config: &AppConfig) {
    if let Err(e) = validate_wpa_passphrase(&config.wpa_passphrase) {
        error!(
            "{} 🔑 invalid wpa_passphrase in config: {}; using the default Wi-Fi password <b>\"{}\"</> instead",
            NAME, e, IDENTITY_NAME
        );
    }
}

fn generate_hostapd_conf(config: AppConfig) -> std::io::Result<()> {
    check_wpa_passphrase(&config);
    info!(
        "{} 🗃️ Generating config from input template: <bold><green>{}</>",
        NAME, HOSTAPD_CONF_IN
    );

    // Technically for IEEE802.11g we have to use g but AFAIK b is fine.
    let hostapd_mode = if config.band == "5" || config.band == "6" {
        "a"
    } else {
        "g"
    };

    let template = fs::read_to_string(HOSTAPD_CONF_IN)?;

    // Eventually: For 6 GHz, we will need more options like opclass.
    let rendered = render_template(
        &template,
        &[
            ("HW_MODE", hostapd_mode),
            ("BE_MODE", if config.wifi_version >= 7 { "1" } else { "0" }),
            ("AX_MODE", if config.wifi_version >= 6 { "1" } else { "0" }),
            ("AC_MODE", if config.wifi_version >= 5 { "1" } else { "0" }),
            ("N_MODE", if config.wifi_version >= 4 { "1" } else { "0" }),
            ("COUNTRY_CODE", &config.country_code),
            ("CHANNEL", &config.channel.to_string()),
            ("SSID", &config.ssid),
            ("WPA_PASSPHRASE", config.effective_wpa_passphrase()),
        ],
    );

    info!(
        "{} 💾 Saving generated file as: <bold><green>{}</>",
        NAME, HOSTAPD_CONF_OUT
    );
    fs::write(HOSTAPD_CONF_OUT, rendered)
}

fn generate_network_conf(config: &AppConfig, input: &str, output: &str) -> std::io::Result<()> {
    info!(
        "{} 🗃️ Generating config from input template: <bold><green>{}</>",
        NAME, input
    );

    let template = fs::read_to_string(input)?;
    let rendered = render_template(&template, &[("WLAN_SUBNET", &config.wlan_subnet)]);

    info!(
        "{} 💾 Saving generated file as: <bold><green>{}</>",
        NAME, output
    );
    fs::write(output, rendered)
}

fn main() -> Result<()> {
    let started = Instant::now();

    // CLI arguments
    let args = Args::parse();

    // parse config
    let mut config = match AppConfig::load(args.config.clone()) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "Failed to start aa-proxy-rs due to invalid configuration in: {}.  Error:\n{}",
                args.config.display(),
                e
            );
            std::process::exit(1);
        }
    };
    let config_json = AppConfig::load_config_json().expect("Invalid embedded config.json");

    let web_only = args.web_only.is_some();
    if let Some(Some(ref bindaddr)) = args.web_only {
        config.webserver = Some(bindaddr.clone());
    }
    if web_only && config.webserver.is_none() {
        eprintln!("web-only mode requested but 'webserver' is disabled in config and no bind address was given");
        std::process::exit(1);
    }

    logging_init(&config);
    crash::install_panic_handler(
        config.crash_dir.clone(),
        config.crash_handler_enabled && !config.log_ram_only,
    );
    info!(
        "🛸 <b><blue>aa-proxy-rs</> is starting, build: {}, git: {}-{}",
        env!("BUILD_DATE"),
        env!("GIT_DATE"),
        env!("GIT_HASH")
    );

    // generate system configs from template and exit
    if args.generate_system_config {
        generate_network_conf(&config, DNSMASQ_CONF_IN, DNSMASQ_CONF_OUT)
            .expect("error generating config from template");
        generate_network_conf(&config, INTERFACES_IN, INTERFACES_OUT)
            .expect("error generating config from template");

        return Ok(());
    }
    // generate hostapd config from template and exit
    if args.generate_hostapd {
        generate_hostapd_conf(config).expect("error generating config from template");
        return Ok(());
    }

    check_wpa_passphrase(&config);

    // show SBC model
    let mut led_support = false;
    let mut button_support = false;
    if let Ok(model) = device_info::get_sbc_model() {
        info!("{} 📟 host device: <bold><blue>{}</>", NAME, model);
        if model.starts_with("AAWireless") {
            led_support = true;
            // The aaw1 boards (cs307 and cs317) report "AAWireless 1". They wire
            // the same RGB LEDs as the later boards, but their buttons stay off.
            button_support = !model.starts_with("AAWireless 1");
        }
    }

    // Log which I/O backend is active
    #[cfg(feature = "io-uring")]
    info!("⚙️ I/O backend: <b><green>io_uring</> (kernel async I/O)");
    #[cfg(not(feature = "io-uring"))]
    info!("⚙️ I/O backend: <b><yellow>tokio async</> (standard async I/O)");

    if cfg!(feature = "io-uring") && !config.dhu && !web_only {
        error!(
            "{} 🔴 the real USB-gadget (FunctionFS) head-unit path isn't supported yet in \
             builds with the 'io-uring' feature (see src/usb_functionfs.rs for the why). \
             Rebuild without 'io-uring', or set dhu=true to use the TCP head-unit-emulator \
             path instead.",
            NAME
        );
        std::process::exit(1);
    }

    // check and display config
    if args.config.exists() {
        info!(
            "{} ⚙️ config loaded from file: {}",
            NAME,
            args.config.display()
        );
    } else {
        warn!(
            "{} ⚙️ config file: {} doesn't exist, defaults used",
            NAME,
            args.config.display()
        );
    }
    debug!("{} ⚙️ startup configuration: {:#?}", NAME, config);

    // The outputs may have been changed outside of the web interface (restored
    // backup, factory reset, edited file): bring config.txt in line with them.
    boot_config::sync_hdmi_blocking(&config.inject_displays_file);

    if let Some(ref wired) = config.wired {
        info!(
            "{} 🔌 enabled wired USB connection with {:04X?}",
            NAME, wired
        );
    }
    info!(
        "{} 📜 Log file path: <b><green>{}</>",
        NAME,
        if config.log_ram_only {
            "RAM only (no application log file)".to_owned()
        } else {
            config.logfile.display().to_string()
        }
    );
    info!(
        "{} 💥 Panic reports: <b><green>{}</> dir=<b><green>{}</>",
        NAME,
        if crash::is_crash_handler_enabled() {
            "enabled"
        } else {
            "disabled"
        },
        config.crash_dir.display()
    );
    info!(
        "{} 🖼️ SDR UI overrides: <b><green>{}</> file=<b><green>{}</> autocreate={}",
        NAME,
        if config.sdr_ui_override_enabled {
            "enabled"
        } else {
            "disabled"
        },
        config.sdr_ui_override_file.display(),
        config.sdr_ui_override_autocreate_profiles
    );
    if config.startup_delay > 0 {
        thread::sleep(Duration::from_secs(config.startup_delay.into()));
        info!(
            "{} 💤 Startup delayed by <b><blue>{}</> seconds",
            NAME, config.startup_delay
        );
    }
    if config.early_version_exchange {
        aa_proxy_rs::mitm::load_last_hu_version();
    }

    if web_only {
        info!(
            "{} 🌐 web-only mode: skipping kernel module, network and USB/Bluetooth setup",
            NAME
        );
    } else {
        if should_prepare_kernel_firmware_path(&config) {
            configure_kernel_module_path_for_config(&config);
        }
        preload_kernel_modules_for_config(&config);
        bring_external_ap_sta_iface_up_for_config(&config);
    }

    // notify for syncing threads
    let (restart_tx, _) = broadcast::channel(1);
    let tcp_start = Arc::new(Notify::new());
    let tcp_start_cloned = tcp_start.clone();
    let tcp_phone_connected = Arc::new(Notify::new());
    let tcp_phone_connected_cloned = tcp_phone_connected.clone();
    let tcp_phone_connection_seq = Arc::new(AtomicU64::new(0));
    let tcp_phone_connection_seq_cloned = tcp_phone_connection_seq.clone();
    #[cfg(feature = "wasm-scripting")]
    let wasm_hooks_dir = config.wasm_hooks_dir.clone();
    // The USB waits and the write transfer size, before tokio_main and io_loop start: both runtimes
    // start together, and io_loop can compute its accessory-switch timeout right away (direct TCP
    // mode waits for the HU first), which must already see the configured waits.
    aa_proxy_rs::usb_functionfs::ACCESSORY_START_WAIT_SECS.store(
        config.usb_gadget_accessory_start_wait_secs,
        std::sync::atomic::Ordering::Relaxed,
    );
    aa_proxy_rs::usb_functionfs::ENABLE_WAIT_SECS.store(
        config.usb_gadget_enable_wait_secs,
        std::sync::atomic::Ordering::Relaxed,
    );
    aa_proxy_rs::ffs_io::WRITE_TRANSFER_BYTES.store(
        config.usb_gadget_write_transfer_bytes,
        std::sync::atomic::Ordering::Relaxed,
    );
    let config = Arc::new(RwLock::new(config));
    let config_json = Arc::new(RwLock::new(config_json));
    let config_cloned = config.clone();
    let tx = Arc::new(Mutex::new(None));
    let tx_cloned = tx.clone();
    let sensor_channel = Arc::new(Mutex::new(None));
    let sensor_channel_cloned = sensor_channel.clone();
    let input_channel = Arc::new(Mutex::new(None));
    let input_channel_cloned = input_channel.clone();
    let profile_connected = Arc::new(AtomicBool::new(false));
    let last_battery_data = Arc::new(RwLock::new(None));
    let last_battery_data_cloned = last_battery_data.clone();
    let battery_runtime = BatteryRuntime::default();
    let battery_runtime_cloned = battery_runtime.clone();
    let last_odometer_data = Arc::new(RwLock::new(None));
    let last_speed: Arc<RwLock<Option<i32>>> = Arc::new(RwLock::new(None));
    let last_speed_cloned = last_speed.clone();
    let last_service_discovery_response = Arc::new(RwLock::new(None));
    let last_service_discovery_response_cloned = last_service_discovery_response.clone();
    let media_tap_endpoints: SharedMediaTapEndpoints = Arc::new(RwLock::new(Vec::new()));
    let media_tap_endpoints_cloned = media_tap_endpoints.clone();
    let shared_media_channels: SharedMediaChannels = Arc::new(Mutex::new(HashMap::new()));
    let shared_media_channels_cloned = shared_media_channels.clone();
    let companion_ip: SharedCompanionIp = Arc::new(RwLock::new(None));
    let companion_ip_cloned = companion_ip.clone();
    let last_tire_pressure_data = Arc::new(RwLock::new(None));
    let usb_connected = Arc::new(AtomicBool::new(false));
    let usb_connected_cloned = usb_connected.clone();
    let usb_accessory_ready = Arc::new(Notify::new());
    let usb_accessory_ready_cloned = usb_accessory_ready.clone();
    let phone_refresh = Arc::new(Notify::new());
    let phone_refresh_cloned = phone_refresh.clone();
    let hu_accessory: SharedAccessorySession = Arc::new(Mutex::new(None));
    let hu_accessory_cloned = hu_accessory.clone();
    let (ws_event_tx, _ws_event_rx) = broadcast::channel(256);
    let ws_event_tx_cloned = ws_event_tx.clone();

    // build and spawn main tokio runtime
    // Never run with a single worker: on 1-core boards (Milk-V Duo etc.)
    // `available_parallelism()` is 1, and then any blocking call on the runtime
    // (sysfs/configfs/UDC I/O, ...) freezes everything, including the webserver
    // and the SIGTERM handler. A second worker keeps those alive.
    let worker_threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(2);
    let mut runtime = Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .thread_name("aa-proxy-worker")
        .enable_all()
        .build()
        .unwrap();

    // feeds the live data used by overlay text templates ({{name}})
    {
        let _guard = runtime.enter();
        aa_proxy_rs::overlay_vars::spawn_ws_collector(ws_event_tx.subscribe());
        spawn_battery_topic_collector(
            ws_event_tx.subscribe(),
            tx.clone(),
            sensor_channel.clone(),
            last_battery_data.clone(),
            battery_runtime.clone(),
        );
        aa_proxy_rs::night_mode::spawn_injector(config.clone(), tx.clone(), sensor_channel.clone());
    }

    // heartbeat updated by scheduler_probe[0], watched by a plain OS thread
    let heartbeat = Arc::new(AtomicU64::new(0));
    spawn_stall_watchdog(heartbeat.clone());

    // Scheduler-latency probe: one task per worker thread, each ticking
    // every 200ms. If a tick's actual gap exceeds 1s, something blocked
    // that worker thread for a while (e.g. a synchronous syscall or
    // long-running computation on the async runtime). Used to root-cause
    // the periodic video write-queue-full/resync stalls.
    let probe_workers = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    for probe_id in 0..probe_workers {
        let heartbeat = heartbeat.clone();
        runtime.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(200));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last = Instant::now();
            loop {
                ticker.tick().await;
                let now = Instant::now();
                if probe_id == 0 {
                    heartbeat.store(monotonic_ms(), Ordering::Relaxed);
                }
                let gap = now.duration_since(last);
                if gap > Duration::from_secs(1) {
                    warn!(
                        "scheduler_probe[{probe_id}]: tick gap {}ms (expected ~200ms) - possible tokio runtime stall",
                        gap.as_millis()
                    );
                }
                last = now;
            }
        });
    }

    let restart_tx_cloned = restart_tx.clone();
    let profile_connected_cloned = profile_connected.clone();

    #[cfg(feature = "wasm-scripting")]
    let wasm_config_store = Arc::new(WasmConfigStore::load_default());

    #[cfg(feature = "wasm-scripting")]
    let script_parameters = ScriptParameters {
        ws_event_tx: ws_event_tx.clone(),
        wasm_config_store,
        config: config.clone(),
    };
    #[cfg(feature = "wasm-scripting")]
    let script_registry = start_wasm_engine(
        &mut runtime,
        wasm_hooks_dir.to_string_lossy().into_owned(),
        script_parameters,
    )
    .ok();
    #[cfg(not(feature = "wasm-scripting"))]
    let script_registry = None;
    let script_registry_cloned = script_registry.clone();

    runtime.spawn(async move {
        tokio_main(
            config_cloned,
            config_json.clone(),
            restart_tx_cloned,
            tcp_start,
            tcp_phone_connected,
            tcp_phone_connection_seq,
            args.config.clone(),
            tx_cloned,
            sensor_channel_cloned,
            input_channel_cloned,
            last_battery_data_cloned,
            battery_runtime_cloned,
            last_odometer_data,
            last_speed_cloned,
            last_service_discovery_response_cloned,
            media_tap_endpoints_cloned,
            shared_media_channels_cloned,
            companion_ip_cloned,
            last_tire_pressure_data,
            led_support,
            button_support,
            profile_connected_cloned,
            usb_connected_cloned,
            usb_accessory_ready_cloned,
            phone_refresh_cloned,
            hu_accessory_cloned,
            ws_event_tx_cloned,
            script_registry_cloned,
            web_only,
        )
        .await
    });

    if web_only {
        // only the webserver task is running; block until a signal exits the process
        runtime.block_on(std::future::pending::<()>());
    } else {
        // start tokio_uring runtime simultaneously
        run_io_loop!(
            runtime,
            io_loop(
                restart_tx,
                tcp_start_cloned,
                tcp_phone_connected_cloned,
                tcp_phone_connection_seq_cloned,
                config,
                tx,
                sensor_channel,
                input_channel,
                last_battery_data,
                battery_runtime,
                last_speed,
                last_service_discovery_response,
                media_tap_endpoints,
                companion_ip,
                usb_connected,
                usb_accessory_ready,
                phone_refresh,
                hu_accessory,
                script_registry.clone(),
                ws_event_tx.clone(),
                shared_media_channels,
            )
        );
    }

    info!(
        "🚩 aa-proxy-rs terminated, running time: {}",
        format_duration(started.elapsed()).to_string()
    );

    Ok(())
}
