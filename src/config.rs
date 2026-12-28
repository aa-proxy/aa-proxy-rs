use crate::config_types::{
    BluetoothAddressList, EvConnectorTypes, HexdumpLevel, InjectClusterCodecResolution,
    InjectDisplayTypes, UsbId,
};
use indexmap::IndexMap;
use serde::de::{Deserializer, Error as DeError};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use simplelog::*;
use std::io::Error;
use std::process::Command;
use std::{fmt::Display, fs, io, path::PathBuf, str::FromStr, sync::Arc};
use tokio::sync::RwLock;
use toml_edit::{value, DocumentMut};

// module name for logging engine
const NAME: &str = "<i><bright-black> config: </>";

// Device identity (Bluetooth alias + SSID)
pub const IDENTITY_NAME: &str = "aa-proxy";
#[macro_export]
macro_rules! base_config_dir {
    () => {
        "/etc/aa-proxy-rs"
    };
}
pub const BASE_CONFIG_DIR: &str = base_config_dir!();
pub const TCP_SERVER_PORT: i32 = 5288;
pub const TCP_DHU_PORT: i32 = 5277;

pub const DEFAULT_WASM_HOOKS_DIR: &str = "/data/wasm-hooks";
pub const DEFAULT_CRASH_DIR: &str = "/data/aa-proxy-rs/crashes";
pub const DEFAULT_SDR_UI_OVERRIDE_FILE: &str =
    concat!(base_config_dir!(), "/sdr-ui-overrides.toml");
pub const DEFAULT_INJECT_DISPLAYS_FILE: &str = concat!(base_config_dir!(), "/inject-displays.toml");
pub const DEFAULT_MAP_ALBUM_ART_FILE: &str = "/data/aa-proxy-rs/map-album-art.png";
pub const DEFAULT_OVERLAY_TEXT_PATH: &str = "/dev/shm/overlay.json";
pub const DEFAULT_HDMI_DRM_DEVICE: &str = "/dev/dri/card0";

pub type SharedConfig = Arc<RwLock<AppConfig>>;
pub type SharedConfigJson = Arc<RwLock<ConfigJson>>;

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Reconnect,
    Reboot,
    Stop,
}

#[derive(Clone)]
pub struct WifiConfig {
    pub ip_addr: String,
    pub port: i32,
    pub ssid: String,
    pub bssid: String,
    pub wpa_key: String,
}

pub fn empty_string_as_none<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: FromStr,
    T::Err: Display,
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Str(String),
        Int(i64),
        Float(f64),
    }

    let v: Option<Repr> = Option::deserialize(deserializer)?;
    match v {
        None => Ok(None),
        Some(Repr::Str(s)) if s.trim().is_empty() => Ok(None),
        Some(Repr::Str(s)) => T::from_str(s.trim()).map(Some).map_err(DeError::custom),
        Some(Repr::Int(i)) => T::from_str(&i.to_string())
            .map(Some)
            .map_err(DeError::custom),
        Some(Repr::Float(f)) => T::from_str(&f.to_string())
            .map(Some)
            .map_err(DeError::custom),
    }
}

fn default_overlay_text_path() -> PathBuf {
    PathBuf::from(DEFAULT_OVERLAY_TEXT_PATH)
}

fn empty_string_as_default_overlay_text_path<'de, D>(deserializer: D) -> Result<PathBuf, D::Error>
where
    D: Deserializer<'de>,
{
    let v: Option<String> = Option::deserialize(deserializer)?;
    match v {
        Some(s) if !s.trim().is_empty() => Ok(PathBuf::from(s.trim())),
        _ => Ok(default_overlay_text_path()),
    }
}

fn default_overlay_font_path() -> PathBuf {
    PathBuf::new()
}

fn empty_string_as_default_overlay_font_path<'de, D>(deserializer: D) -> Result<PathBuf, D::Error>
where
    D: Deserializer<'de>,
{
    let v: Option<String> = Option::deserialize(deserializer)?;
    match v {
        Some(s) if !s.trim().is_empty() => Ok(PathBuf::from(s.trim())),
        _ => Ok(default_overlay_font_path()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BtScoMediaBridgeAudioType {
    Guidance,
    Media,
    Auto,
}

impl Default for BtScoMediaBridgeAudioType {
    fn default() -> Self {
        Self::Guidance
    }
}

impl Display for BtScoMediaBridgeAudioType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Guidance => "guidance",
            Self::Media => "media",
            Self::Auto => "auto",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BtScoMediaBridgeLimiter {
    Off,
    Hard,
    Soft,
}

impl Default for BtScoMediaBridgeLimiter {
    fn default() -> Self {
        Self::Off
    }
}

impl Display for BtScoMediaBridgeLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Hard => "hard",
            Self::Soft => "soft",
        })
    }
}

impl BtScoMediaBridgeLimiter {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Hard,
            2 => Self::Soft,
            _ => Self::Off,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Hard => 1,
            Self::Soft => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BtScoMediaBridgeResampler {
    Repeat,
    Linear,
    /// Windowed-sinc 6x upsampling + low-shelf boost + soft high-frequency exciter (voice "enhanced").
    Enhanced,
}

impl Default for BtScoMediaBridgeResampler {
    fn default() -> Self {
        Self::Repeat
    }
}

impl Display for BtScoMediaBridgeResampler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Repeat => "repeat",
            Self::Linear => "linear",
            Self::Enhanced => "enhanced",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BtScoMicEchoControl {
    Off,
    Ducking,
}

impl Default for BtScoMicEchoControl {
    fn default() -> Self {
        Self::Off
    }
}

impl Display for BtScoMicEchoControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Ducking => "ducking",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoInMotionLevel {
    Low,
    Full,
}

impl Default for VideoInMotionLevel {
    fn default() -> Self {
        Self::Full
    }
}

impl Display for VideoInMotionLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Low => "low",
            Self::Full => "full",
        })
    }
}

/// Day/night map theme sent to the phone (SENSOR_NIGHT_MODE), see `night_mode.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NightMode {
    /// Leave it to the head unit (current behavior).
    #[default]
    Off,
    /// Night between sunset and sunrise, from `night_mode_location` or the head unit's GPS.
    Auto,
    /// Always day.
    Day,
    /// Always night.
    Night,
}

impl Display for NightMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Day => "day",
            Self::Night => "night",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OverlayHwAccel {
    None,
    Auto,
    V4l2,
    /// Sophgo SG2000/SG2002 (Milk-V Duo S) hardware codec through the vendor cvi_mpi libraries.
    Cvi,
}

impl Default for OverlayHwAccel {
    fn default() -> Self {
        Self::None
    }
}

impl Display for OverlayHwAccel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Auto => "auto",
            Self::V4l2 => "v4l2",
            Self::Cvi => "cvi",
        })
    }
}

impl<'de> Deserialize<'de> for OverlayHwAccel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "v4l2" | "hardware" | "hw" => Ok(Self::V4l2),
            "cvi" => Ok(Self::Cvi),
            "none" | "software" | "sw" | "" => Ok(Self::None),
            other => Err(serde::de::Error::custom(format!(
                "invalid overlay_hw_accel: '{other}', expected 'none', 'auto', 'v4l2', or 'cvi'"
            ))),
        }
    }
}

fn webserver_default_bind() -> Option<String> {
    Some("0.0.0.0:80".into())
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Requires {
    /// No dependency. The field/section is always visible and enabled.
    #[default]
    None,
    /// Single field that must be truthy: boolean=true, integer non-zero,
    /// string non-empty, select non-empty, multiselect non-empty.
    Single(String),
    /// Multiple fields that must ALL be truthy.
    All(Vec<String>),
    /// A structured predicate. Currently supported:
    /// - `{ "field": "...", "equals": "..." }` — string/select equality.
    /// - `{ "field": "...", "contains": "..." }` — multiselect contains value.
    Predicate(RequiresPredicate),
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct RequiresPredicate {
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ConfigValue {
    pub typ: String,
    pub description: String,
    pub values: Option<Vec<String>>,
    /// Hide behind the "show advanced" UI toggle when true.
    pub advanced: bool,
    /// Visibility / enabled dependency on another field's truthiness or
    /// specific value. Skipped from serialization when None.
    #[serde(skip_serializing_if = "is_requires_none")]
    pub requires: Requires,
}

fn is_requires_none(r: &Requires) -> bool {
    matches!(r, Requires::None)
}

#[serde_as]
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ConfigValues {
    pub title: String,
    pub values: IndexMap<String, ConfigValue>,
    /// Open the section's <details> closed when true.
    pub collapsed_by_default: bool,
    /// Nested groups within this section. Rendered as sub-cards.
    pub subsections: Vec<ConfigValues>,
    /// Hide the whole section behind the "show advanced" UI toggle.
    #[serde(default)]
    pub advanced: bool,
    /// Visibility / enabled dependency on another field's truthiness or
    /// specific value, scoped to the entire section.
    #[serde(default, skip_serializing_if = "is_requires_none")]
    pub requires: Requires,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ConfigJson {
    pub titles: Vec<ConfigValues>,
}

/// Legacy/companion-app friendly representation of `static/config.json`.
///
/// The web UI can render nested `subsections`, section-level `advanced`, and
/// `requires` metadata. Older companion app builds, however, still expect
/// `/config-data` to look like the pre-nesting shape:
///
/// `{ "titles": [{ "title": "...", "values": { "key": { typ, description, values } } }] }`
///
/// Keep this DTO intentionally small so clients using the old Moshi models do
/// not need to understand web-only metadata.
#[derive(Debug, Clone, Serialize)]
pub struct ConfigDataJson {
    pub titles: Vec<ConfigDataValues>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigDataValues {
    pub title: String,
    pub values: IndexMap<String, ConfigDataValue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigDataValue {
    pub typ: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

impl ConfigJson {
    /// Flatten nested sections for `/config-data` consumers that still use the
    /// original companion-app schema. Nested section titles are rendered as a
    /// breadcrumb, e.g. `MITM / Display injection / Cluster`.
    pub fn to_flat_config_data(&self) -> ConfigDataJson {
        let mut titles = Vec::new();

        for section in &self.titles {
            flatten_config_data_section(section, "", &mut titles);
        }

        ConfigDataJson { titles }
    }
}

fn flatten_config_data_section(
    section: &ConfigValues,
    parent_title: &str,
    out: &mut Vec<ConfigDataValues>,
) {
    let title = match (parent_title.is_empty(), section.title.is_empty()) {
        (true, true) => String::new(),
        (true, false) => section.title.clone(),
        (false, true) => parent_title.to_string(),
        (false, false) => format!("{} / {}", parent_title, section.title),
    };

    if !section.values.is_empty() {
        let values = section
            .values
            .iter()
            .map(|(key, value)| {
                (
                    key.clone(),
                    ConfigDataValue {
                        typ: value.typ.clone(),
                        description: value.description.clone(),
                        values: value.values.clone(),
                    },
                )
            })
            .collect();

        out.push(ConfigDataValues {
            title: title.clone(),
            values,
        });
    }

    for subsection in &section.subsections {
        flatten_config_data_section(subsection, &title, out);
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AppConfig {
    pub advertise: bool,
    pub enable_companion_bt: bool,
    /// Require application-level HMAC auth for Classic Bluetooth companion transport.
    /// Pairing/pairable behavior is unchanged; auth gates companion commands after RFCOMM connect.
    pub companion_bt_auth_required: bool,
    /// Shared companion BT auth token. Empty + auth_required enables provisioning mode: only
    /// AUTH_STATUS/AUTH_SET_TOKEN are accepted until the companion app provisions a token.
    pub companion_bt_auth_token: String,
    pub dongle_mode: bool,
    /// Comma-separated kernel modules to modprobe during startup.
    /// No driver is added automatically; list any USB Wi-Fi driver explicitly, e.g. rt2800usb.
    pub preload_kernel_modules: String,
    /// Optional firmware search directory for kernel modules that need firmware blobs.
    /// If present and non-empty, it is written to /sys/module/firmware_class/parameters/path before preload_kernel_modules are modprobed.
    pub kernel_module_path: String,
    /// Experimental AA Wireless Bluetooth Proxy. Disabled by default.
    /// bridge = accept the phone AA RFCOMM connection, connect to the HU RFCOMM
    /// endpoint from the same adapter, and relay/log both directions.
    /// probe = connect to the HU RFCOMM endpoint and emulate only the BT Wi-Fi bootstrap.
    /// car-wifi-mitm = delay/modify BT Wi-Fi bootstrap, join car Wi-Fi, and raw-relay TCP.
    #[serde(alias = "bt_wireless_poc")]
    pub bt_wireless_proxy: bool,
    #[serde(alias = "bt_wireless_poc_mode")]
    pub bt_wireless_proxy_mode: String,
    #[serde(alias = "bt_wireless_poc_hu_mac")]
    pub bt_wireless_proxy_hu_mac: String,
    /// When HU is not paired/trusted, keep the adapter pairable/discoverable for this many seconds.
    pub bt_wireless_proxy_pairing_window_secs: u64,
    /// During HU pairing preflight, temporarily make the local adapter look phone-like
    /// (alias + Bluetooth Classic Class of Device) so HUs that filter non-phone devices
    /// may list or accept it. Restored after the pairing window.
    pub bt_wireless_proxy_phone_like_pairing: bool,
    /// Temporary alias used only during phone-like HU pairing preflight. Empty = AndroidAuto.
    pub bt_wireless_proxy_phone_like_pairing_alias: String,
    /// Temporary Bluetooth Classic Class of Device used only during phone-like HU pairing
    /// preflight. Examples: 0x00020C (phone/smartphone), 0x5A020C (phone-like with service bits).
    pub bt_wireless_proxy_phone_like_pairing_class: String,
    /// Register extra dummy phone-like SDP service UUIDs in bt_wireless_proxy mode.
    /// This is useful for HUs such as MBUX that classify paired devices by SDP UUIDs.
    /// The AA Wireless UUID is never removed. Disabled by default.
    pub bt_wireless_proxy_phone_like_sdp_profiles: bool,
    /// Profile set for dummy phone-like SDP records: minimal or full.
    pub bt_wireless_proxy_phone_like_sdp_profile_set: String,
    /// car-wifi-mitm Bluetooth rendezvous strategy.
    /// auto/hybrid tries the HU-first buffered path first; hu_first and phone_first
    /// force a strict connection order.
    pub bt_wireless_proxy_rendezvous_mode: String,
    /// car-wifi-mitm HU-first mode: how long to keep the HU RFCOMM connection open
    /// while waiting for the phone. HU frames received meanwhile are buffered.
    pub bt_wireless_proxy_hu_first_wait_phone_secs: u64,
    #[serde(
        default,
        alias = "bt_wireless_poc_hu_channel",
        deserialize_with = "empty_string_as_none"
    )]
    pub bt_wireless_proxy_hu_channel: Option<u8>,
    #[serde(alias = "bt_wireless_poc_tcp_probe")]
    pub bt_wireless_proxy_tcp_probe: bool,
    /// car-wifi-mitm mode: base Wi-Fi interface. Empty falls back to global `iface`.
    /// In proxy_ap this is the stable car-side STA interface, usually wlan0; the
    /// phone-facing AP is created as ap0 on the same PHY/channel.
    pub bt_wireless_proxy_car_wifi_base_iface: String,
    /// car-wifi-mitm mode: optional shell command template used to join the HU Wi-Fi.
    /// Placeholders are shell-quoted: {iface}, {ssid}, {bssid}, {key}, {security}.
    /// Non-empty custom command overrides automatic nmcli/wpa_cli join.
    #[serde(alias = "bt_wireless_poc_car_wifi_join_cmd")]
    pub bt_wireless_proxy_car_wifi_join_cmd: String,
    /// car-wifi-mitm mode: if true and no custom command is configured, try to join
    /// the HU Wi-Fi automatically from Rust using nmcli, wpa_cli, or wpa_supplicant/udhcpc.
    #[serde(alias = "bt_wireless_poc_car_wifi_auto_join")]
    pub bt_wireless_proxy_car_wifi_auto_join: bool,
    /// car-wifi-mitm mode: automatic Wi-Fi join backend.
    /// auto/legacy = nmcli -> wpa_cli -> wpa_supplicant fallback chain,
    /// wpactrl = start/use wpa_supplicant and configure it through its control socket,
    /// wpa_supplicant/wpa_cli/nmcli = force one backend.
    #[serde(alias = "bt_wireless_poc_wifi_join_control")]
    pub bt_wireless_proxy_wifi_join_control: String,
    /// car-wifi-mitm mode: how long to wait for /var/run/wpa_supplicant/<iface>
    /// after starting wpa_supplicant for wpactrl mode.
    pub bt_wireless_proxy_wpactrl_socket_timeout_secs: u64,
    /// car-wifi-mitm mode: how long to wait for the STA interface to be
    /// associated to the HU/car SSID and have an IPv4 address.
    pub bt_wireless_proxy_wifi_association_timeout_secs: u64,
    /// car-wifi-mitm mode: how long to let udhcpc/DHCP attempts run.
    pub bt_wireless_proxy_dhcp_timeout_secs: u64,
    /// car-wifi-mitm mode: keep the aa-proxy AP up and join the car Wi-Fi with a
    /// separate managed STA interface. Requires AP+managed support on the same channel.
    #[serde(alias = "bt_wireless_poc_car_wifi_keep_ap")]
    pub bt_wireless_proxy_car_wifi_keep_ap: bool,
    /// car-wifi-mitm mode: managed STA interface used for joining HU/car Wi-Fi.
    /// Empty falls back to `iface` in takeover mode, or `sta0` in keep_ap/proxy_ap mode.
    #[serde(alias = "bt_wireless_poc_car_wifi_sta_iface")]
    pub bt_wireless_proxy_car_wifi_sta_iface: String,
    /// car-wifi-mitm mode: optional PHY used when creating the managed STA interface.
    /// Empty auto-detects the PHY from the AP interface. Example: "phy1".
    pub bt_wireless_proxy_car_wifi_sta_phy: String,
    /// car-wifi-mitm mode: existing AP interface to keep when keep_ap=true.
    /// Empty falls back to `iface`.
    #[serde(alias = "bt_wireless_poc_car_wifi_ap_iface")]
    pub bt_wireless_proxy_car_wifi_ap_iface: String,
    /// car-wifi-mitm mode: phone-facing Wi-Fi mode.
    /// car_ap/default forwards the HU Wi-Fi credentials to the phone.
    /// proxy_ap uses a single radio: car STA on the base iface, phone AP on a virtual AP iface.
    /// external_ap uses two radios: phone AP on the base iface, car STA on a USB/external iface.
    pub bt_wireless_proxy_phone_wifi_mode: String,
    /// car-wifi-mitm mode: IP address to place in the phone-facing WifiStartRequest.
    /// Empty means auto-detect using `ip route get <hu_ip>` / interface IPv4.
    #[serde(alias = "bt_wireless_poc_rewrite_ip")]
    pub bt_wireless_proxy_rewrite_ip: String,
    /// car-wifi-mitm mode: local TCP port where aa-proxy listens for the phone.
    #[serde(alias = "bt_wireless_poc_proxy_listen_port")]
    pub bt_wireless_proxy_listen_port: u16,
    /// car-wifi-mitm mode: if HU WifiVersionRequest carries WifiProjectionProtocolInfo
    /// ip/port but no explicit WifiStartRequest follows, synthesize WifiStartRequest
    /// from that endpoint to avoid version-bootstrap deadlock on stricter HUs.
    #[serde(alias = "bt_wireless_poc_use_version_projection_fallback")]
    pub bt_wireless_proxy_use_version_projection_fallback: bool,
    /// EXPERIMENTAL car-wifi-mitm: send synthetic WPP WifiPingRequest keepalive frames
    /// to the HU while the local Wi-Fi/TCP leg is being prepared.
    pub bt_wireless_proxy_wpp_keepalive: bool,
    pub bt_wireless_proxy_wpp_keepalive_interval_ms: u64,
    pub debug: bool,
    /// Enable packet debug output independently from global debug logging.
    /// When enabled, pkt_debug lines are emitted at INFO level so `debug = false` can be kept.
    pub pkt_debug: bool,
    pub hexdump_level: HexdumpLevel,
    pub disable_console_debug: bool,
    /// Enable additional packet debug filtering on top of `hexdump_level`.
    pub pkt_debug_filter_enabled: bool,
    /// Packet debug proxy filter: `both`, `hu`, or `md`.
    pub pkt_debug_filter_proxy: String,
    /// Comma-separated hexdump stages: `raw_input`, `raw_output`, `decrypted_input`, `decrypted_output`. Empty means all.
    pub pkt_debug_filter_stages: String,
    /// Comma-separated semantic service kinds, e.g. `control,sensor_source,vendor_extension`. Empty means all.
    pub pkt_debug_filter_service_kinds: String,
    /// Comma-separated numeric channel IDs, e.g. `0x00,0x08,8`. Empty means all.
    pub pkt_debug_filter_channels: String,
    /// Comma-separated numeric channel IDs to exclude.
    pub pkt_debug_filter_exclude_channels: String,
    /// Comma-separated numeric message IDs, e.g. `0x0006,6`. Empty means all.
    pub pkt_debug_filter_message_ids: String,
    /// Comma-separated numeric message IDs to exclude.
    pub pkt_debug_filter_exclude_message_ids: String,
    /// When packet debug filtering is enabled, try to print protobuf text for known control messages.
    pub pkt_debug_filter_pretty_proto: bool,
    /// When packet debug filtering is enabled, truncate packet payload dumps to this many bytes. 0 disables truncation.
    pub pkt_debug_filter_max_payload_bytes: usize,
    /// Passive pkt_debug helper: reassemble fragmented decrypted frames for logging only.
    /// Normal forwarding is not delayed or modified. Uses the existing pkt_debug filters and max payload limit.
    pub pkt_debug_full_frame_enabled: bool,
    pub legacy: bool,
    /// When true, do not switch to the accessory gadget unless the HU actually sends ACCESSORY=START.
    /// Useful when the HU/car sleeps while aa-proxy-rs keeps running; prevents stale accessory attachment.
    pub usb_gadget_require_accessory_start: bool,
    /// Detach USB gadgets after a session ends before the next connection attempt.
    /// This helps head units that do not fully power-cycle USB during short car sleep/wake cycles.
    pub usb_gadget_rearm_on_disconnect: bool,
    /// Cooldown after detaching USB gadgets during re-arm.
    pub usb_gadget_rearm_cooldown_ms: u64,
    /// Legacy USB mode: how long to wait (seconds, 6-600) for the head unit's ACCESSORY_START
    /// before retrying. Raise it for head units that ask the driver first (e.g. Ford SYNC 3).
    /// Default: 6.
    pub usb_gadget_accessory_start_wait_secs: u64,
    /// How long to wait (seconds, 5-300) for the head unit to enable the accessory gadget after
    /// the switch. Default: 5.
    pub usb_gadget_enable_wait_secs: u64,
    /// USB transfer size in bytes for writes to the head unit (video). 0 = one max packet
    /// (512 B) per transfer; larger values (e.g. 16384) need fewer transfers but may not work
    /// with every USB device controller. Default: 0.
    pub usb_gadget_write_transfer_bytes: usize,
    /// USB serial number the gadget presents to the head unit. Unset: the board's serial.
    /// Head units based on Android Automotive remember the "start Android Auto" choice per USB
    /// device (serial + vendor id + product id); the phone's values make them start Android
    /// Auto by itself, as for the phone on a cable.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_gadget_serial: Option<String>,
    /// USB manufacturer string the gadget presents. Unset: "aa-proxy".
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_gadget_manufacturer: Option<String>,
    /// USB product string the gadget presents. Unset: "aa-proxy (<board model>)".
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_gadget_product: Option<String>,
    /// Legacy USB mode: vendor id (hex, e.g. 18d1) of the MTP stage gadget. Unset: 18d1.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_gadget_mtp_vendor_id: Option<String>,
    /// Legacy USB mode: product id (hex, e.g. 4ee7) of the MTP stage gadget. Unset: 4ee1.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_gadget_mtp_product_id: Option<String>,
    pub quick_reconnect: bool,
    pub bt_poweroff: bool,
    pub connect: BluetoothAddressList,
    pub logfile: PathBuf,
    /// RAM-only process logging; disables the app log file and disk panic reports. Requires process restart. External init/syslog persistence is separate.
    pub log_ram_only: bool,
    /// Also print to process console. Disable if the system redirects stdout/stderr to persistent storage. Requires process restart.
    pub log_console_enabled: bool,
    /// RAM log text budget in KiB, 256–8192. Oldest entries evicted. Requires process restart.
    pub log_buffer_kib: u32,
    /// RAM log line count, 200–10000. Requires process restart.
    pub log_buffer_entries: u32,
    /// Enable writing Rust panic reports to disk.
    pub crash_handler_enabled: bool,
    /// Directory where panic reports are written.
    pub crash_dir: PathBuf,
    /// Enable SDR ui_config margin/content inset overrides.
    pub sdr_ui_override_enabled: bool,
    /// Auto-create per-vehicle SDR UI profiles from the first observed ServiceDiscoveryResponse.
    pub sdr_ui_override_autocreate_profiles: bool,
    /// TOML file that stores per-vehicle and optional per-phone SDR UI overrides.
    pub sdr_ui_override_file: PathBuf,
    /// TOML file used to store injected display profiles and optional DRM/KMS outputs.
    /// Display IDs are assigned automatically from the current SDR.
    pub inject_displays_file: PathBuf,
    /// Enable the H.264 text overlay (decode -> draw -> re-encode of the phone video).
    /// Disabled by default; when false the video path is completely untouched.
    /// Evaluated per Android Auto session (at ServiceDiscoveryResponse), so a change applies on the next connection.
    pub overlay_enabled: bool,
    /// Path to the live overlay JSON (or plain-text) file in shared memory.
    #[serde(
        default = "default_overlay_text_path",
        alias = "OVERLAY_TEXT_PATH",
        deserialize_with = "empty_string_as_default_overlay_text_path"
    )]
    pub overlay_text_path: PathBuf,
    /// Optional path to a TTF font file for rendering the overlay text.
    /// If empty or if the file does not exist, the built-in bitmap font is used.
    /// When a TTF font is used, "text_scale" in the overlay JSON defines the font size.
    #[serde(
        default = "default_overlay_font_path",
        alias = "OVERLAY_FONT_PATH",
        deserialize_with = "empty_string_as_default_overlay_font_path"
    )]
    pub overlay_font_path: PathBuf,
    /// Hardware acceleration backend for the video overlay:
    /// `none` (default, pure-Rust software), `auto` (auto-detect V4L2 M2M hardware codecs, then
    /// the Sophgo CVI codec), `v4l2` (force V4L2 M2M hardware codecs with software fallback)
    /// or `cvi` (force the Sophgo SG2000/SG2002 hardware codec with software fallback).
    #[serde(default)]
    pub overlay_hw_accel: OverlayHwAccel,
    /// Explicit V4L2 M2M decoder device path (e.g. `/dev/video10`).
    /// If empty, auto-detected when `overlay_hw_accel` is `auto` or `v4l2`.
    #[serde(default)]
    pub overlay_v4l2_decoder: String,
    /// Explicit V4L2 M2M encoder device path (e.g. `/dev/video11`).
    /// If empty, auto-detected when `overlay_hw_accel` is `auto` or `v4l2`.
    #[serde(default)]
    pub overlay_v4l2_encoder: String,
    /// Show the decoded Android Auto video on the HDMI output of the board (DRM/KMS).
    /// Disabled by default; applies on the next Android Auto session. The `hdmi_output_*` options
    /// are not used if `inject_displays_file` defines `outputs`.
    pub hdmi_output_enabled: bool,
    /// DRM device used for direct HDMI output (normally `/dev/dri/card0` on Raspberry Pi).
    pub hdmi_output_device: PathBuf,
    /// Display selected for HDMI output: `main`, `cluster`, `aux`, or an injected display id.
    pub hdmi_output_display: String,
    /// Clockwise HDMI output rotation in degrees: `0`, `90`, `180`, or `270`.
    pub hdmi_output_rotation: u16,
    /// Scale the decoded frame to the HDMI mode. Disable for 1:1 output when resolutions match.
    pub hdmi_output_scaling: bool,
    /// Crop the selected decoded frame before HDMI scaling. `percent` interprets
    /// x/y/w/h as percentages of the decoded frame; `pixel` interprets them as
    /// decoded-frame pixels. With all four values zero, the protocol margins are
    /// removed and the remaining image is center-cropped to the HDMI aspect ratio.
    pub hdmi_output_crop_enabled: bool,
    pub hdmi_output_crop_mode: String,
    pub hdmi_output_crop_x: u32,
    pub hdmi_output_crop_y: u32,
    pub hdmi_output_crop_w: u32,
    pub hdmi_output_crop_h: u32,
    pub stats_interval: u16,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub udc: Option<String>,
    /// Optional backing file or block device for a USB mass-storage LUN
    /// presented alongside the accessory interface (e.g. a FAT-formatted
    /// disk image, or a raw partition like `/dev/mmcblk0p5`), so the
    /// head unit sees a "USB stick" at the same time as Android Auto.
    /// Unset/empty keeps the old behavior (no mass-storage function at all).
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub usb_stick: Option<String>,
    pub iface: String,
    pub wlan_subnet: String,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub btalias: Option<String>,
    pub timeout_secs: u16,
    #[serde(
        default = "webserver_default_bind",
        deserialize_with = "empty_string_as_none"
    )]
    pub webserver: Option<String>,
    pub bt_timeout_secs: u16,
    /// Longest wait (seconds) between rounds of Bluetooth connection attempts to the known phone.
    /// The wait doubles from 1 s up to this value; lower = the Pi insists more often. Default: 15.
    pub bt_connect_max_delay_secs: u16,
    /// Per-attempt limit (seconds, 0 = off) when the Pi connects to the known phone: abort a pending
    /// attempt after this long instead of the built-in 20 s. Clamped to 5-20. Default: 0.
    pub bt_connect_attempt_timeout_secs: u16,
    pub mitm: bool,
    /// TLS backend used for MITM: "rustls" (default) or "openssl".
    /// rustls suits modern head units. Use "openssl" for legacy head units that
    /// only offer suites rustls does not implement, e.g. TLS_RSA_WITH_AES_128_CBC_SHA.
    /// "openssl" needs a build with the `openssl-backend` cargo feature (on by
    /// default). Without it, rustls is used and a warning is logged at startup.
    pub tls_backend: String,
    pub dpi: u16,
    pub audio_max_unacked: u8,
    pub add_vendor_channel: bool,
    pub remove_tap_restriction: bool,
    pub video_in_motion: bool,
    /// Level of video-in-motion spoofing applied when `video_in_motion` is enabled.
    /// `low` only forces gear to PARK; `full` (default) spoofs all motion-related sensors.
    pub level_video_in_motion: VideoInMotionLevel,
    /// Day/night map theme: `off` (default, the head unit decides), `auto` (sunset/sunrise),
    /// `day` or `night`.
    pub night_mode: NightMode,
    /// Position for `night_mode = "auto"` as "latitude,longitude" in degrees. Empty: the head
    /// unit's GPS position.
    pub night_mode_location: String,
    pub disable_media_sink: bool,
    pub disable_tts_sink: bool,
    pub developer_mode: bool,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub wired: Option<UsbId>,
    pub dhu: bool,
    /// Optional direct TCP address for Android Auto Head Unit Server on the MD/phone side.
    /// Empty keeps the normal USB/Bluetooth/Wi-Fi MD transport behavior.
    pub aa_server_tcp_addr: String,
    /// Opt-in reverse app services for DHU direct TCP lab sessions.
    #[serde(default)]
    pub app_services_direct_tcp_enabled: bool,
    pub ev: bool,
    pub odometer: bool,
    pub tire_pressure: bool,
    pub remove_bluetooth: bool,
    /// Inject a synthetic Bluetooth SDR service that points Android Auto to the
    /// real HU Bluetooth adapter for HFP/call routing. Only enable when the
    /// phone is already paired with that HU Bluetooth device.
    #[serde(alias = "real_hu_bluetooth_passthrough_enabled")]
    pub bt_real_hu_passthrough_enabled: bool,
    /// Real HU Bluetooth MAC address advertised in the synthetic Bluetooth SDR
    /// service when bt_real_hu_passthrough_enabled is active.
    #[serde(alias = "real_hu_bluetooth_passthrough_address")]
    pub bt_real_hu_passthrough_address: String,
    /// Register a dummy A2DP Sink SDP profile on the local Bluetooth adapter and
    /// strip the BluetoothService entry from the SDR sent to the phone/head unit.
    /// This keeps Android Auto from locking the session into Car-Kit/HFP-only
    /// audio routing, so the vehicle's own Bluetooth media audio stays untouched
    /// while AA voice/media still routes through the proxy. See GH issue #126.
    /// No actual audio is streamed through this profile; it only satisfies the
    /// phone's A2DP capability check.
    pub bt_a2dp_sink_enabled: bool,
    pub remove_wifi: bool,
    pub inject_display_types: InjectDisplayTypes,
    pub inject_add_input_sources: bool,
    pub inject_cluster_display_id: u16,
    pub inject_cluster_width_margin: u16,
    pub inject_cluster_height_margin: u16,
    pub inject_cluster_density: u16,
    pub inject_cluster_viewing_distance: u16,
    pub inject_cluster_codec_resolution: InjectClusterCodecResolution,
    pub inject_cluster_touch_width: u16,
    pub inject_cluster_touch_height: u16,
    pub inject_aux_display_id: u16,
    pub inject_aux_width_margin: u16,
    pub inject_aux_height_margin: u16,
    pub inject_aux_density: u16,
    pub inject_aux_viewing_distance: u16,
    pub inject_aux_touch_width: u16,
    pub inject_aux_touch_height: u16,
    /// Test-mode override: send injected video focus even without active tap clients.
    /// Default false keeps injected streams idle until a tap client connects.
    #[serde(default)]
    pub inject_force_focus_without_tap: bool,
    /// When a media tap client connects to a real (HU-advertised) video channel
    /// (main, cluster or auxiliary), send the phone an unsolicited
    /// VIDEO_FOCUS_NOTIFICATION native→projected toggle so it emits a fresh IDR
    /// right away, instead of the client waiting for the phone's next natural
    /// keyframe (~60 s observed). Same mechanism already used for injected
    /// displays, but here the real head unit is also showing that stream, so it
    /// may see a brief stream restart (flicker/black frame). Skipped while the HU
    /// itself holds NATIVE focus, and rate-limited per channel.
    /// Experimental, tested on a single HU. Default: false.
    #[serde(default)]
    pub media_tap_keyframe_toggle: bool,
    pub change_usb_order: bool,
    /// As soon as the phone's TCP connection arrives, send it our own VERSION_REQUEST and keep
    /// its VERSION_RESPONSE; answer the car's VERSION_REQUEST from that reply instead of
    /// forwarding it. The phone then never sits idle waiting for a car that is slow to start the
    /// USB accessory (what the AAWireless firmware does). Default: false.
    pub early_version_exchange: bool,
    /// With early_version_exchange and mitm: also finish the MITM's TLS handshake with the
    /// phone right after the version exchange, instead of when the car starts the USB
    /// accessory. Avoids a phone that stops answering after a long wait. Default: false.
    #[serde(default)]
    pub early_md_tls: bool,
    /// With early_md_tls: when the car still hasn't started the USB accessory this many seconds
    /// after the phone's TLS handshake (or the phone closes its socket first), drop the phone
    /// side and run a fresh Bluetooth handshake, so the car finds a phone that is still
    /// listening. The USB side is left alone. 0 = off, otherwise clamped to 5-600. Default: 0.
    #[serde(default)]
    pub early_md_refresh_secs: u64,
    /// With early_version_exchange: accept the phone's TCP connection but hold off the version
    /// exchange and TLS until the car asks to start Android Auto (AOA start request). The phone
    /// waits far longer on an idle connection than after each handshake step (~10 s). Use with
    /// early_md_refresh_secs > 0 so a phone that drops the idle connection is reconnected.
    /// Default: false.
    #[serde(default)]
    pub early_md_wait_for_car: bool,
    /// With early_md_tls and early_md_refresh_secs: keep the phone connected while waiting for
    /// the car. Right after the early TLS handshake the phone gets AUTH_COMPLETE (normally the
    /// car's; the phone ignores pings before it), then an encrypted PING_REQUEST every this many
    /// seconds, and its own pings are answered. Its SERVICE_DISCOVERY_REQUEST is held for the
    /// car, and the car's AUTH_COMPLETE is dropped, so the car sees the usual order. The phone
    /// is reconnected only when it stops answering for 5 intervals or closes the socket.
    /// 0 = off, otherwise clamped to 1-30. Default: 0.
    #[serde(default)]
    pub early_md_keepalive_secs: u64,
    pub stop_on_disconnect: bool,
    pub waze_lht_workaround: bool,
    /// Synthesize a roundabout exit angle and substitute ROUNDABOUT_ENTER_AND_EXIT_CW/CCW
    /// maneuvers with their _WITH_ANGLE counterparts. The angle is estimated from the exit
    /// number, not taken from real map data, so it improves rendering only on some head
    /// units/car configurations. Independent of waze_lht_workaround. Default: false.
    #[serde(default)]
    pub roundabout_angle_synthesis_enabled: bool,
    /// Inject a synthetic navigation_status_service into the ServiceDiscoveryResponse when the
    /// HU does not advertise one. The phone then sends navigation state and VehicleEnergyForecast
    /// (0x8008) on it; the channel is answered and consumed locally (never reaches the HU), so the
    /// forecast is still published on the `vehicle_energy_forecast` websocket topic and WASM hooks
    /// see the navigation messages. Default: false.
    #[serde(default)]
    pub inject_navigation_status: bool,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub ev_battery_logger: Option<String>,
    pub ev_connector_types: EvConnectorTypes,
    pub enable_ssh: bool,
    pub wifi_version: u16,
    pub band: String,
    pub country_code: String,
    pub channel: u8,
    pub ssid: String,
    pub wpa_passphrase: String,
    pub eth_mode: String,
    pub startup_delay: u8,
    /// Optional protocol/PDK version override applied to early AA/WPP version handshakes.
    /// Useful for enabling phone-side features gated by newer HU PDK versions.
    pub protocol_version_override_enabled: bool,
    pub protocol_version_override_major: u16,
    pub protocol_version_override_minor: u16,
    pub external_antenna: bool,
    /// Base TCP port for media stream tapping. One port is allocated per media sink
    /// by order in the rewritten ServiceDiscoveryResponse: first media sink uses +0,
    /// second uses +1, and so on. This avoids collisions when multiple displays
    /// with the same display type are injected.
    /// Requires mitm = true. Connect with e.g. `vlc tcp://127.0.0.1:12345`.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub media_dump_base_port: Option<u16>,
    /// Startup behavior for media TCP tap clients.
    /// true  = wait for a fresh live IDR before forwarding inter-frames (clean decode)
    /// false = forward immediately after cached-IDR preview (lower latency, may artifact)
    pub media_wait_for_live_idr: bool,
    /// Enable replacing MediaPlaybackMetadata.album_art with a PNG generated from the map/video path.
    pub map_album_art_enabled: bool,
    /// Artwork provider: file, rest, companion, or rust_h264. If the selected source
    /// has no artwork yet, metadata is left untouched.
    pub map_album_art_source: String,
    /// PNG file used as replacement album art when map_album_art_source=file.
    pub map_album_art_file: PathBuf,
    /// Maximum replacement PNG size accepted by all album-art providers. 0 disables the limit.
    pub map_album_art_max_bytes: usize,
    /// Plaintext payload size for FIRST fragments when re-fragmenting rewritten album-art metadata.
    /// Continuation fragments use this value + 4, matching the observed AA/OpenAuto layout.
    pub map_album_art_chunk_bytes: usize,
    /// Injected display profile id to sample when map_album_art_source = rust_h264 or companion.
    /// Example: aux-1 or cluster-1 from inject-displays.toml.
    pub map_album_art_video_display_id: String,
    /// Minimum interval between sampled video frames for runtime artwork providers.
    pub map_album_art_capture_interval_ms: u64,
    /// Output artwork size in pixels after crop/resize.
    pub map_album_art_output_size_px: u32,
    /// Enable cropping before resizing runtime video frames into album art.
    /// When false, the full decoded frame is resized to the configured output size.
    pub map_album_art_crop_enabled: bool,
    /// Crop interpretation mode: percent or pixel.
    pub map_album_art_crop_mode: String,
    /// Crop X offset. Interpreted as percent or pixels according to map_album_art_crop_mode.
    pub map_album_art_crop_x: u32,
    /// Crop Y offset. Interpreted as percent or pixels according to map_album_art_crop_mode.
    pub map_album_art_crop_y: u32,
    /// Crop width. Interpreted as percent or pixels according to map_album_art_crop_mode.
    pub map_album_art_crop_w: u32,
    /// Crop height. Interpreted as percent or pixels according to map_album_art_crop_mode.
    pub map_album_art_crop_h: u32,
    /// Optional compatibility workaround: alternate MediaPlaybackMetadata.duration_seconds
    /// by +0/+1 on outbound rewritten metadata so strict HUs notice artwork-only updates.
    /// The cached phone metadata template is never modified.
    pub map_album_art_duration_tick_enabled: bool,
    /// How EV route forecast text is written into rewritten MediaPlaybackMetadata.
    /// album_art = artwork only, no text changes.
    /// song_prefix = prefix song with EV text, e.g. `38% 12km Song`.
    /// artist_field = move original artist before song and put EV text in artist field.
    /// artist_prefix = prefix artist field with EV text, song/title unchanged.
    pub map_album_art_ev_text_mode: String,
    /// Drop EV route forecast prefixes older than this many milliseconds. 0 disables expiry.
    pub map_album_art_ev_prefix_max_age_ms: u64,
    /// When Android Auto sends an empty/null or partially-null VehicleEnergyForecast,
    /// keep using cached valid fields for websocket consumers and map album-art EV text.
    #[serde(default = "default_true")]
    pub vehicle_energy_forecast_keep_last_on_null: bool,
    pub collect_speed: bool,
    /// Publish GPS location reported by the head unit (SensorBatch.location_data)
    /// to the websocket: topic `location` and the dedicated `/ws/location` endpoint.
    pub collect_location: bool,
    pub disable_driving_status: bool,
    /// Optional shell command invoked on HU media-key long press.
    ///
    /// The command is split on whitespace (shell-word rules), so you can include
    /// arguments, e.g. `/data/bin/my-script --mode aa`.
    /// Two extra arguments are always appended by aa-proxy-rs:
    ///   1. keycode (u32) — the raw Android key code that was long-pressed
    ///   2. elapsed_ms (u128) — how long the key was held in milliseconds
    ///
    /// When this option is empty or absent, HU media-key interception is disabled
    /// and all key events are forwarded unmodified.
    /// Requires `mitm = true`.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub hu_button_handler: Option<String>,

    /// Master switch for the experimental Bluetooth SCO/eSCO call-audio bridge/listener.
    ///
    /// When enabled, the SCO listener can stay active and, if configured, bridge
    /// call downlink/uplink audio.
    pub bt_sco: bool,
    /// Keep the Android Auto Bluetooth profile/RFCOMM connection alive after Wi-Fi
    /// bootstrap while the SCO bridge is enabled. This is required when the phone
    /// should keep routing call audio to aa-proxy-rs instead of dropping BT after
    /// the AA Wi-Fi setup phase.
    pub bt_sco_keep_bluetooth_alive: bool,
    /// Keep aa-proxy-rs connected to the phone as a second, silent hands-free unit during the AA
    /// session, so Android turns in-band ringing off. Fixes incoming calls without microphone on
    /// head units that lose it with in-band ringing (e.g. Ford SYNC 3 with its own ringtone).
    /// Needs Android 14+; not used together with `bt_sco`. Default: false.
    pub bt_hfp_guard: bool,
    /// Keep the HSP control stream from the phone open and answer its AT commands with `OK`
    /// (instead of dropping it), so Android treats aa-proxy-rs as a headset and routes call audio
    /// to the SCO listener. Needs `bt_sco`; read at startup. Default: false.
    pub bt_sco_hsp_responder: bool,
    /// With `bt_sco_media_bridge_start_on_first_audio`, start the media bridge anyway after the
    /// start timeout even if the SCO downlink is still silent. Turn off to keep voice recording
    /// (SCO with no far-end audio) from touching the media channel. Default: true.
    pub bt_sco_media_bridge_start_on_timeout: bool,
    /// Experimental downlink bridge: SCO call audio -> AA PCM media sink.
    /// Disabled by default. Requires `mitm = true`.
    pub bt_sco_media_bridge: bool,
    /// Preferred AA PCM sink type for SCO downlink.
    /// Values: `guidance`, `media`, or `auto`. For phone calls, `guidance` is
    /// often more audible because AA/HU may mute the normal media stream while a
    /// call and microphone session are active.
    pub bt_sco_media_bridge_audio_type: BtScoMediaBridgeAudioType,
    /// Output gain for SCO downlink after conversion, as percent. 100 means no gain.
    /// Useful because the raw SCO downlink can be quiet on some phones/HUs.
    pub bt_sco_media_bridge_gain_percent: u32,
    /// Optional limiter applied after gain. `off` keeps the existing behavior
    /// except for unavoidable i16 saturation; `hard` clips earlier; `soft`
    /// compresses peaks more gently.
    pub bt_sco_media_bridge_limiter: BtScoMediaBridgeLimiter,
    /// SCO 8 kHz -> AA 48 kHz resampler. `repeat` preserves the proven path;
    /// `linear` smooths the 6x upsampling and can reduce roughness/crackle.
    pub bt_sco_media_bridge_resampler: BtScoMediaBridgeResampler,
    /// Converted AA PCM chunk ring capacity for the SCO media bridge.
    /// Higher values tolerate stalls; lower values reduce latency. 128 is safe.
    pub bt_sco_media_bridge_ring_capacity: usize,
    /// Send MEDIA_MESSAGE_START on the selected, already-configured AA PCM sink
    /// when SCO connects. This is useful for DHU/HUs that discard DATA until the
    /// existing stream is explicitly started. CHANNEL_OPEN/SETUP are still not sent.
    pub bt_sco_media_bridge_start_existing: bool,
    /// If enabled, delay MEDIA_MESSAGE_START/DATA until the SCO downlink carries
    /// non-silent audio. This helps diagnose/avoid call-routing cases where the
    /// phone opens SCO but sends silence until the route is toggled.
    pub bt_sco_media_bridge_start_on_first_audio: bool,
    /// Peak threshold used by start_on_first_audio. Values below this are treated
    /// as silence after conversion/gain. 64 is conservative for 16-bit PCM.
    pub bt_sco_media_bridge_audio_peak_threshold: u32,
    /// Fallback timeout for start_on_first_audio. If no non-silent downlink is
    /// seen within this many milliseconds, START/DATA begins anyway so calls are
    /// not muted forever.
    pub bt_sco_media_bridge_start_timeout_ms: u32,
    /// Send MEDIA_MESSAGE_STOP on the selected existing AA PCM sink when SCO disconnects.
    pub bt_sco_media_bridge_stop_existing_on_disconnect: bool,
    /// If enabled, pace outgoing AA DATA packets with a fixed cadence instead
    /// of sending as soon as converted SCO chunks arrive. This can reduce jitter
    /// on some HUs, but is disabled by default to preserve the proven behavior.
    pub bt_sco_media_bridge_fixed_cadence: bool,
    /// Fixed DATA cadence in milliseconds when fixed cadence is enabled.
    /// 0 (default) paces each packet by its own audio duration, which always
    /// matches the SCO rate. A non-zero value must match the chunk duration,
    /// otherwise the buffer drains (underruns) or grows (latency).
    pub bt_sco_media_bridge_cadence_ms: u32,
    /// Minimum converted-audio buffer before the first fixed-cadence DATA packet.
    pub bt_sco_media_bridge_jitter_buffer_ms: u32,
    /// Experimental uplink bridge: AA HU microphone/source PCM -> Bluetooth SCO uplink.
    /// Disabled by default. Requires `mitm = true`.
    pub bt_sco_mic_bridge: bool,
    /// Send AA MEDIA_MESSAGE_MICROPHONE_REQUEST open/close while SCO is connected.
    /// Keep enabled for the first mic test; disable to observe/passively log mic frames only.
    pub bt_sco_mic_request: bool,
    /// Hard limit of 60-byte SCO uplink packets buffered for the mic bridge.
    /// The standing latency is trimmed automatically; this only caps bursts.
    pub bt_sco_mic_uplink_ring_capacity: usize,
    /// Echo handling for the microphone uplink. `off` preserves the current
    /// proven path; `ducking` lowers mic gain while downlink audio is active.
    pub bt_sco_mic_echo_control: BtScoMicEchoControl,
    /// Microphone uplink gain percent after echo processing. 100 means no gain.
    pub bt_sco_mic_gain_percent: u32,
    /// Downlink peak threshold that marks far-end audio as active for ducking.
    pub bt_sco_mic_duck_threshold: i16,
    /// Mic gain percent while far-end/downlink audio is active.
    pub bt_sco_mic_duck_percent: u32,
    /// How long to keep ducking after the last active downlink frame.
    pub bt_sco_mic_duck_hold_ms: u32,

    /// Directory where `.wasm` hook files are loaded from.
    /// Each script gets read-only WASI access only to a private subfolder named
    /// after the .wasm file stem.
    pub wasm_hooks_dir: PathBuf,
    /// Maximum linear memory size, in MiB, allowed for each live WASM script instance.
    pub wasm_script_memory_limit_mb: u32,
    /// Maximum number of component/core instances allowed inside each WASM script store.
    pub wasm_script_instance_limit: u32,
    /// Maximum number of memories allowed inside each WASM script store.
    pub wasm_script_memory_count_limit: u32,
    /// Maximum number of tables allowed inside each WASM script store.
    pub wasm_script_table_limit: u32,
    /// Maximum number of table elements allowed inside each WASM script store.
    pub wasm_script_table_elements_limit: u32,
    /// Epoch deadline used for modify-packet calls. Epochs are incremented every 10 ms.
    pub wasm_script_packet_epoch_deadline: u64,
    /// Epoch deadline used for lifecycle/config/websocket calls. Epochs are incremented every 10 ms.
    pub wasm_script_lifecycle_epoch_deadline: u64,
    /// Maximum wait for a busy packet Store; 0 = legacy wait without timeout. A missed stateful packet quarantines that hook when quarantine is enabled. Default: 0.
    pub wasm_script_lock_wait_ms: u64,
    /// Optional elapsed packet-call budget after guest execution, excluding cold initialization. 0 = disabled. Epoch deadlines are the actual guest execution limit.
    pub wasm_script_packet_budget_ms: u64,
    /// Quarantine a hook on a guest trap, busy timeout or exceeded packet budget until reload. Other hooks and native AA forwarding continue.
    pub wasm_script_quarantine_on_error: bool,
    /// Skip video data packets for all hooks on discovered video-only channels. Leave off if a hook needs video. Control packets remain visible.
    pub wasm_script_skip_video_packets: bool,
    /// Legacy preserves existing guest behavior. Same-size allows only same-channel, same-header, same-length replacement; no drop or injection. Observe-only rejects all mutations.
    pub wasm_script_packet_effect_policy: String,
    /// Opt-in automatic local PCM source for any MITM AA transport; incompatible with SCO bridges.
    pub wasm_audio_source_auto: bool,
    /// Allow a genuine HU media focus request after the phone explicitly releases focus.
    pub wasm_audio_source_request_focus: bool,

    #[serde(skip)]
    pub action_requested: Option<Action>,

    #[serde(skip)]
    pub runtime_mitm_failed: bool,
}

impl Default for ConfigValue {
    fn default() -> Self {
        Self {
            typ: String::new(),
            description: String::new(),
            values: None,
            advanced: false,
            requires: Requires::None,
        }
    }
}

impl Default for ConfigValues {
    fn default() -> Self {
        Self {
            title: String::new(),
            values: IndexMap::new(),
            collapsed_by_default: false,
            subsections: Vec::new(),
            advanced: false,
            requires: Requires::None,
        }
    }
}

impl Default for ConfigJson {
    fn default() -> Self {
        Self { titles: Vec::new() }
    }
}

/// Run `iw list` once and return its stdout. All WiFi capability checks share this cache.
fn iw_list_output() -> std::io::Result<String> {
    let output = Command::new("iw").arg("list").output()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Check whether the cached `iw list` output contains `pattern` on any line.
fn filter_iw_list_cached(iw_output: &str, pattern: &str) -> bool {
    iw_output.lines().any(|line| line.contains(pattern))
}

/// Check whether any frequency line of the `iw list` output (e.g. `* 5180 MHz [36] (20.0 dBm)`
/// or `* 5180.0 MHz [36] (20.0 dBm)`) falls into `range_mhz`.
/// Depending on the iw version / driver the frequency is printed with or without the
/// fractional part, so we parse the number instead of matching a fixed string.
fn iw_has_freq_in_range(iw_output: &str, range_mhz: std::ops::RangeInclusive<u32>) -> bool {
    iw_output.lines().any(|line| {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("*") {
            return false;
        }
        let freq = match parts.next().and_then(|f| f.parse::<f32>().ok()) {
            Some(f) => f,
            None => return false,
        };
        // "* 6.0 Mbps" etc. must not match
        if parts.next() != Some("MHz") {
            return false;
        }
        range_mhz.contains(&(freq.round() as u32))
    })
}

fn supports_5ghz_wifi_cached(iw_output: &str) -> bool {
    // 5 GHz band: 5150-5895 MHz (6 GHz starts at 5925 MHz)
    iw_has_freq_in_range(iw_output, 5150..=5895)
}

fn get_latest_wifi_version_from(iw_output: &str) -> std::io::Result<u16> {
    // note:
    // for checking 6GHz: iw_has_freq_in_range(iw_output, 5925..=7125)
    // We don't use this right now. This is for future expansion with Wi-Fi 6E devices

    if filter_iw_list_cached(iw_output, "HE PHY Capabilities") {
        // 802.11ax
        Ok(6)
    } else if filter_iw_list_cached(iw_output, "VHT Capabilities") {
        // 802.11ac
        Ok(5)
    } else if filter_iw_list_cached(iw_output, " HT Capabilities")
        || filter_iw_list_cached(iw_output, "HT20")
        || filter_iw_list_cached(iw_output, "HT TX/RX MCS")
    {
        // 802.11n
        Ok(4)
    } else if filter_iw_list_cached(iw_output, "54.0 Mbps") {
        // 802.11g
        Ok(3)
    } else if supports_5ghz_wifi_cached(iw_output) {
        // I don't know a proper way to check for 802.11a, but it is the first version to support
        // 5 GHz Wi-Fi and this far down the if statement we can use this to check.
        Ok(2)
    } else if filter_iw_list_cached(iw_output, "11.0 Mbps") {
        // 802.11b
        Ok(1)
    } else {
        Err(Error::new(
            io::ErrorKind::InvalidData,
            "Device does not support anything newer than 802.11-1997?!?!",
        ))
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        // Run `iw list` once for all WiFi-capability defaults (wifi_version, band, channel).
        let iw_cache = iw_list_output().unwrap_or_default();
        Self {
            advertise: true,
            enable_companion_bt: true,
            companion_bt_auth_required: true,
            companion_bt_auth_token: String::new(),
            dongle_mode: false,
            preload_kernel_modules: String::new(),
            kernel_module_path: "/data/aa-proxy-rs/firmware".to_string(),
            bt_wireless_proxy: false,
            bt_wireless_proxy_mode: "car-wifi-mitm".to_string(),
            bt_wireless_proxy_hu_mac: String::new(),
            bt_wireless_proxy_pairing_window_secs: 120,
            bt_wireless_proxy_phone_like_pairing: false,
            bt_wireless_proxy_phone_like_pairing_alias: "AndroidAuto".to_string(),
            bt_wireless_proxy_phone_like_pairing_class: "0x00020C".to_string(),
            bt_wireless_proxy_phone_like_sdp_profiles: false,
            bt_wireless_proxy_phone_like_sdp_profile_set: "minimal".to_string(),
            bt_wireless_proxy_rendezvous_mode: "auto".to_string(),
            bt_wireless_proxy_hu_first_wait_phone_secs: 30,
            bt_wireless_proxy_hu_channel: None,
            bt_wireless_proxy_tcp_probe: true,
            bt_wireless_proxy_car_wifi_base_iface: "wlan0".to_string(),
            bt_wireless_proxy_car_wifi_join_cmd: String::new(),
            bt_wireless_proxy_car_wifi_auto_join: false,
            bt_wireless_proxy_wifi_join_control: "auto".to_string(),
            bt_wireless_proxy_wpactrl_socket_timeout_secs: 12,
            bt_wireless_proxy_wifi_association_timeout_secs: 30,
            bt_wireless_proxy_dhcp_timeout_secs: 30,
            bt_wireless_proxy_car_wifi_keep_ap: false,
            bt_wireless_proxy_car_wifi_sta_iface: String::new(),
            bt_wireless_proxy_car_wifi_sta_phy: String::new(),
            bt_wireless_proxy_car_wifi_ap_iface: String::new(),
            bt_wireless_proxy_phone_wifi_mode: "car_ap".into(),
            bt_wireless_proxy_rewrite_ip: String::new(),
            bt_wireless_proxy_listen_port: 5288,
            bt_wireless_proxy_use_version_projection_fallback: true,
            bt_wireless_proxy_wpp_keepalive: false,
            bt_wireless_proxy_wpp_keepalive_interval_ms: 2000,
            debug: false,
            pkt_debug: false,
            hexdump_level: HexdumpLevel::Disabled,
            disable_console_debug: false,
            pkt_debug_filter_enabled: false,
            pkt_debug_filter_proxy: "both".to_string(),
            pkt_debug_filter_stages: String::new(),
            pkt_debug_filter_service_kinds: String::new(),
            pkt_debug_filter_channels: String::new(),
            pkt_debug_filter_exclude_channels: String::new(),
            pkt_debug_filter_message_ids: String::new(),
            pkt_debug_filter_exclude_message_ids: String::new(),
            pkt_debug_filter_pretty_proto: true,
            pkt_debug_filter_max_payload_bytes: 2048,
            pkt_debug_full_frame_enabled: false,
            legacy: true,
            usb_gadget_require_accessory_start: false,
            usb_gadget_rearm_on_disconnect: false,
            usb_gadget_rearm_cooldown_ms: 1500,
            usb_gadget_accessory_start_wait_secs: 6,
            usb_gadget_enable_wait_secs: 5,
            usb_gadget_write_transfer_bytes: 0,
            usb_gadget_serial: None,
            usb_gadget_manufacturer: None,
            usb_gadget_product: None,
            usb_gadget_mtp_vendor_id: None,
            usb_gadget_mtp_product_id: None,
            quick_reconnect: false,
            bt_poweroff: false,
            connect: BluetoothAddressList::default(),
            logfile: "/var/log/aa-proxy-rs.log".into(),
            log_ram_only: false,
            log_console_enabled: true,
            log_buffer_kib: 1024,
            log_buffer_entries: 2000,
            crash_handler_enabled: true,
            crash_dir: DEFAULT_CRASH_DIR.into(),
            sdr_ui_override_enabled: true,
            sdr_ui_override_autocreate_profiles: true,
            sdr_ui_override_file: DEFAULT_SDR_UI_OVERRIDE_FILE.into(),
            inject_displays_file: DEFAULT_INJECT_DISPLAYS_FILE.into(),
            overlay_enabled: false,
            overlay_text_path: DEFAULT_OVERLAY_TEXT_PATH.into(),
            overlay_font_path: default_overlay_font_path(),
            overlay_hw_accel: OverlayHwAccel::None,
            overlay_v4l2_decoder: String::new(),
            overlay_v4l2_encoder: String::new(),
            hdmi_output_enabled: false,
            hdmi_output_device: DEFAULT_HDMI_DRM_DEVICE.into(),
            hdmi_output_display: "main".to_string(),
            hdmi_output_rotation: 0,
            hdmi_output_scaling: true,
            hdmi_output_crop_enabled: false,
            hdmi_output_crop_mode: "percent".to_string(),
            hdmi_output_crop_x: 0,
            hdmi_output_crop_y: 0,
            hdmi_output_crop_w: 0,
            hdmi_output_crop_h: 0,
            stats_interval: 0,
            udc: None,
            usb_stick: None,
            iface: "wlan0".to_string(),
            wlan_subnet: "10.0.0".to_string(),
            btalias: None,
            timeout_secs: 10,
            webserver: webserver_default_bind(),
            bt_timeout_secs: 120,
            bt_connect_max_delay_secs: 15,
            bt_connect_attempt_timeout_secs: 0,
            mitm: false,
            tls_backend: "rustls".into(),
            dpi: 0,
            audio_max_unacked: 0,
            add_vendor_channel: true,
            remove_tap_restriction: false,
            video_in_motion: false,
            level_video_in_motion: VideoInMotionLevel::Full,
            night_mode: NightMode::Off,
            night_mode_location: String::new(),
            disable_media_sink: false,
            disable_tts_sink: false,
            developer_mode: false,
            wired: None,
            dhu: false,
            aa_server_tcp_addr: String::new(),
            app_services_direct_tcp_enabled: false,
            ev: false,
            odometer: false,
            tire_pressure: false,
            remove_bluetooth: false,
            bt_real_hu_passthrough_enabled: false,
            bt_real_hu_passthrough_address: String::new(),
            bt_a2dp_sink_enabled: false,
            remove_wifi: false,
            inject_display_types: InjectDisplayTypes::default(),
            inject_add_input_sources: false,
            inject_cluster_display_id: 1,
            inject_cluster_width_margin: 270,
            inject_cluster_height_margin: 344,
            inject_cluster_density: 180,
            inject_cluster_viewing_distance: 100,
            inject_cluster_codec_resolution: InjectClusterCodecResolution::default(),
            inject_cluster_touch_width: 1280,
            inject_cluster_touch_height: 720,
            inject_aux_display_id: 2,
            inject_aux_width_margin: 0,
            inject_aux_height_margin: 0,
            inject_aux_density: 160,
            inject_aux_viewing_distance: 300,
            inject_aux_touch_width: 1280,
            inject_aux_touch_height: 720,
            inject_force_focus_without_tap: false,
            media_tap_keyframe_toggle: false,
            change_usb_order: false,
            early_version_exchange: false,
            early_md_tls: false,
            early_md_refresh_secs: 0,
            early_md_wait_for_car: false,
            early_md_keepalive_secs: 0,
            stop_on_disconnect: false,
            waze_lht_workaround: false,
            roundabout_angle_synthesis_enabled: false,
            inject_navigation_status: false,
            ev_battery_logger: None,
            action_requested: None,
            ev_connector_types: EvConnectorTypes::default(),
            enable_ssh: true,
            wifi_version: get_latest_wifi_version_from(&iw_cache).unwrap_or(1),
            band: if supports_5ghz_wifi_cached(&iw_cache) {
                // Eventually: Add check for 6 GHz
                "5".to_string()
            } else {
                "2.4".to_string()
            },
            country_code: "US".to_string(),
            channel: if supports_5ghz_wifi_cached(&iw_cache) {
                // Eventually: Add check for 6 GHz
                36
            } else {
                6
            },
            ssid: String::from(IDENTITY_NAME),
            wpa_passphrase: String::from(IDENTITY_NAME),
            eth_mode: String::new(),
            startup_delay: 0,
            protocol_version_override_enabled: false,
            protocol_version_override_major: 5,
            protocol_version_override_minor: 1,
            external_antenna: false,
            media_dump_base_port: None,
            media_wait_for_live_idr: true,
            map_album_art_enabled: false,
            map_album_art_source: "file".to_string(),
            map_album_art_file: DEFAULT_MAP_ALBUM_ART_FILE.into(),
            map_album_art_max_bytes: 0,
            map_album_art_chunk_bytes: 16_120,
            map_album_art_video_display_id: "aux-1".to_string(),
            map_album_art_capture_interval_ms: 2_000,
            map_album_art_output_size_px: 256,
            map_album_art_crop_enabled: true,
            map_album_art_crop_mode: "percent".to_string(),
            map_album_art_crop_x: 30,
            map_album_art_crop_y: 20,
            map_album_art_crop_w: 40,
            map_album_art_crop_h: 40,
            map_album_art_duration_tick_enabled: false,
            map_album_art_ev_text_mode: "album_art".to_string(),
            map_album_art_ev_prefix_max_age_ms: 0,
            vehicle_energy_forecast_keep_last_on_null: true,
            collect_speed: false,
            collect_location: false,
            disable_driving_status: false,
            hu_button_handler: None,
            bt_sco: false,
            bt_sco_keep_bluetooth_alive: true,
            bt_hfp_guard: false,
            bt_sco_hsp_responder: false,
            bt_sco_media_bridge_start_on_timeout: true,
            bt_sco_media_bridge: false,
            bt_sco_media_bridge_audio_type: BtScoMediaBridgeAudioType::Media,
            bt_sco_media_bridge_gain_percent: 300,
            bt_sco_media_bridge_limiter: BtScoMediaBridgeLimiter::Off,
            bt_sco_media_bridge_resampler: BtScoMediaBridgeResampler::Repeat,
            bt_sco_media_bridge_ring_capacity: 128,
            bt_sco_media_bridge_start_existing: true,
            bt_sco_media_bridge_start_on_first_audio: true,
            bt_sco_media_bridge_audio_peak_threshold: 256,
            bt_sco_media_bridge_start_timeout_ms: 5000,
            bt_sco_media_bridge_stop_existing_on_disconnect: true,
            bt_sco_media_bridge_fixed_cadence: false,
            bt_sco_media_bridge_cadence_ms: 0,
            bt_sco_media_bridge_jitter_buffer_ms: 60,
            bt_sco_mic_bridge: false,
            bt_sco_mic_request: true,
            bt_sco_mic_uplink_ring_capacity: 256,
            bt_sco_mic_echo_control: BtScoMicEchoControl::Ducking,
            bt_sco_mic_gain_percent: 100,
            bt_sco_mic_duck_threshold: 700,
            bt_sco_mic_duck_percent: 35,
            bt_sco_mic_duck_hold_ms: 180,
            wasm_hooks_dir: DEFAULT_WASM_HOOKS_DIR.into(),
            wasm_script_memory_limit_mb: 5,
            wasm_script_instance_limit: 16,
            wasm_script_memory_count_limit: 4,
            wasm_script_table_limit: 8,
            wasm_script_table_elements_limit: 512,
            wasm_script_packet_epoch_deadline: 100,
            wasm_script_lifecycle_epoch_deadline: 1000,
            wasm_script_lock_wait_ms: 0,
            wasm_script_packet_budget_ms: 0,
            wasm_script_quarantine_on_error: false,
            wasm_script_skip_video_packets: false,
            wasm_script_packet_effect_policy: "legacy".into(),
            wasm_audio_source_auto: false,
            wasm_audio_source_request_focus: false,
            runtime_mitm_failed: false,
        }
    }
}

#[cfg(feature = "wasm-scripting")]
pub fn wasm_script_limits_config_section() -> ConfigValues {
    let mut values = IndexMap::new();

    values.insert(
        "wasm_hooks_dir".to_string(),
        ConfigValue {
            typ: "string".to_string(),
            description: "Directory where WASM hook files are loaded from. Each script gets read-only access only to a private subfolder named after the .wasm file stem. Default: /data/wasm-hooks.".to_string(),
            ..Default::default()
        },
    );

    values.insert(
        "wasm_script_memory_limit_mb".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description: "Maximum linear memory size, in MiB, allowed for each live WASM script instance. Default: 5.".to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_instance_limit".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description: "Maximum number of component/core instances allowed inside each WASM script store. Default: 16.".to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_memory_count_limit".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description:
                "Maximum number of memories allowed inside each WASM script store. Default: 4."
                    .to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_table_limit".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description:
                "Maximum number of tables allowed inside each WASM script store. Default: 8."
                    .to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_table_elements_limit".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description: "Maximum number of table elements allowed inside each WASM script store. Default: 512.".to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_packet_epoch_deadline".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description: "Epoch deadline for modify-packet calls. The host increments epochs every 10 ms, so 100 is roughly 1 second. Default: 100.".to_string(),
            advanced: true,
            ..Default::default()
        },
    );
    values.insert(
        "wasm_script_lifecycle_epoch_deadline".to_string(),
        ConfigValue {
            typ: "integer".to_string(),
            description: "Epoch deadline for on-create, on-destroy, custom-configs, on-config-changed, and websocket calls. The host increments epochs every 10 ms, so 1000 is roughly 10 seconds. Default: 1000.".to_string(),
            advanced: true,
            ..Default::default()
        },
    );

    values.insert("wasm_script_lock_wait_ms".into(), ConfigValue {
        typ: "integer".into(), description: "Maximum wait for a busy packet Store; 0 = legacy wait without timeout. A missed stateful packet quarantines that hook when quarantine is enabled. Default: 0.".into(),
        advanced: true, ..Default::default()
    });
    values.insert("wasm_script_packet_budget_ms".into(), ConfigValue {
        typ: "integer".into(), description: "Optional elapsed packet-call budget after guest execution, excluding cold initialization. 0 = disabled. Epoch deadlines are the actual guest execution limit.".into(),
        advanced: true, ..Default::default()
    });
    values.insert("wasm_script_quarantine_on_error".into(), ConfigValue {
        typ: "boolean".into(), description: "Quarantine a hook on a guest trap, busy timeout or exceeded packet budget until reload. Other hooks and native AA forwarding continue.".into(),
        advanced: true, ..Default::default()
    });
    values.insert("wasm_script_skip_video_packets".into(), ConfigValue {
        typ: "boolean".into(), description: "Skip video data packets for all hooks on discovered video-only channels. Leave off if a hook needs video. Control packets remain visible.".into(),
        advanced: true, ..Default::default()
    });
    values.insert("wasm_script_packet_effect_policy".into(), ConfigValue {
        typ: "select".into(), description: "Legacy preserves existing guest behavior. Same-size allows only same-channel, same-header, same-length replacement; no drop or injection. Observe-only rejects all mutations.".into(),
        values: Some(vec!["legacy".into(), "same-size".into(), "observe-only".into()]), advanced: true, ..Default::default()
    });

    values.insert("wasm_audio_source_auto".into(), ConfigValue {
        typ: "boolean".into(), description: "Automatic local PCM source on any MITM AA transport after phone media STOP with fresh real HU speed and genuine media focus. Both SCO bridges must be disabled; reconnect after changes.".into(),
        ..Default::default()
    });
    values.insert("wasm_audio_source_request_focus".into(), ConfigValue {
        typ: "boolean".into(), description: "Allow automatic PCM source to request real media focus only after phone RELEASE and HU response. Never fabricate focus.".into(),
        ..Default::default()
    });
    ConfigValues {
        title: "🦾 WASM HOOKS".to_string(),
        values,
        ..Default::default()
    }
}

/// True for config keys whose values must not be written to the log
/// (passwords, tokens). Matched by name, so new keys like that are covered too.
pub fn is_secret_config_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["password", "passphrase", "token", "secret", "psk"]
        .iter()
        .any(|word| key.contains(word))
}

/// Value of a config entry as it may be logged: secrets are replaced.
pub fn loggable_config_value(key: &str, value: &impl std::fmt::Display) -> String {
    if is_secret_config_key(key) {
        "<not logged>".to_string()
    } else {
        value.to_string()
    }
}

/// Checks a Wi-Fi password the same way hostapd does for `wpa_passphrase`:
/// 8 to 63 printable ASCII characters. hostapd refuses to start with any
/// other value, which leaves the device without Wi-Fi.
pub fn validate_wpa_passphrase(passphrase: &str) -> Result<(), String> {
    if !passphrase.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(
            "Wi-Fi password may contain only printable ASCII characters (no accents, emoji or tabs)"
                .to_string(),
        );
    }
    let len = passphrase.len();
    if !(8..=63).contains(&len) {
        return Err(format!(
            "Wi-Fi password must be 8 to 63 characters long (it has {len})"
        ));
    }
    Ok(())
}

impl AppConfig {
    const CONFIG_JSON: &str = include_str!("../static/config.json");

    /// The Wi-Fi password actually used for the access point and sent to the
    /// phone. An invalid `wpa_passphrase` (e.g. edited by hand in config.toml)
    /// would keep hostapd from starting, so the default password is used
    /// instead to keep the device reachable.
    pub fn effective_wpa_passphrase(&self) -> &str {
        match validate_wpa_passphrase(&self.wpa_passphrase) {
            Ok(()) => &self.wpa_passphrase,
            Err(_) => IDENTITY_NAME,
        }
    }

    pub fn load(config_file: PathBuf) -> Result<Self, Box<dyn std::error::Error>> {
        use ::config::File;
        let config_builder = ::config::Config::builder()
            .add_source(File::from(config_file.clone()).required(false))
            .build()?;

        let file_config = config_builder.try_deserialize();

        if let Err(e) = file_config {
            return Err(Box::new(e));
        }

        Ok(file_config.unwrap())
    }

    pub fn save(&self, config_file: PathBuf) {
        debug!("Saving config: {:?}", self);
        let raw = fs::read_to_string(&config_file).unwrap_or_default();
        let mut doc = raw.parse::<DocumentMut>().unwrap_or_else(|_| {
            // if the file doesn't exists or there is parse error, create a new one
            DocumentMut::new()
        });

        doc["advertise"] = value(self.advertise);
        doc["enable_companion_bt"] = value(self.enable_companion_bt);
        doc["companion_bt_auth_required"] = value(self.companion_bt_auth_required);
        doc["companion_bt_auth_token"] = value(self.companion_bt_auth_token.clone());
        doc["dongle_mode"] = value(self.dongle_mode);
        doc["preload_kernel_modules"] = value(self.preload_kernel_modules.clone());
        doc["kernel_module_path"] = value(self.kernel_module_path.clone());
        doc["bt_wireless_proxy"] = value(self.bt_wireless_proxy);
        doc["bt_wireless_proxy_mode"] = value(self.bt_wireless_proxy_mode.clone());
        doc["bt_wireless_proxy_hu_mac"] = value(self.bt_wireless_proxy_hu_mac.clone());
        doc["bt_wireless_proxy_pairing_window_secs"] =
            value(self.bt_wireless_proxy_pairing_window_secs as i64);
        doc["bt_wireless_proxy_phone_like_pairing"] =
            value(self.bt_wireless_proxy_phone_like_pairing);
        doc["bt_wireless_proxy_phone_like_pairing_alias"] =
            value(self.bt_wireless_proxy_phone_like_pairing_alias.clone());
        doc["bt_wireless_proxy_phone_like_pairing_class"] =
            value(self.bt_wireless_proxy_phone_like_pairing_class.clone());
        doc["bt_wireless_proxy_phone_like_sdp_profiles"] =
            value(self.bt_wireless_proxy_phone_like_sdp_profiles);
        doc["bt_wireless_proxy_phone_like_sdp_profile_set"] =
            value(self.bt_wireless_proxy_phone_like_sdp_profile_set.clone());
        doc["bt_wireless_proxy_rendezvous_mode"] =
            value(self.bt_wireless_proxy_rendezvous_mode.clone());
        doc["bt_wireless_proxy_hu_first_wait_phone_secs"] =
            value(self.bt_wireless_proxy_hu_first_wait_phone_secs as i64);
        doc["bt_wireless_proxy_hu_channel"] =
            value(self.bt_wireless_proxy_hu_channel.unwrap_or(0) as i64);
        doc["bt_wireless_proxy_tcp_probe"] = value(self.bt_wireless_proxy_tcp_probe);
        doc["bt_wireless_proxy_car_wifi_base_iface"] =
            value(self.bt_wireless_proxy_car_wifi_base_iface.clone());
        doc["bt_wireless_proxy_car_wifi_join_cmd"] =
            value(self.bt_wireless_proxy_car_wifi_join_cmd.clone());
        doc["bt_wireless_proxy_car_wifi_auto_join"] =
            value(self.bt_wireless_proxy_car_wifi_auto_join);
        doc["bt_wireless_proxy_wifi_join_control"] =
            value(self.bt_wireless_proxy_wifi_join_control.clone());
        doc["bt_wireless_proxy_wpactrl_socket_timeout_secs"] =
            value(self.bt_wireless_proxy_wpactrl_socket_timeout_secs as i64);
        doc["bt_wireless_proxy_wifi_association_timeout_secs"] =
            value(self.bt_wireless_proxy_wifi_association_timeout_secs as i64);
        doc["bt_wireless_proxy_dhcp_timeout_secs"] =
            value(self.bt_wireless_proxy_dhcp_timeout_secs as i64);
        doc["bt_wireless_proxy_car_wifi_keep_ap"] = value(self.bt_wireless_proxy_car_wifi_keep_ap);
        doc["bt_wireless_proxy_car_wifi_sta_iface"] =
            value(self.bt_wireless_proxy_car_wifi_sta_iface.clone());
        doc["bt_wireless_proxy_car_wifi_sta_phy"] =
            value(self.bt_wireless_proxy_car_wifi_sta_phy.clone());
        doc["bt_wireless_proxy_car_wifi_ap_iface"] =
            value(self.bt_wireless_proxy_car_wifi_ap_iface.clone());
        doc["bt_wireless_proxy_phone_wifi_mode"] =
            value(self.bt_wireless_proxy_phone_wifi_mode.clone());
        doc["bt_wireless_proxy_rewrite_ip"] = value(self.bt_wireless_proxy_rewrite_ip.clone());
        doc["bt_wireless_proxy_listen_port"] = value(self.bt_wireless_proxy_listen_port as i64);
        doc["bt_wireless_proxy_use_version_projection_fallback"] =
            value(self.bt_wireless_proxy_use_version_projection_fallback);
        doc["bt_wireless_proxy_wpp_keepalive"] = value(self.bt_wireless_proxy_wpp_keepalive);
        doc["bt_wireless_proxy_wpp_keepalive_interval_ms"] =
            value(self.bt_wireless_proxy_wpp_keepalive_interval_ms as i64);
        doc["debug"] = value(self.debug);
        doc["pkt_debug"] = value(self.pkt_debug);
        doc["hexdump_level"] = value(format!("{:?}", self.hexdump_level));
        doc["disable_console_debug"] = value(self.disable_console_debug);
        doc["pkt_debug_filter_enabled"] = value(self.pkt_debug_filter_enabled);
        doc["pkt_debug_filter_proxy"] = value(self.pkt_debug_filter_proxy.to_string());
        doc["pkt_debug_filter_stages"] = value(self.pkt_debug_filter_stages.to_string());
        doc["pkt_debug_filter_service_kinds"] =
            value(self.pkt_debug_filter_service_kinds.to_string());
        doc["pkt_debug_filter_channels"] = value(self.pkt_debug_filter_channels.to_string());
        doc["pkt_debug_filter_exclude_channels"] =
            value(self.pkt_debug_filter_exclude_channels.to_string());
        doc["pkt_debug_filter_message_ids"] = value(self.pkt_debug_filter_message_ids.to_string());
        doc["pkt_debug_filter_exclude_message_ids"] =
            value(self.pkt_debug_filter_exclude_message_ids.to_string());
        doc["pkt_debug_filter_pretty_proto"] = value(self.pkt_debug_filter_pretty_proto);
        doc["pkt_debug_filter_max_payload_bytes"] =
            value(self.pkt_debug_filter_max_payload_bytes as i64);
        doc["pkt_debug_full_frame_enabled"] = value(self.pkt_debug_full_frame_enabled);
        doc["legacy"] = value(self.legacy);
        doc["usb_gadget_require_accessory_start"] = value(self.usb_gadget_require_accessory_start);
        doc["usb_gadget_rearm_on_disconnect"] = value(self.usb_gadget_rearm_on_disconnect);
        doc["usb_gadget_rearm_cooldown_ms"] = value(self.usb_gadget_rearm_cooldown_ms as i64);
        doc["usb_gadget_accessory_start_wait_secs"] =
            value(self.usb_gadget_accessory_start_wait_secs as i64);
        doc["usb_gadget_enable_wait_secs"] = value(self.usb_gadget_enable_wait_secs as i64);
        doc["usb_gadget_write_transfer_bytes"] = value(self.usb_gadget_write_transfer_bytes as i64);
        // Written also when unset (as ""), so clearing an option in the UI removes the old value.
        doc["usb_gadget_serial"] = value(self.usb_gadget_serial.as_deref().unwrap_or_default());
        doc["usb_gadget_manufacturer"] =
            value(self.usb_gadget_manufacturer.as_deref().unwrap_or_default());
        doc["usb_gadget_product"] = value(self.usb_gadget_product.as_deref().unwrap_or_default());
        doc["usb_gadget_mtp_vendor_id"] =
            value(self.usb_gadget_mtp_vendor_id.as_deref().unwrap_or_default());
        doc["usb_gadget_mtp_product_id"] = value(
            self.usb_gadget_mtp_product_id
                .as_deref()
                .unwrap_or_default(),
        );
        doc["quick_reconnect"] = value(self.quick_reconnect);
        doc["bt_poweroff"] = value(self.bt_poweroff);
        doc["connect"] = value(self.connect.to_string());
        doc["logfile"] = value(self.logfile.display().to_string());
        doc["log_ram_only"] = value(self.log_ram_only);
        doc["log_console_enabled"] = value(self.log_console_enabled);
        doc["log_buffer_kib"] = value(self.log_buffer_kib as i64);
        doc["log_buffer_entries"] = value(self.log_buffer_entries as i64);
        doc["crash_handler_enabled"] = value(self.crash_handler_enabled);
        doc["crash_dir"] = value(self.crash_dir.display().to_string());
        doc["sdr_ui_override_enabled"] = value(self.sdr_ui_override_enabled);
        doc["sdr_ui_override_autocreate_profiles"] =
            value(self.sdr_ui_override_autocreate_profiles);
        doc["sdr_ui_override_file"] = value(self.sdr_ui_override_file.display().to_string());
        doc["inject_displays_file"] = value(self.inject_displays_file.display().to_string());
        doc["overlay_enabled"] = value(self.overlay_enabled);
        let overlay_text_path_str = self.overlay_text_path.display().to_string();
        doc["overlay_text_path"] = value(if overlay_text_path_str.trim().is_empty() {
            DEFAULT_OVERLAY_TEXT_PATH.to_string()
        } else {
            overlay_text_path_str
        });
        let overlay_font_path_str = self.overlay_font_path.display().to_string();
        doc["overlay_font_path"] = value(overlay_font_path_str.trim().to_string());
        doc["overlay_hw_accel"] = value(self.overlay_hw_accel.to_string());
        doc["overlay_v4l2_decoder"] = value(self.overlay_v4l2_decoder.trim().to_string());
        doc["overlay_v4l2_encoder"] = value(self.overlay_v4l2_encoder.trim().to_string());
        doc["hdmi_output_enabled"] = value(self.hdmi_output_enabled);
        doc["hdmi_output_device"] = value(self.hdmi_output_device.display().to_string());
        doc["hdmi_output_display"] = value(self.hdmi_output_display.trim().to_string());
        doc["hdmi_output_rotation"] = value(self.hdmi_output_rotation as i64);
        doc["hdmi_output_scaling"] = value(self.hdmi_output_scaling);
        doc["hdmi_output_crop_enabled"] = value(self.hdmi_output_crop_enabled);
        doc["hdmi_output_crop_mode"] = value(self.hdmi_output_crop_mode.to_string());
        doc["hdmi_output_crop_x"] = value(self.hdmi_output_crop_x as i64);
        doc["hdmi_output_crop_y"] = value(self.hdmi_output_crop_y as i64);
        doc["hdmi_output_crop_w"] = value(self.hdmi_output_crop_w as i64);
        doc["hdmi_output_crop_h"] = value(self.hdmi_output_crop_h as i64);
        doc["stats_interval"] = value(self.stats_interval as i64);
        if let Some(udc) = &self.udc {
            doc["udc"] = value(udc);
        }
        if let Some(usb_stick) = &self.usb_stick {
            doc["usb_stick"] = value(usb_stick);
        }
        doc["iface"] = value(&self.iface);
        if let Some(alias) = &self.btalias {
            doc["btalias"] = value(alias);
        }
        doc["timeout_secs"] = value(self.timeout_secs as i64);
        if let Some(webserver) = &self.webserver {
            doc["webserver"] = value(webserver);
        }
        doc["bt_timeout_secs"] = value(self.bt_timeout_secs as i64);
        doc["bt_connect_max_delay_secs"] = value(self.bt_connect_max_delay_secs as i64);
        doc["bt_connect_attempt_timeout_secs"] = value(self.bt_connect_attempt_timeout_secs as i64);
        doc["mitm"] = value(self.mitm);
        doc["tls_backend"] = value(self.tls_backend.to_string());
        doc["dpi"] = value(self.dpi as i64);
        doc["audio_max_unacked"] = value(self.audio_max_unacked as i64);
        doc["add_vendor_channel"] = value(self.add_vendor_channel);
        doc["remove_tap_restriction"] = value(self.remove_tap_restriction);
        doc["video_in_motion"] = value(self.video_in_motion);
        doc["level_video_in_motion"] = value(self.level_video_in_motion.to_string());
        doc["night_mode"] = value(self.night_mode.to_string());
        doc["night_mode_location"] = value(self.night_mode_location.clone());
        doc["disable_media_sink"] = value(self.disable_media_sink);
        doc["disable_tts_sink"] = value(self.disable_tts_sink);
        doc["developer_mode"] = value(self.developer_mode);
        doc["wired"] = value(self.wired.as_ref().map_or(String::new(), |w| w.to_string()));
        doc["dhu"] = value(self.dhu);
        doc["aa_server_tcp_addr"] = value(self.aa_server_tcp_addr.to_string());
        doc["app_services_direct_tcp_enabled"] = value(self.app_services_direct_tcp_enabled);
        doc["ev"] = value(self.ev);
        doc["odometer"] = value(self.odometer);
        doc["tire_pressure"] = value(self.tire_pressure);
        doc["remove_bluetooth"] = value(self.remove_bluetooth);
        doc["bt_real_hu_passthrough_enabled"] = value(self.bt_real_hu_passthrough_enabled);
        doc["bt_real_hu_passthrough_address"] = value(self.bt_real_hu_passthrough_address.clone());
        doc["bt_a2dp_sink_enabled"] = value(self.bt_a2dp_sink_enabled);
        doc["remove_wifi"] = value(self.remove_wifi);
        doc["inject_display_types"] = value(self.inject_display_types.to_string());
        doc["inject_add_input_sources"] = value(self.inject_add_input_sources);
        doc["inject_cluster_display_id"] = value(self.inject_cluster_display_id as i64);
        doc["inject_cluster_width_margin"] = value(self.inject_cluster_width_margin as i64);
        doc["inject_cluster_height_margin"] = value(self.inject_cluster_height_margin as i64);
        doc["inject_cluster_density"] = value(self.inject_cluster_density as i64);
        doc["inject_cluster_viewing_distance"] = value(self.inject_cluster_viewing_distance as i64);
        doc["inject_cluster_codec_resolution"] =
            value(self.inject_cluster_codec_resolution.to_string());
        doc["inject_cluster_touch_width"] = value(self.inject_cluster_touch_width as i64);
        doc["inject_cluster_touch_height"] = value(self.inject_cluster_touch_height as i64);
        doc["inject_aux_display_id"] = value(self.inject_aux_display_id as i64);
        doc["inject_aux_width_margin"] = value(self.inject_aux_width_margin as i64);
        doc["inject_aux_height_margin"] = value(self.inject_aux_height_margin as i64);
        doc["inject_aux_density"] = value(self.inject_aux_density as i64);
        doc["inject_aux_viewing_distance"] = value(self.inject_aux_viewing_distance as i64);
        doc["inject_aux_touch_width"] = value(self.inject_aux_touch_width as i64);
        doc["inject_aux_touch_height"] = value(self.inject_aux_touch_height as i64);
        doc["inject_force_focus_without_tap"] = value(self.inject_force_focus_without_tap);
        doc["media_tap_keyframe_toggle"] = value(self.media_tap_keyframe_toggle);
        doc["change_usb_order"] = value(self.change_usb_order);
        doc["early_version_exchange"] = value(self.early_version_exchange);
        doc["early_md_tls"] = value(self.early_md_tls);
        doc["early_md_refresh_secs"] = value(self.early_md_refresh_secs as i64);
        doc["early_md_wait_for_car"] = value(self.early_md_wait_for_car);
        doc["early_md_keepalive_secs"] = value(self.early_md_keepalive_secs as i64);
        doc["stop_on_disconnect"] = value(self.stop_on_disconnect);
        doc["waze_lht_workaround"] = value(self.waze_lht_workaround);
        doc["roundabout_angle_synthesis_enabled"] = value(self.roundabout_angle_synthesis_enabled);
        doc["inject_navigation_status"] = value(self.inject_navigation_status);
        if let Some(path) = &self.ev_battery_logger {
            doc["ev_battery_logger"] = value(path);
        }
        doc["ev_connector_types"] = value(self.ev_connector_types.to_string());
        doc["enable_ssh"] = value(self.enable_ssh);
        doc["wifi_version"] = value(self.wifi_version as i64);
        doc["band"] = value(self.band.to_string());
        doc["country_code"] = value(&self.country_code);
        doc["channel"] = value(self.channel as i64);
        doc["ssid"] = value(&self.ssid);
        doc["wpa_passphrase"] = value(&self.wpa_passphrase);
        doc["eth_mode"] = value(&self.eth_mode);
        doc["startup_delay"] = value(self.startup_delay as i64);
        doc["protocol_version_override_enabled"] = value(self.protocol_version_override_enabled);
        doc["protocol_version_override_major"] = value(self.protocol_version_override_major as i64);
        doc["protocol_version_override_minor"] = value(self.protocol_version_override_minor as i64);
        doc["external_antenna"] = value(self.external_antenna);
        if let Some(port) = self.media_dump_base_port {
            doc["media_dump_base_port"] = value(port as i64);
        }
        doc["media_wait_for_live_idr"] = value(self.media_wait_for_live_idr);
        doc["map_album_art_enabled"] = value(self.map_album_art_enabled);
        doc["map_album_art_source"] = value(self.map_album_art_source.to_string());
        doc["map_album_art_file"] = value(self.map_album_art_file.display().to_string());
        doc["map_album_art_max_bytes"] = value(self.map_album_art_max_bytes as i64);
        doc["map_album_art_chunk_bytes"] = value(self.map_album_art_chunk_bytes as i64);
        doc["map_album_art_video_display_id"] =
            value(self.map_album_art_video_display_id.to_string());
        doc["map_album_art_capture_interval_ms"] =
            value(self.map_album_art_capture_interval_ms as i64);
        doc["map_album_art_output_size_px"] = value(self.map_album_art_output_size_px as i64);
        doc["map_album_art_crop_enabled"] = value(self.map_album_art_crop_enabled);
        doc["map_album_art_crop_mode"] = value(self.map_album_art_crop_mode.to_string());
        doc["map_album_art_crop_x"] = value(self.map_album_art_crop_x as i64);
        doc["map_album_art_crop_y"] = value(self.map_album_art_crop_y as i64);
        doc["map_album_art_crop_w"] = value(self.map_album_art_crop_w as i64);
        doc["map_album_art_crop_h"] = value(self.map_album_art_crop_h as i64);
        doc["map_album_art_duration_tick_enabled"] =
            value(self.map_album_art_duration_tick_enabled);
        doc["map_album_art_ev_text_mode"] = value(self.map_album_art_ev_text_mode.to_string());
        doc["map_album_art_ev_prefix_max_age_ms"] =
            value(self.map_album_art_ev_prefix_max_age_ms as i64);
        doc["vehicle_energy_forecast_keep_last_on_null"] =
            value(self.vehicle_energy_forecast_keep_last_on_null);
        doc["collect_speed"] = value(self.collect_speed);
        doc["collect_location"] = value(self.collect_location);
        doc["disable_driving_status"] = value(self.disable_driving_status);
        if let Some(cmd) = &self.hu_button_handler {
            doc["hu_button_handler"] = value(cmd);
        }
        doc["bt_sco"] = value(self.bt_sco);
        doc["bt_sco_keep_bluetooth_alive"] = value(self.bt_sco_keep_bluetooth_alive);
        doc["bt_hfp_guard"] = value(self.bt_hfp_guard);
        doc["bt_sco_hsp_responder"] = value(self.bt_sco_hsp_responder);
        doc["bt_sco_media_bridge_start_on_timeout"] =
            value(self.bt_sco_media_bridge_start_on_timeout);
        doc["bt_sco_media_bridge"] = value(self.bt_sco_media_bridge);
        doc["bt_sco_media_bridge_audio_type"] =
            value(self.bt_sco_media_bridge_audio_type.to_string());
        doc["bt_sco_media_bridge_gain_percent"] =
            value(self.bt_sco_media_bridge_gain_percent as i64);
        doc["bt_sco_media_bridge_limiter"] = value(self.bt_sco_media_bridge_limiter.to_string());
        doc["bt_sco_media_bridge_resampler"] =
            value(self.bt_sco_media_bridge_resampler.to_string());
        doc["bt_sco_media_bridge_ring_capacity"] =
            value(self.bt_sco_media_bridge_ring_capacity as i64);
        doc["bt_sco_media_bridge_start_existing"] = value(self.bt_sco_media_bridge_start_existing);
        doc["bt_sco_media_bridge_start_on_first_audio"] =
            value(self.bt_sco_media_bridge_start_on_first_audio);
        doc["bt_sco_media_bridge_audio_peak_threshold"] =
            value(self.bt_sco_media_bridge_audio_peak_threshold as i64);
        doc["bt_sco_media_bridge_start_timeout_ms"] =
            value(self.bt_sco_media_bridge_start_timeout_ms as i64);
        doc["bt_sco_media_bridge_stop_existing_on_disconnect"] =
            value(self.bt_sco_media_bridge_stop_existing_on_disconnect);
        doc["bt_sco_media_bridge_fixed_cadence"] = value(self.bt_sco_media_bridge_fixed_cadence);
        doc["bt_sco_media_bridge_cadence_ms"] = value(self.bt_sco_media_bridge_cadence_ms as i64);
        doc["bt_sco_media_bridge_jitter_buffer_ms"] =
            value(self.bt_sco_media_bridge_jitter_buffer_ms as i64);
        doc["bt_sco_mic_bridge"] = value(self.bt_sco_mic_bridge);
        doc["bt_sco_mic_request"] = value(self.bt_sco_mic_request);
        doc["bt_sco_mic_uplink_ring_capacity"] = value(self.bt_sco_mic_uplink_ring_capacity as i64);
        doc["bt_sco_mic_echo_control"] = value(self.bt_sco_mic_echo_control.to_string());
        doc["bt_sco_mic_gain_percent"] = value(self.bt_sco_mic_gain_percent as i64);
        doc["bt_sco_mic_duck_threshold"] = value(self.bt_sco_mic_duck_threshold as i64);
        doc["bt_sco_mic_duck_percent"] = value(self.bt_sco_mic_duck_percent as i64);
        doc["bt_sco_mic_duck_hold_ms"] = value(self.bt_sco_mic_duck_hold_ms as i64);
        doc["wasm_hooks_dir"] = value(self.wasm_hooks_dir.display().to_string());
        doc["wasm_script_memory_limit_mb"] = value(self.wasm_script_memory_limit_mb as i64);
        doc["wasm_script_instance_limit"] = value(self.wasm_script_instance_limit as i64);
        doc["wasm_script_memory_count_limit"] = value(self.wasm_script_memory_count_limit as i64);
        doc["wasm_script_table_limit"] = value(self.wasm_script_table_limit as i64);
        doc["wasm_script_table_elements_limit"] =
            value(self.wasm_script_table_elements_limit as i64);
        doc["wasm_script_packet_epoch_deadline"] =
            value(self.wasm_script_packet_epoch_deadline as i64);
        doc["wasm_script_lifecycle_epoch_deadline"] =
            value(self.wasm_script_lifecycle_epoch_deadline as i64);
        doc["wasm_script_lock_wait_ms"] = value(self.wasm_script_lock_wait_ms as i64);
        doc["wasm_script_packet_budget_ms"] = value(self.wasm_script_packet_budget_ms as i64);
        doc["wasm_script_quarantine_on_error"] = value(self.wasm_script_quarantine_on_error);
        doc["wasm_script_skip_video_packets"] = value(self.wasm_script_skip_video_packets);
        doc["wasm_script_packet_effect_policy"] =
            value(self.wasm_script_packet_effect_policy.clone());
        doc["wasm_audio_source_auto"] = value(self.wasm_audio_source_auto);
        doc["wasm_audio_source_request_focus"] = value(self.wasm_audio_source_request_focus);

        match fs::write(&config_file, doc.to_string()) {
            Ok(()) => {
                info!("{} ⚙️ Configuration saved: {}", NAME, config_file.display());
            }
            Err(e) => {
                error!(
                    "{} 🔴 Failed to save configuration to {}: {}",
                    NAME,
                    config_file.display(),
                    e
                );
            }
        }
    }

    pub fn load_config_json() -> Result<ConfigJson, Box<dyn std::error::Error>> {
        let parsed: ConfigJson = serde_json::from_str(Self::CONFIG_JSON)?;
        Ok(parsed)
    }
}

/// The phone refresh interval from `early_md_refresh_secs`, clamped to 5-600 s, or `None` when
/// it is 0 (off). A shorter interval would reconnect the phone before its handshake settles.
pub fn early_md_refresh_interval(secs: u64) -> Option<std::time::Duration> {
    (secs > 0).then(|| std::time::Duration::from_secs(secs.clamp(5, 600)))
}

/// The keepalive ping interval from `early_md_keepalive_secs`, clamped to 1-30 s, or `None` when
/// it is 0 (off). The phone is reconnected after 5 intervals without an answer, so a longer
/// interval would leave a dead phone connected for minutes.
pub fn early_md_keepalive_interval(secs: u64) -> Option<std::time::Duration> {
    (secs > 0).then(|| std::time::Duration::from_secs(secs.clamp(1, 30)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_md_intervals_are_clamped() {
        use std::time::Duration;
        assert_eq!(early_md_refresh_interval(0), None);
        assert_eq!(early_md_refresh_interval(1), Some(Duration::from_secs(5)));
        assert_eq!(early_md_refresh_interval(15), Some(Duration::from_secs(15)));
        assert_eq!(
            early_md_refresh_interval(100_000),
            Some(Duration::from_secs(600))
        );
        assert_eq!(early_md_keepalive_interval(0), None);
        assert_eq!(early_md_keepalive_interval(2), Some(Duration::from_secs(2)));
        assert_eq!(
            early_md_keepalive_interval(3600),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn wpa_passphrase_validation() {
        assert!(validate_wpa_passphrase(IDENTITY_NAME).is_ok());
        assert!(validate_wpa_passphrase("Abc12345").is_ok());
        assert!(validate_wpa_passphrase("with space #\"'\\ ;=").is_ok());
        assert!(validate_wpa_passphrase(&"x".repeat(63)).is_ok());

        assert!(validate_wpa_passphrase("").is_err());
        assert!(validate_wpa_passphrase("Abc1234").is_err());
        assert!(validate_wpa_passphrase(&"x".repeat(64)).is_err());
        assert!(validate_wpa_passphrase("zażółć gęślą").is_err());
        assert!(validate_wpa_passphrase("tab\tinside").is_err());
        assert!(validate_wpa_passphrase("new\nline1").is_err());
    }

    #[test]
    fn secret_config_values_are_not_logged() {
        assert!(is_secret_config_key("wpa_passphrase"));
        assert!(is_secret_config_key("companion_bt_auth_token"));
        assert!(is_secret_config_key("wasm.foo.api_password"));
        assert!(!is_secret_config_key("ssid"));
        assert_eq!(
            loggable_config_value("wpa_passphrase", &"MySecret1"),
            "<not logged>"
        );
        assert_eq!(loggable_config_value("ssid", &"aa-proxy"), "aa-proxy");
    }

    #[test]
    fn effective_wpa_passphrase_falls_back_to_default() {
        let mut cfg = AppConfig::default();
        cfg.wpa_passphrase = "MyLongPassword".to_string();
        assert_eq!(cfg.effective_wpa_passphrase(), "MyLongPassword");
        cfg.wpa_passphrase = "short".to_string();
        assert_eq!(cfg.effective_wpa_passphrase(), IDENTITY_NAME);
    }
}
