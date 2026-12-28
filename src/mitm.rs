use crate::album_art_inject::{
    set_global_metadata_text_prefix, AlbumArtProcessResult, MapAlbumArtInjector,
};
use crate::bt_sco;
use crate::bt_sco_media_bridge;
use crate::ev::send_ev_data;
use crate::ev::BatteryData;
#[cfg(feature = "wasm-scripting")]
use crate::script_wasm::bindings::aa::packet::types::Decision;
#[cfg(feature = "wasm-scripting")]
use crate::script_wasm::{
    apply_wasm_packet, from_wasm_packet, to_wasm_cfg, to_wasm_modify_context, to_wasm_packet,
    LoadedScript, ScriptProxyType, ScriptRegistry,
};
#[cfg(not(feature = "wasm-scripting"))]
type ScriptRegistry = ();
use crate::bt_real_hu_passthrough::{
    bt_add_real_hu_passthrough_service, bt_maybe_handle_real_hu_passthrough_packet,
};
use crate::display::add_display_services;
use crate::display::emulate_injected_media_packet;
use crate::display::maybe_emit_pending_injected_focus;
use crate::display::InjectedMediaState;
use crate::inject_displays::read_inject_displays_file_sync;
use crate::mitm_prettyprint::{
    pkt_debug, pkt_debug_with_full_frame, update_debug_channel_kinds, PacketDebugServiceKind,
    PktDebugFullFrameBuffers,
};
use crate::sdr_snapshot;
use crate::sdr_ui;
use crate::ssl::{AaConnection, SslMemBuf, TlsBackend};
use crate::vendor_ext::{
    add_vendor_extension_service, ensure_vendor_channel_open, ensure_vendor_topic_event_bridge,
    handle_vendor_channel_packet, has_vendor_extension_service, is_vendor_channel,
    is_vendor_service_id, mark_vendor_channel_open, VecChannelState, VecTopicEventBridge,
    VecTopicEventRuntime, OUR_COMPANION_PACKAGE, OUR_COMPANION_SERVICE_NAME,
};
use crate::web::ServerEvent;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use simplelog::*;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::sync::Mutex;

use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast::Sender as BroadcastSender;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio::sync::RwLock;

// protobuf stuff:
include!(concat!(env!("OUT_DIR"), "/protos/mod.rs"));
use crate::mitm::protos::navigation_maneuver::NavigationType::*;
use crate::mitm::protos::Config as AudioConfig;
use crate::mitm::protos::InputMessageId::INPUT_MESSAGE_INPUT_REPORT;
use crate::mitm::protos::*;
use crate::mitm::protos::{relative_event, RelativeEvent};
use crate::mitm::protos::{InputReport, KeyEvent};
use crate::mitm::sensor_source_service::Sensor;
use crate::mitm::AudioStreamType::*;
use crate::mitm::ByeByeReason::USER_SELECTION;
use crate::mitm::Gear::GEAR_PARK;
use crate::mitm::MediaMessageId::*;
use crate::mitm::SensorMessageId::*;
use crate::mitm::SensorType::*;
use protobuf::{Enum, EnumOrUnknown, Message};
use protos::ControlMessageType::{self, *};

use crate::config::{
    Action::Stop, AppConfig, BtScoMediaBridgeAudioType, NightMode, SharedConfig, VideoInMotionLevel,
};
use crate::config_types::HexdumpLevel;
use crate::ev::EvTaskCommand;
use crate::hu_input::{handle_hu_input, HuInputState};
use crate::io_backend::IoDevice as IoDeviceTrait;
#[cfg(not(feature = "io-uring"))]
use crate::io_tokio::read_input_data;
#[cfg(feature = "io-uring")]
use crate::io_uring::read_input_data;
#[cfg(feature = "io-uring")]
use crate::io_uring::Endpoint;
#[cfg(feature = "io-uring")]
use crate::io_uring::IoDevice;
pub use crate::media_tap::{
    media_tcp_server, AudioStreamConfig, MediaSink, MediaStreamInfo, MediaStreamKind,
};
use crate::media_tap::{reassemble_media_packet, tap_media_message, MediaFrameBuffer};
use crate::packet_fragment::{
    fragment_plain_payload, openauto_continuation_fragment_payload_bytes,
    PlainPayloadFragmentOptions, DEFAULT_FIRST_FRAGMENT_PAYLOAD_BYTES,
};

#[cfg(feature = "wasm-scripting")]
#[path = "audio_source_test.rs"]
pub(crate) mod audio_source_test;

// module name for logging engine
pub fn get_name(proxy_type: ProxyType) -> String {
    let proxy = match proxy_type {
        ProxyType::HeadUnit => "HU",
        ProxyType::MobileDevice => "MD",
    };
    format!("<i><bright-black> mitm/{}: </>", proxy)
}

// Just a generic Result type to ease error handling for us. Errors in multithreaded
// async contexts needs some extra restrictions
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Last ServiceDiscoveryResponse observed by the MITM path, stored as protobuf JSON.
pub type SharedServiceDiscoveryResponse = Arc<RwLock<Option<serde_json::Value>>>;
pub type SharedMediaSinks = Arc<tokio::sync::Mutex<HashMap<u8, MediaSink>>>;
pub type SharedMediaChannels = Arc<tokio::sync::Mutex<HashMap<u8, MediaSink>>>;

/// Companion-app reverse TCP base port for media tap streams.
/// Endpoint offset N is exposed to the companion on this base + N.
pub const COMP_APP_TCP_PORT_MEDIA_BASE: u16 = 13000;

#[derive(Clone, Debug, Serialize)]
pub struct MediaTapEndpointInfo {
    pub endpoint_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject_display_id: Option<String>,
    pub label: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audio_stream_type: Option<String>,
    /// Companion reverse/on-demand bridge port.
    pub port: u16,
    /// Direct media tap port on the aa-proxy-rs device.
    /// Standalone viewers can connect to host:direct_port without using the companion reverse bridge.
    #[serde(rename = "direct_port")]
    pub local_port: u16,
    #[serde(skip_serializing)]
    pub offset: u8,
}

pub type SharedMediaTapEndpoints = Arc<RwLock<Vec<MediaTapEndpointInfo>>>;
pub type SharedCompanionIp = Arc<RwLock<Option<IpAddr>>>;

// message related constants:
pub const HEADER_LENGTH: usize = 4;
pub const FRAME_TYPE_FIRST: u8 = 1 << 0;
pub const FRAME_TYPE_LAST: u8 = 1 << 1;
pub const FRAME_TYPE_MASK: u8 = FRAME_TYPE_FIRST | FRAME_TYPE_LAST;
const _CONTROL: u8 = 1 << 2;
pub const ENCRYPTED: u8 = 1 << 3;

// location for hu_/md_ private keys and certificates:
const KEYS_PATH: &str = crate::base_config_dir!();

// DHU string consts for developer mode
pub const DHU_MAKE: &str = "Google";
pub const DHU_MODEL: &str = "Desktop Head Unit";

pub struct ModifyContext {
    #[cfg(feature = "wasm-scripting")]
    wasm_video_channels: HashSet<u8>,
    raw_vehicle_session: Option<crate::vehicle_data::Session>,
    pub(crate) sensor_channel: Option<u8>,
    /// The head unit's sensor channel, also known when no sensor feature is enabled (only to
    /// log the head unit's own night mode values).
    pub(crate) hu_sensor_channel: Option<u8>,
    pub(crate) sensors: Option<Vec<Sensor>>,
    pub(crate) nav_channel: Option<u8>,
    pub(crate) audio_channels: Vec<u8>,
    pub(crate) ev_tx: Sender<EvTaskCommand>,
    pub(crate) input_channel: Option<u8>,
    pub(crate) hu_tx: Option<Sender<Packet>>,
    /// Clock of the touches from our own touchscreens; `None` if there are none.
    pub(crate) touch_clock: Option<Arc<crate::touch::TouchClock>>,
    pub(crate) hu_input_state: HuInputState,
    /// Shared offset→sink map. TCP listeners are created lazily from the rewritten SDR,
    /// so audio/video port count follows the actual media sink services instead of a fixed pool.
    pub(crate) media_sinks: SharedMediaSinks,
    /// Shared channel_id→sink map populated from the final rewritten SDR.
    /// Both proxy directions use this because the SDR is rewritten on the HU side,
    /// while media DATA/codec frames are tapped on the MD side.
    pub(crate) shared_media_channels: SharedMediaChannels,
    /// Runtime injected media tap endpoints exposed through REST and optional companion reverse bridges.
    pub(crate) media_tap_endpoints: SharedMediaTapEndpoints,
    /// Base TCP port for media tap listeners.
    pub(crate) media_dump_base_port: Option<u16>,
    /// Whether video tap clients wait for a live IDR before streaming.
    pub(crate) media_wait_for_live_idr: bool,
    /// channel_id→sink map. Populated from SDR. Used for tapping data packets.
    pub(crate) media_channels: HashMap<u8, MediaSink>,
    /// Per-channel reassembly state for tapped media messages that span multiple
    /// AA transport frames.
    pub(crate) media_fragments: HashMap<u8, MediaFrameBuffer>,
    /// Album-art rewrite state for fragmented MediaPlaybackMetadata messages.
    pub(crate) map_album_art_injector: MapAlbumArtInjector,
    /// Original HU-advertised services from ServiceDiscoveryResponse.
    pub(crate) hu_service_ids: HashSet<i32>,
    /// Services synthesized by aa-proxy-rs and exposed only to the phone side.
    pub(crate) injected_service_ids: HashSet<i32>,
    /// Channels corresponding to injected services that must never be forwarded to HU.
    pub(crate) injected_channels: HashSet<u8>,
    /// Injected input-source channels whose key-binding requests are answered locally.
    pub(crate) injected_input_channels: HashSet<u8>,
    /// Channel of the synthetic navigation_status_service (inject_navigation_status).
    pub(crate) injected_nav_channel: Option<u8>,
    /// Message ids already seen on the synthetic navigation channel (logged once each).
    pub(crate) injected_nav_seen: HashSet<u16>,
    /// Synthetic Bluetooth passthrough service/channel, if advertised by aa-proxy-rs.
    pub(crate) injected_bluetooth_channel: Option<u8>,
    /// Whether the synthetic real-HU Bluetooth passthrough channel has been
    /// opened by the phone and should be kept logically alive locally.
    pub(crate) bt_real_hu_passthrough_channel_open: bool,
    /// Injected media service_id/channel -> display type.
    pub(crate) injected_media_display: HashMap<u8, DisplayType>,
    /// Injected media service_id/channel -> inject-displays.toml profile id.
    pub(crate) injected_media_profile_ids: HashMap<u8, String>,
    /// Per-channel media state for injected virtual sinks (hidden from HU).
    pub(crate) injected_media_state: HashMap<u8, InjectedMediaState>,
    /// Last observed tap client connection generation by media channel.
    pub(crate) injected_media_connect_gen: HashMap<u8, u64>,
    /// Real (HU-advertised, not injected) video channels -> display type.
    pub(crate) real_video_channels: HashMap<u8, DisplayType>,
    /// Last seen tap client connect generation per real video channel.
    pub(crate) real_video_connect_gen: HashMap<u8, u64>,
    /// Last video focus the real HU reported (HU -> phone VIDEO_FOCUS_NOTIFICATION)
    /// per real video channel.
    pub(crate) real_video_hu_focus: HashMap<u8, VideoFocusMode>,
    /// When the keyframe-request focus toggle last ran per real video channel.
    pub(crate) real_video_last_toggle: HashMap<u8, std::time::Instant>,
    /// Last observed tap-consumer presence by media channel.
    pub(crate) injected_media_had_tap_client: HashMap<u8, bool>,
    /// Internal broadcast receivers kept alive while map_album_art_source=rust_h264.
    /// They make the selected injected display behave like it has a tap client, so
    /// the projected video stream starts without requiring an external mpv/VLC client.
    pub(crate) map_album_art_h264_virtual_taps:
        HashMap<u8, tokio::sync::broadcast::Receiver<Arc<(u64, Vec<u8>)>>>,
    /// VEC service ids injected by aa-proxy-rs into the service discovery response.
    pub(crate) vendor_service_ids: HashSet<u8>,
    /// Active VEC channel ids opened by the mobile device against our injected VEC(s).
    pub(crate) vendor_channel_states: HashMap<u8, VecChannelState>,
    /// Per-VEC-channel topic event bridge state. Each VEC channel has its own
    /// local subscription set, just like each websocket connection does.
    pub(crate) vendor_topic_event_bridges: HashMap<u8, VecTopicEventBridge>,
    /// Channel id -> semantic service kind map used only by pkt_debug filtering.
    pub(crate) debug_channel_kinds: HashMap<u8, PacketDebugServiceKind>,
    /// Passive fragmented-frame reassembly buffers used only by pkt_debug full-frame logging.
    pub(crate) pkt_debug_full_frames: PktDebugFullFrameBuffers,
}

fn service_audio_config(svc: &Service) -> Option<AudioStreamConfig> {
    svc.media_sink_service
        .audio_configs
        .first()
        .map(|acfg| AudioStreamConfig {
            sample_rate: acfg.sampling_rate(),
            channels: acfg.number_of_channels(),
            bits: acfg.number_of_bits(),
        })
}

const MEDIA_TAP_OFFSET_VIDEO_MAIN: u8 = 0;
const MEDIA_TAP_OFFSET_VIDEO_CLUSTER: u8 = 1;
const MEDIA_TAP_OFFSET_AUDIO_GUIDANCE: u8 = 2;
const MEDIA_TAP_OFFSET_AUDIO_SYSTEM: u8 = 3;
const MEDIA_TAP_OFFSET_AUDIO_MEDIA: u8 = 4;
const MEDIA_TAP_OFFSET_AUDIO_TELEPHONY: u8 = 5;
const MEDIA_TAP_OFFSET_AUX_BASE: u8 = 15;

/// How many enabled AUX displays can fit in the static u8 offset range.
const MEDIA_TAP_MAX_AUX_SLOTS: u8 = u8::MAX - MEDIA_TAP_OFFSET_AUX_BASE;

/// Count enabled AUX profiles from inject-displays.toml.
///
/// Fixed core media tap slots are always opened at startup, but AUX slots are
/// opened only for the enabled AUX displays configured at startup. This keeps
/// `aux-1` on base+15, `aux-2` on base+16, ... without pre-opening a noisy
/// placeholder pool when only one AUX is configured.
pub fn static_media_tap_aux_slot_count(config: &AppConfig) -> u8 {
    let file = match read_inject_displays_file_sync(&config.inject_displays_file) {
        Ok(file) => file,
        Err(err) => {
            warn!(
                "<yellow>media tap:</> failed to read inject display config <b>{}</>: {}; no AUX tap ports will be pre-opened",
                config.inject_displays_file.display(),
                err
            );
            return 0;
        }
    };

    if !file.enabled {
        return 0;
    }

    let count = file
        .displays
        .iter()
        .filter(|profile| {
            profile.enabled && profile.display_type == DisplayType::DISPLAY_TYPE_AUXILIARY
        })
        .count();

    if count > MEDIA_TAP_MAX_AUX_SLOTS as usize {
        warn!(
            "<yellow>media tap:</> enabled AUX display count <b>{}</> exceeds static offset capacity <b>{}</>; extra AUX ports will be opened lazily after SDR",
            count,
            MEDIA_TAP_MAX_AUX_SLOTS
        );
    }

    count.min(MEDIA_TAP_MAX_AUX_SLOTS as usize) as u8
}

fn media_tap_static_label_for_offset(offset: u8) -> String {
    match offset {
        MEDIA_TAP_OFFSET_VIDEO_MAIN => "video-main".to_string(),
        MEDIA_TAP_OFFSET_VIDEO_CLUSTER => "video-cluster".to_string(),
        MEDIA_TAP_OFFSET_AUDIO_GUIDANCE => "audio-guidance".to_string(),
        MEDIA_TAP_OFFSET_AUDIO_SYSTEM => "audio-system".to_string(),
        MEDIA_TAP_OFFSET_AUDIO_MEDIA => "audio-media".to_string(),
        MEDIA_TAP_OFFSET_AUDIO_TELEPHONY => "audio-telephony".to_string(),
        offset if offset >= MEDIA_TAP_OFFSET_AUX_BASE => {
            format!("video-aux-{}", offset - MEDIA_TAP_OFFSET_AUX_BASE + 1)
        }
        _ => format!("media-{offset:02}"),
    }
}

fn media_tap_offset_for_audio_type(audio_type: AudioStreamType) -> u8 {
    match audio_type {
        AUDIO_STREAM_GUIDANCE => MEDIA_TAP_OFFSET_AUDIO_GUIDANCE,
        AUDIO_STREAM_SYSTEM_AUDIO => MEDIA_TAP_OFFSET_AUDIO_SYSTEM,
        AUDIO_STREAM_MEDIA => MEDIA_TAP_OFFSET_AUDIO_MEDIA,
        AUDIO_STREAM_TELEPHONY => MEDIA_TAP_OFFSET_AUDIO_TELEPHONY,
    }
}

fn media_tap_offset_for_service(svc: &Service, aux_index: &mut u8) -> Option<u8> {
    if is_video_media_sink(svc) {
        return match svc.media_sink_service.display_type() {
            DisplayType::DISPLAY_TYPE_MAIN => Some(MEDIA_TAP_OFFSET_VIDEO_MAIN),
            DisplayType::DISPLAY_TYPE_CLUSTER => Some(MEDIA_TAP_OFFSET_VIDEO_CLUSTER),
            DisplayType::DISPLAY_TYPE_AUXILIARY => {
                let offset = MEDIA_TAP_OFFSET_AUX_BASE.checked_add(*aux_index)?;
                *aux_index = aux_index.saturating_add(1);
                Some(offset)
            }
        };
    }

    if is_audio_media_sink(svc) {
        return Some(media_tap_offset_for_audio_type(
            svc.media_sink_service.audio_type(),
        ));
    }

    None
}

/// Open the fixed media tap TCP listener set as soon as aa-proxy-rs starts.
/// The ports stay stable even if the corresponding SDR sink is missing; those
/// listeners simply have no output until a matching sink/channel is registered.
pub async fn ensure_static_media_tap_listeners(
    media_sinks: SharedMediaSinks,
    base_port: Option<u16>,
    wait_for_live_idr: bool,
    aux_slots: u8,
) {
    let Some(base_port) = base_port else {
        return;
    };

    let mut offsets = vec![
        MEDIA_TAP_OFFSET_VIDEO_MAIN,
        MEDIA_TAP_OFFSET_VIDEO_CLUSTER,
        MEDIA_TAP_OFFSET_AUDIO_GUIDANCE,
        MEDIA_TAP_OFFSET_AUDIO_SYSTEM,
        MEDIA_TAP_OFFSET_AUDIO_MEDIA,
        MEDIA_TAP_OFFSET_AUDIO_TELEPHONY,
    ];

    for aux_index in 0..aux_slots {
        offsets.push(MEDIA_TAP_OFFSET_AUX_BASE + aux_index);
    }

    let mut sinks = media_sinks.lock().await;
    for offset in offsets {
        if sinks.contains_key(&offset) {
            continue;
        }

        let Some(port) = base_port.checked_add(offset as u16) else {
            warn!(
                "<yellow>media tap:</> cannot pre-open static media offset <b>{}</>; base port <b>{}</> would overflow",
                offset,
                base_port
            );
            continue;
        };

        let label = media_tap_static_label_for_offset(offset);
        let sink = MediaSink::new(128);
        tokio::spawn(media_tcp_server(
            port,
            label,
            sink.clone(),
            wait_for_live_idr,
        ));
        sinks.insert(offset, sink);
    }
}

fn is_video_media_sink(svc: &Service) -> bool {
    !svc.media_sink_service.video_configs.is_empty()
}

fn is_audio_media_sink(svc: &Service) -> bool {
    !svc.media_sink_service.audio_configs.is_empty() || svc.media_sink_service.audio_type.is_some()
}

async fn get_or_create_media_sink_for_offset(
    ctx: &mut ModifyContext,
    offset: u8,
    label: String,
) -> Option<MediaSink> {
    let Some(base_port) = ctx.media_dump_base_port else {
        return None;
    };

    let mut media_sinks = ctx.media_sinks.lock().await;
    if let Some(sink) = media_sinks.get(&offset).cloned() {
        // This registry persists across reconnects by design (it's created
        // once in io_loop, before the reconnect loop), so the same sink --
        // and its seen_first_idr flag -- would otherwise carry over from a
        // previous session. This function is only called once per offset
        // per SDR processing event (i.e. once per connection), so resetting
        // here correctly means "once per new session", not "every lookup".
        info!(
            "media tap: reusing sink for offset {} ({}); reset seen_first_idr for new session",
            offset, label
        );
        sink.reset_for_new_session();
        return Some(sink);
    }

    let Some(port) = base_port.checked_add(offset as u16) else {
        warn!(
            "<yellow>media tap:</> cannot expose media offset <b>{}</>; base port <b>{}</> would overflow",
            offset,
            base_port
        );
        return None;
    };

    info!(
        "media tap: creating new sink for offset {} ({}); seen_first_idr starts false",
        offset, label
    );
    let sink = MediaSink::new(128);
    tokio::spawn(media_tcp_server(
        port,
        label,
        sink.clone(),
        ctx.media_wait_for_live_idr,
    ));
    media_sinks.insert(offset, sink.clone());
    Some(sink)
}

async fn register_media_channel_sink(ctx: &mut ModifyContext, channel: u8, sink: MediaSink) {
    ctx.media_channels.insert(channel, sink.clone());
    let mut shared_media_channels = ctx.shared_media_channels.lock().await;
    shared_media_channels.insert(channel, sink);
}

async fn media_sink_for_channel(ctx: &mut ModifyContext, channel: u8) -> Option<MediaSink> {
    if let Some(sink) = ctx.media_channels.get(&channel).cloned() {
        return Some(sink);
    }

    let sink = {
        let shared_media_channels = ctx.shared_media_channels.lock().await;
        shared_media_channels.get(&channel).cloned()
    };

    if let Some(sink) = sink.clone() {
        ctx.media_channels.insert(channel, sink.clone());
    }

    sink
}

async fn populate_media_tap_channels_by_order(
    proxy_type: ProxyType,
    ctx: &mut ModifyContext,
    msg: &ServiceDiscoveryResponse,
) {
    let Some(base_port) = ctx.media_dump_base_port else {
        *ctx.media_tap_endpoints.write().await = Vec::new();
        return;
    };

    // Rebuild the channel map from the latest rewritten SDR, but keep TCP tap ports
    // statically allocated. This preserves the long-standing expectation that a
    // given sink type always lives at the same base-port offset:
    //   +0  video-main
    //   +1  video-cluster
    //   +2  audio-guidance
    //   +3  audio-system
    //   +4  audio-media
    //   +5  audio-telephony
    //   +15 video-aux-1, +16 video-aux-2, ...
    // Missing sinks simply have no registered channel/output; their listeners stay open.
    ctx.media_channels.clear();
    ctx.real_video_channels.clear();
    ctx.real_video_connect_gen.clear();
    ctx.real_video_hu_focus.clear();
    ctx.real_video_last_toggle.clear();
    {
        let mut shared_media_channels = ctx.shared_media_channels.lock().await;
        shared_media_channels.clear();
    }

    let mut tap_endpoints = Vec::new();
    let mut aux_index: u8 = 0;
    let mut used_offsets: HashSet<u8> = HashSet::new();

    for svc in msg
        .services
        .iter()
        .filter(|svc| is_video_media_sink(svc) || is_audio_media_sink(svc))
    {
        let Some(offset) = media_tap_offset_for_service(svc, &mut aux_index) else {
            warn!(
                "{} <yellow>media tap:</> unsupported media sink channel <b>{:#04x}</>; not exposed",
                get_name(proxy_type),
                svc.id() as u8
            );
            continue;
        };

        if !used_offsets.insert(offset) {
            warn!(
                "{} <yellow>media tap:</> duplicate media sink for static offset <b>{}</>; channel <b>{:#04x}</> is not exposed",
                get_name(proxy_type),
                offset,
                svc.id() as u8
            );
            continue;
        }

        let ch = svc.id() as u8;
        let has_video = is_video_media_sink(svc);
        let label = media_tap_static_label_for_offset(offset);
        let local_port = match base_port.checked_add(offset as u16) {
            Some(port) => port,
            None => {
                warn!(
                    "{} <yellow>media tap:</> local port overflow for offset <b>{}</>; skipping channel <b>{:#04x}</>",
                    get_name(proxy_type),
                    offset,
                    ch
                );
                continue;
            }
        };
        let reverse_port = match COMP_APP_TCP_PORT_MEDIA_BASE.checked_add(offset as u16) {
            Some(port) => port,
            None => {
                warn!(
                    "{} <yellow>media tap:</> reverse port overflow for offset <b>{}</>; skipping channel <b>{:#04x}</>",
                    get_name(proxy_type),
                    offset,
                    ch
                );
                continue;
            }
        };
        let Some(sink) = get_or_create_media_sink_for_offset(ctx, offset, label.clone()).await
        else {
            continue;
        };

        if has_video {
            sink.set_video_stream_info(
                svc.media_sink_service.available_type(),
                svc.media_sink_service.display_type(),
            )
            .await;
            register_media_channel_sink(ctx, ch, sink).await;
            if !ctx.injected_media_display.contains_key(&ch) {
                ctx.real_video_channels
                    .insert(ch, svc.media_sink_service.display_type());
            }
            debug!(
                "{} media_channels.insert: ch={:#04x} offset={} media_order=static_slot",
                get_name(proxy_type),
                ch,
                offset
            );
            info!(
                "{} <blue>media tap:</> video channel <b>{:#04x}</> → static port offset <b>{}</> ({:?}, {:?}, display_id={})",
                get_name(proxy_type),
                ch,
                offset,
                svc.media_sink_service.available_type(),
                svc.media_sink_service.display_type(),
                svc.media_sink_service.display_id()
            );

            if let Some(inject_display_id) = ctx.injected_media_profile_ids.get(&ch).cloned() {
                let display_type = svc.media_sink_service.display_type();
                if matches!(
                    display_type,
                    DisplayType::DISPLAY_TYPE_CLUSTER | DisplayType::DISPLAY_TYPE_AUXILIARY
                ) {
                    tap_endpoints.push(MediaTapEndpointInfo {
                        endpoint_id: format!("display:{}", inject_display_id),
                        inject_display_id: Some(inject_display_id),
                        label: label.clone(),
                        kind: "video".to_string(),
                        display_type: Some(format!("{:?}", display_type)),
                        audio_stream_type: None,
                        port: reverse_port,
                        local_port,
                        offset,
                    });
                }
            }
        } else {
            let audio_config = service_audio_config(svc);
            sink.set_audio_stream_info(
                svc.media_sink_service.available_type(),
                svc.media_sink_service.audio_type(),
                audio_config,
            )
            .await;
            register_media_channel_sink(ctx, ch, sink).await;
            debug!(
                "{} media_channels.insert: ch={:#04x} offset={} media_order=static_slot",
                get_name(proxy_type),
                ch,
                offset
            );
            let audio_stream_type = format!("{:?}", svc.media_sink_service.audio_type());
            tap_endpoints.push(MediaTapEndpointInfo {
                endpoint_id: format!("audio:{}", label),
                inject_display_id: None,
                label: label.clone(),
                kind: "audio".to_string(),
                display_type: None,
                audio_stream_type: Some(audio_stream_type),
                port: reverse_port,
                local_port,
                offset,
            });

            if let Some(acfg) = audio_config {
                info!(
                    "{} <blue>media tap:</> audio channel <b>{:#04x}</> → static port offset <b>{}</> ({:?}, {:?}, {}Hz, {}ch, {}bit)",
                    get_name(proxy_type),
                    ch,
                    offset,
                    svc.media_sink_service.available_type(),
                    svc.media_sink_service.audio_type(),
                    acfg.sample_rate,
                    acfg.channels,
                    acfg.bits
                );
            } else {
                info!(
                    "{} <blue>media tap:</> audio channel <b>{:#04x}</> → static port offset <b>{}</> ({:?}, {:?})",
                    get_name(proxy_type),
                    ch,
                    offset,
                    svc.media_sink_service.available_type(),
                    svc.media_sink_service.audio_type()
                );
            }
        }
    }

    *ctx.media_tap_endpoints.write().await = tap_endpoints;
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct OdometerData {
    /// Odometer reading in kilometers
    pub odometer_km: f32,
    /// Trip odometer in kilometers (optional)
    pub trip_km: Option<f32>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TirePressureData {
    /// Tire pressure in kPa, in order: front-left, front-right, rear-left, rear-right
    pub pressures_kpa: Vec<f32>,
}

#[derive(PartialEq, Copy, Clone, Debug)]
pub enum ProxyType {
    HeadUnit,
    MobileDevice,
}

/// Action returned by [`pkt_modify_hook`] and [`handle_hu_input`].
///
/// The main loop uses this to decide what to do with the packet after
/// the hook has run.
#[derive(Debug, PartialEq)]
pub enum PacketAction {
    /// Forward the packet to the other side in the normal way.
    Forward,
    /// Drop the packet entirely — do not transmit it anywhere.
    Drop,
    /// Send the packet back toward the originating side (crafted reply).
    SendBack,
    /// Replace the current packet with a complete list of packets.
    /// Used by buffered rewriters that must drop original fragments and emit a
    /// re-fragmented message after the final original fragment arrives.
    Replace(Vec<Packet>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketFlow {
    /// Packet observed on endpoint reader path (device -> proxy).
    FromEndpoint,
    /// Packet observed on forwarding path (proxy -> endpoint).
    ToEndpoint,
}

fn is_complete_frame_boundary(flags: u8) -> bool {
    let frame_type = flags & FRAME_TYPE_MASK;
    frame_type == (FRAME_TYPE_FIRST | FRAME_TYPE_LAST) || frame_type == FRAME_TYPE_LAST
}

fn should_emit_pending_map_album_art_metadata(
    proxy_type: ProxyType,
    pkt: &Packet,
    cfg: &AppConfig,
) -> bool {
    proxy_type == ProxyType::MobileDevice
        && cfg.map_album_art_enabled
        && is_complete_frame_boundary(pkt.flags)
}

const SSL_PACKET_TRACE_ENABLED: bool = false;
const SSL_PACKET_TRACE_RING_CAP: usize = 96;
const SSL_PACKET_TRACE_PREFIX_BYTES: usize = 10;
const SSL_PACKET_TRACE_MEDIA_THROTTLE_MS: u128 = 750;

fn ssl_trace_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn ssl_trace_frame_name(flags: u8) -> &'static str {
    match flags & FRAME_TYPE_MASK {
        0 => "middle",
        FRAME_TYPE_FIRST => "first",
        FRAME_TYPE_LAST => "last",
        FRAME_TYPE_MASK => "single",
        _ => "unknown",
    }
}

fn ssl_trace_first_hex(payload: &[u8]) -> String {
    let mut out = payload
        .iter()
        .take(SSL_PACKET_TRACE_PREFIX_BYTES)
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ");
    if payload.len() > SSL_PACKET_TRACE_PREFIX_BYTES {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("..");
    }
    out
}

fn ssl_trace_tls_hint(payload: &[u8]) -> Option<String> {
    if payload.len() >= 5 && matches!(payload[0], 0x14 | 0x15 | 0x16 | 0x17) && payload[1] == 0x03 {
        let record_len = u16::from_be_bytes([payload[3], payload[4]]);
        Some(format!(
            "tls(type=0x{:02X},ver={:02X}{:02X},record_len={})",
            payload[0], payload[1], payload[2], record_len
        ))
    } else {
        None
    }
}

fn ssl_trace_service_kind(
    pkt: &Packet,
    debug_channel_kinds: Option<&HashMap<u8, PacketDebugServiceKind>>,
) -> PacketDebugServiceKind {
    if pkt.channel == 0 {
        return PacketDebugServiceKind::Control;
    }

    debug_channel_kinds
        .and_then(|kinds| kinds.get(&pkt.channel).copied())
        .unwrap_or(PacketDebugServiceKind::Unknown)
}

fn ssl_trace_control_msg_name(id: u16) -> &'static str {
    match id {
        0x0001 => "VERSION_REQUEST",
        0x0002 => "VERSION_RESPONSE",
        0x0003 => "ENCAPSULATED_SSL",
        0x0004 => "AUTH_COMPLETE",
        0x0005 => "SERVICE_DISCOVERY_REQUEST",
        0x0006 => "SERVICE_DISCOVERY_RESPONSE",
        0x0007 => "CHANNEL_OPEN_REQUEST",
        0x0008 => "CHANNEL_OPEN_RESPONSE",
        0x0009 => "CHANNEL_CLOSE_NOTIFICATION",
        0x000B => "PING_REQUEST",
        0x000C => "PING_RESPONSE",
        0x000D => "NAV_FOCUS_REQUEST",
        0x000E => "NAV_FOCUS_NOTIFICATION",
        0x000F => "BYEBYE_REQUEST",
        0x0010 => "BYEBYE_RESPONSE",
        0x0011 => "VOICE_SESSION_NOTIFICATION",
        0x0012 => "AUDIO_FOCUS_REQUEST",
        0x0013 => "AUDIO_FOCUS_NOTIFICATION",
        0x0014 => "CAR_CONNECTED_DEVICES_REQUEST",
        0x0015 => "CAR_CONNECTED_DEVICES_RESPONSE",
        0x0016 => "USER_SWITCH_REQUEST",
        0x0017 => "BATTERY_STATUS_NOTIFICATION",
        0x0018 => "CALL_AVAILABILITY_STATUS",
        0x0019 => "USER_SWITCH_RESPONSE",
        0x001A => "SERVICE_DISCOVERY_UPDATE",
        0x00FF => "UNEXPECTED_MESSAGE",
        0xFFFF => "FRAMING_ERROR",
        _ => "unknown_control",
    }
}

fn ssl_trace_sensor_msg_name(id: u16) -> &'static str {
    match id {
        0x8001 => "SENSOR_REQUEST",
        0x8002 => "SENSOR_RESPONSE",
        0x8003 => "SENSOR_BATCH",
        0x8004 => "SENSOR_ERROR",
        _ => "unknown_sensor",
    }
}

fn ssl_trace_media_msg_name(id: u16) -> &'static str {
    match id {
        0x0000 => "MEDIA_DATA",
        0x0001 => "MEDIA_CODEC_CONFIG",
        0x8000 => "MEDIA_SETUP",
        0x8001 => "MEDIA_START",
        0x8002 => "MEDIA_STOP",
        0x8003 => "MEDIA_CONFIG",
        0x8004 => "MEDIA_ACK",
        0x8005 => "MEDIA_MICROPHONE_REQUEST",
        0x8006 => "MEDIA_MICROPHONE_RESPONSE",
        0x8007 => "VIDEO_FOCUS_REQUEST",
        0x8008 => "VIDEO_FOCUS_NOTIFICATION",
        0x8009 => "UPDATE_UI_CONFIG_REQUEST",
        0x800A => "UPDATE_UI_CONFIG_REPLY",
        0x800B => "AUDIO_UNDERFLOW_NOTIFICATION",
        0x800C => "ACTION_TAKEN_NOTIFICATION",
        0x800D => "INTEGRATED_OVERLAY_PARAMETERS_NOTIFICATION",
        0x800E => "INTEGRATED_OVERLAY_START_NOTIFICATION",
        0x800F => "INTEGRATED_OVERLAY_STOP_NOTIFICATION",
        0x8010 => "INTEGRATED_OVERLAY_SESSION_DATA_UPDATE",
        0x8011 => "UPDATE_HU_UI_CONFIG_REQUEST",
        0x8012 => "UPDATE_HU_UI_CONFIG_RESPONSE",
        0x8013 => "MEDIA_STATS",
        0x8014 => "MEDIA_OPTIONS",
        0x8015 => "CRITICAL_UI_NOTIFICATION",
        _ => "unknown_media",
    }
}

fn ssl_trace_navigation_msg_name(id: u16) -> &'static str {
    match id {
        0x8001 => "INSTRUMENT_CLUSTER_START",
        0x8002 => "INSTRUMENT_CLUSTER_STOP",
        0x8003 => "INSTRUMENT_CLUSTER_NAVIGATION_STATUS",
        0x8004 => "INSTRUMENT_CLUSTER_NAVIGATION_TURN_EVENT",
        0x8005 => "INSTRUMENT_CLUSTER_NAVIGATION_DISTANCE_EVENT",
        0x8006 => "INSTRUMENT_CLUSTER_NAVIGATION_STATE",
        0x8007 => "INSTRUMENT_CLUSTER_NAVIGATION_CURRENT_POSITION",
        0x8008 => "VEHICLE_ENERGY_FORECAST",
        _ => "unknown_navigation",
    }
}

fn ssl_trace_playback_msg_name(id: u16) -> &'static str {
    match id {
        0x8001 => "MEDIA_PLAYBACK_STATUS",
        0x8002 => "MEDIA_PLAYBACK_INPUT",
        0x8003 => "MEDIA_PLAYBACK_METADATA",
        _ => "unknown_media_playback",
    }
}

fn ssl_trace_msg_name_for_kind(kind: PacketDebugServiceKind, id: u16) -> &'static str {
    match kind {
        PacketDebugServiceKind::Control => ssl_trace_control_msg_name(id),
        PacketDebugServiceKind::SensorSource => ssl_trace_sensor_msg_name(id),
        PacketDebugServiceKind::MediaSink | PacketDebugServiceKind::MediaSource => {
            ssl_trace_media_msg_name(id)
        }
        PacketDebugServiceKind::NavigationStatus => ssl_trace_navigation_msg_name(id),
        PacketDebugServiceKind::MediaPlaybackStatus => ssl_trace_playback_msg_name(id),
        _ => "unknown",
    }
}

fn ssl_trace_msg_hint(
    pkt: &Packet,
    debug_channel_kinds: Option<&HashMap<u8, PacketDebugServiceKind>>,
) -> String {
    if let Some(tls) = ssl_trace_tls_hint(&pkt.payload) {
        return tls;
    }

    let frame_type = pkt.flags & FRAME_TYPE_MASK;
    let can_have_msg_id = frame_type == FRAME_TYPE_FIRST
        || frame_type == FRAME_TYPE_MASK
        || pkt.channel == 0
        || (pkt.flags & _CONTROL) == _CONTROL;

    if can_have_msg_id && pkt.payload.len() >= 2 {
        let id = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]);
        let kind = ssl_trace_service_kind(pkt, debug_channel_kinds);
        let name = ssl_trace_msg_name_for_kind(kind, id);
        format!("msg=0x{:04X}/{} kind={}", id, name, kind.as_str())
    } else if frame_type == 0 || frame_type == FRAME_TYPE_LAST {
        "fragment_payload".to_string()
    } else {
        "msg=n/a".to_string()
    }
}
fn ssl_trace_should_live_log(
    stage: &str,
    pkt: &Packet,
    line: &str,
    media_throttle: &mut HashMap<String, u128>,
) -> bool {
    if stage.contains("error") || pkt.channel == 0 || (pkt.flags & _CONTROL) == _CONTROL {
        return true;
    }
    if pkt.payload.len() <= 160 {
        return true;
    }
    if line.contains("0x8008")
        || line.contains("0x8014")
        || line.contains("0x8015")
        || line.contains("0x8004")
    {
        return true;
    }

    let frame_type = pkt.flags & FRAME_TYPE_MASK;
    let is_boundary = frame_type == FRAME_TYPE_FIRST
        || frame_type == FRAME_TYPE_LAST
        || frame_type == FRAME_TYPE_MASK;
    if is_boundary && pkt.payload.len() >= 1024 {
        let now = ssl_trace_now_ms();
        let key = format!("{}:{}:{}", stage, pkt.channel, frame_type);
        let last = media_throttle.get(&key).copied().unwrap_or(0);
        if now.saturating_sub(last) >= SSL_PACKET_TRACE_MEDIA_THROTTLE_MS {
            media_throttle.insert(key, now);
            return true;
        }
    }

    false
}

fn ssl_trace_record_packet(
    proxy_type: ProxyType,
    stage: &str,
    pkt: &Packet,
    debug_channel_kinds: Option<&HashMap<u8, PacketDebugServiceKind>>,
    seq: &mut u64,
    ring: &mut VecDeque<String>,
    media_throttle: &mut HashMap<String, u128>,
    force_live: bool,
) {
    if !SSL_PACKET_TRACE_ENABLED {
        return;
    }

    *seq = seq.saturating_add(1);
    let line = format!(
        "ssl_pkt #{} {} stage={} ch={:#04x} flags={:#04x} frame={} enc={} len={} final_len={:?} {} first=[{}]",
        *seq,
        get_name(proxy_type),
        stage,
        pkt.channel,
        pkt.flags,
        ssl_trace_frame_name(pkt.flags),
        (pkt.flags & ENCRYPTED) == ENCRYPTED,
        pkt.payload.len(),
        pkt.final_length,
        ssl_trace_msg_hint(pkt, debug_channel_kinds),
        ssl_trace_first_hex(&pkt.payload)
    );

    ring.push_back(line.clone());
    while ring.len() > SSL_PACKET_TRACE_RING_CAP {
        ring.pop_front();
    }

    if force_live || ssl_trace_should_live_log(stage, pkt, &line, media_throttle) {
        info!("{}", line);
    }
}

fn ssl_trace_dump_ring(proxy_type: ProxyType, reason: &str, ring: &VecDeque<String>) {
    if !SSL_PACKET_TRACE_ENABLED {
        return;
    }
    error!(
        "{} ssl_pkt ring dump reason={} count={}",
        get_name(proxy_type),
        reason,
        ring.len()
    );
    for line in ring.iter() {
        error!("{}", line);
    }
}

fn find_media_playback_channel_from_sdr(msg: &ServiceDiscoveryResponse) -> Option<u8> {
    msg.services.iter().find_map(|svc| {
        if svc.media_playback_service.is_some() {
            u8::try_from(svc.id()).ok()
        } else {
            None
        }
    })
}

fn update_map_album_art_media_playback_channel_from_sdr(
    proxy_type: ProxyType,
    ctx: &mut ModifyContext,
    msg: &ServiceDiscoveryResponse,
) {
    let channel = find_media_playback_channel_from_sdr(msg);
    if channel != ctx.map_album_art_injector.media_playback_channel() {
        info!(
            "{} map album art: SDR MediaPlaybackStatusService channel/service_id resolved as {:?}",
            get_name(proxy_type),
            channel
        );
    }
    ctx.map_album_art_injector
        .set_media_playback_channel(channel);
}

// SslMemBuf and AaConnection are defined in ssl_rustls.rs

#[derive(Clone, Debug, PartialEq)]
pub struct Packet {
    pub channel: u8,
    pub flags: u8,
    pub final_length: Option<u32>,
    pub payload: Vec<u8>,
}

impl Packet {
    /// payload encryption if needed
    async fn encrypt_payload(
        &mut self,
        mem_buf: &mut SslMemBuf,
        conn: &mut AaConnection,
    ) -> Result<()> {
        if (self.flags & ENCRYPTED) == ENCRYPTED {
            conn.encrypt(&self.payload, mem_buf)
                .map_err(|e| format!("SSL encrypt: {e}"))?;
            self.payload = mem_buf.drain_outgoing();
        }
        Ok(())
    }

    /// payload decryption if needed
    async fn decrypt_payload(
        &mut self,
        mem_buf: &mut SslMemBuf,
        conn: &mut AaConnection,
    ) -> Result<()> {
        if (self.flags & ENCRYPTED) == ENCRYPTED {
            self.payload = conn
                .decrypt(&self.payload, mem_buf)
                .map_err(|e| format!("SSL decrypt: {e}"))?;
        }
        Ok(())
    }

    /// composes a final frame and transmits it to endpoint device (HU/MD)
    async fn transmit<D: IoDeviceTrait>(
        &self,
        device: &mut D,
    ) -> std::result::Result<usize, std::io::Error> {
        let len = self.payload.len() as u16;
        let mut frame: Vec<u8> = vec![];
        frame.push(self.channel);
        frame.push(self.flags);
        frame.push((len >> 8) as u8);
        frame.push((len & 0xff) as u8);
        if let Some(final_len) = self.final_length {
            // adding additional 4-bytes of final_len header
            frame.push((final_len >> 24) as u8);
            frame.push((final_len >> 16) as u8);
            frame.push((final_len >> 8) as u8);
            frame.push((final_len & 0xff) as u8);
        }
        frame.append(&mut self.payload.clone());
        device.write_data(&frame).await
    }

    /// decapsulates SSL payload and feeds it into rustls
    async fn ssl_decapsulate_write(&self, mem_buf: &mut SslMemBuf) -> Result<()> {
        let message_type = u16::from_be_bytes(self.payload[0..=1].try_into()?);
        if message_type == ControlMessageType::MESSAGE_ENCAPSULATED_SSL as u16 {
            mem_buf.feed_incoming(&self.payload[2..]);
        }
        Ok(())
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "packet dump:\n")?;
        write!(f, " channel: {:02X}\n", self.channel)?;
        write!(f, " flags: {:02X}\n", self.flags)?;
        write!(f, " final length: {:04X?}\n", self.final_length)?;
        write!(f, " payload: {:02X?}\n", self.payload.clone().into_iter())?;

        Ok(())
    }
}

fn choose_bt_sco_microphone_source(
    msg: &ServiceDiscoveryResponse,
) -> Option<(u8, AudioStreamConfig, i32)> {
    let mut best: Option<(i32, u8, AudioStreamConfig)> = None;

    for svc in msg.services.iter() {
        let source = &svc.media_source_service;
        if source.audio_config.is_none() {
            continue;
        }
        if source.available_type() != MediaCodecType::MEDIA_CODEC_AUDIO_PCM {
            continue;
        }

        let acfg = source.audio_config.as_ref().unwrap();
        let cfg = AudioStreamConfig {
            sample_rate: acfg.sampling_rate(),
            channels: acfg.number_of_channels(),
            bits: acfg.number_of_bits(),
        };

        let format_score = if cfg.sample_rate == 16_000 && cfg.channels == 1 && cfg.bits == 16 {
            0
        } else if cfg.sample_rate == 8_000 && cfg.channels == 1 && cfg.bits == 16 {
            10
        } else {
            (cfg.sample_rate as i32 - 16_000).abs() / 1000
                + (cfg.channels as i32 - 1).abs() * 20
                + (cfg.bits as i32 - 16).abs() * 10
                + 50
        };

        let call_score = if source.available_while_in_call() {
            0
        } else {
            5
        };
        let score = format_score + call_score;

        if best
            .as_ref()
            .map(|(best_score, _, _)| score < *best_score)
            .unwrap_or(true)
        {
            best = Some((score, svc.id() as u8, cfg));
        }
    }

    best.map(|(score, channel, cfg)| (channel, cfg, score))
}

#[cfg(feature = "wasm-scripting")]
fn wasm_decision_to_packet_action(
    decision: Decision,
    has_replacement: bool,
) -> Option<PacketAction> {
    match decision {
        Decision::Forward => None,
        Decision::Drop if has_replacement => Some(PacketAction::SendBack),
        Decision::Drop => Some(PacketAction::Drop),
    }
}

#[cfg(not(feature = "wasm-scripting"))]
async fn run_wasm_hooks(
    _proxy_type: ProxyType,
    _flow: PacketFlow,
    _pkt: &mut Packet,
    _ctx: &mut ModifyContext,
    _cfg: &AppConfig,
    _script_registry: Option<&ScriptRegistry>,
) -> Result<Option<PacketAction>> {
    Ok(None)
}

#[cfg(feature = "wasm-scripting")]
async fn run_wasm_hooks(
    proxy_type: ProxyType,
    flow: PacketFlow,
    pkt: &mut Packet,
    ctx: &mut ModifyContext,
    cfg: &AppConfig,
    script_registry: Option<&ScriptRegistry>,
) -> Result<Option<PacketAction>> {
    let Some(registry) = script_registry else {
        return Ok(None);
    };

    let loaded: Vec<LoadedScript> = registry.list_scripts();
    if loaded.is_empty() {
        return Ok(None);
    }

    // Learn from complete original SDR before any guest changes. Opt-in for all hooks.
    let id = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]);
    if pkt.channel == 0 {
        if (pkt.flags & 3) != 3 || matches!(id, 1 | 2 | 5 | 15 | 16 | 26) {
            ctx.wasm_video_channels.clear();
        }
        if id == 6 && (pkt.flags & 3) == 3 {
            ctx.wasm_video_channels.clear();
            if pkt.payload.len() <= 65536 {
                if let Ok(sdr) = ServiceDiscoveryResponse::parse_from_bytes(&pkt.payload[2..]) {
                    for svc in &sdr.services {
                        if is_video_media_sink(svc)
                            && svc.media_sink_service.audio_configs.is_empty()
                        {
                            if let Ok(ch) = u8::try_from(svc.id()) {
                                if ch != 0 {
                                    ctx.wasm_video_channels.insert(ch);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    for script in loaded {
        // Skip only complete video data messages; preserve discovery, setup and control traffic.
        if script.engine.runtime_quarantined()
            || (cfg.wasm_script_skip_video_packets
                && ctx.wasm_video_channels.contains(&pkt.channel)
                && (pkt.flags & 3) == 3
                && matches!(id, 0 | 1))
        {
            script.engine.runtime_filtered();
            continue;
        }
        let wasm_ctx = to_wasm_modify_context(ctx);
        let wasm_pkt = to_wasm_packet(
            match proxy_type {
                ProxyType::HeadUnit => ScriptProxyType::HeadUnit,
                ProxyType::MobileDevice => ScriptProxyType::MobileDevice,
            },
            pkt,
        )?;
        let wasm_cfg = to_wasm_cfg(cfg);

        match script
            .engine
            .modify_packet(
                wasm_ctx,
                wasm_pkt,
                wasm_cfg,
                proxy_type == ProxyType::HeadUnit && flow == PacketFlow::FromEndpoint,
                cfg,
            )
            .await
        {
            Ok((decision, effects)) => {
                let mutates = effects.replacement.is_some()
                    || !effects.packets.is_empty()
                    || matches!(decision, Decision::Drop);
                let valid = match cfg.wasm_script_packet_effect_policy.as_str() {
                    "legacy" => true,
                    "same-size" => {
                        effects.packets.is_empty()
                            && !matches!(decision, Decision::Drop)
                            && effects.replacement.as_ref().map_or(true, |r| {
                                r.channel == pkt.channel
                                    && r.packet_flags == pkt.flags
                                    && r.final_length == pkt.final_length
                                    && r.message_id
                                        == pkt
                                            .payload
                                            .get(..2)
                                            .map(|b| u16::from_be_bytes([b[0], b[1]]))
                                            .unwrap_or(0)
                                    && r.payload.len() == pkt.payload.len()
                                    && r.payload.get(..2) == pkt.payload.get(..2)
                            })
                    }
                    // Unknown policy fails safe as observe-only.
                    _ => !mutates,
                };
                if !valid {
                    script.engine.runtime_failure(
                        cfg.wasm_script_quarantine_on_error,
                        "packet effects rejected by host policy",
                    );
                    continue;
                }
                let has_replacement = effects.replacement.is_some();
                if let Some(replacement) = effects.replacement {
                    apply_wasm_packet(pkt, replacement);
                }

                for out in effects.packets {
                    if let Some(tx) = ctx.hu_tx.clone() {
                        tx.send(from_wasm_packet(out)).await?;
                    }
                }

                if let Some(action) = wasm_decision_to_packet_action(decision, has_replacement) {
                    match action {
                        PacketAction::SendBack => {
                            log::debug!(
                                "wasm script {} handled packet (send-back)",
                                script.path.display()
                            );
                        }
                        PacketAction::Drop => {
                            log::debug!("wasm script {} dropped packet", script.path.display());
                        }
                        PacketAction::Forward | PacketAction::Replace(_) => {}
                    }
                    return Ok(Some(action));
                }
            }
            Err(err) => {
                log::warn!(
                    "wasm script runtime error [{}], forwarding original packet: {err:#}",
                    script.path.display()
                );
            }
        }
    }

    Ok(None)
}

// Local source packets have no phone sender. Accept only a same-size PCM
// replacement, preserve routing/PTS and ignore guest send/drop effects.
#[cfg(feature = "wasm-scripting")]
async fn local_audio_source_hooks(
    pkt: &mut Packet,
    ctx: &mut ModifyContext,
    cfg: &AppConfig,
    registry: Option<&ScriptRegistry>,
    allow_pcm_replace: bool,
) {
    let Some(registry) = registry else {
        return;
    };
    for script in registry.list_scripts() {
        if script.engine.runtime_quarantined() {
            continue;
        }
        let Ok(wasm_pkt) = to_wasm_packet(ScriptProxyType::HeadUnit, pkt) else {
            continue;
        };
        let Ok((decision, effects)) = script
            .engine
            .modify_packet(
                to_wasm_modify_context(ctx),
                wasm_pkt,
                to_wasm_cfg(cfg),
                false,
                cfg,
            )
            .await
        else {
            continue;
        };
        if !allow_pcm_replace
            || !matches!(
                cfg.wasm_script_packet_effect_policy.as_str(),
                "legacy" | "same-size"
            )
            || !matches!(decision, Decision::Forward)
            || !effects.packets.is_empty()
        {
            continue;
        }
        if let Some(r) = effects.replacement {
            if r.channel == pkt.channel
                && r.packet_flags == pkt.flags
                && r.final_length == pkt.final_length
                && r.message_id == 0
                && r.payload.len() == pkt.payload.len()
                && r.payload.get(..10) == pkt.payload.get(..10)
            {
                apply_wasm_packet(pkt, r);
            }
        }
    }
}

fn choose_bt_sco_media_bridge_sink(
    msg: &ServiceDiscoveryResponse,
    preferred_audio_type: BtScoMediaBridgeAudioType,
) -> Option<(u8, AudioStreamConfig, AudioStreamType, i32)> {
    let mut best: Option<(i32, u8, AudioStreamConfig, AudioStreamType)> = None;

    for svc in msg.services.iter() {
        let sink = &svc.media_sink_service;
        if sink.audio_configs.is_empty() {
            continue;
        }
        if sink.available_type() != MediaCodecType::MEDIA_CODEC_AUDIO_PCM {
            continue;
        }

        let audio_type = sink.audio_type();
        let audio_type_score = match preferred_audio_type {
            // Call-audio mode: try GUIDANCE first because several HUs mute MEDIA
            // while a phone call/microphone session is active.
            BtScoMediaBridgeAudioType::Guidance => match audio_type {
                AUDIO_STREAM_GUIDANCE => 0,
                AUDIO_STREAM_MEDIA => 40,
                AUDIO_STREAM_SYSTEM_AUDIO => 80,
                _ => 120,
            },
            // Auto is the legacy behaviour: prefer normal media first.
            BtScoMediaBridgeAudioType::Media | BtScoMediaBridgeAudioType::Auto => {
                match audio_type {
                    AUDIO_STREAM_MEDIA => 0,
                    AUDIO_STREAM_GUIDANCE => 40,
                    AUDIO_STREAM_SYSTEM_AUDIO => 80,
                    _ => 120,
                }
            }
        };

        for acfg in sink.audio_configs.iter() {
            let cfg = AudioStreamConfig {
                sample_rate: acfg.sampling_rate(),
                channels: acfg.number_of_channels(),
                bits: acfg.number_of_bits(),
            };

            let ideal_channels = match audio_type {
                AUDIO_STREAM_GUIDANCE => 1,
                _ => 2,
            };

            let format_score =
                if cfg.sample_rate == 48_000 && cfg.channels == ideal_channels && cfg.bits == 16 {
                    0
                } else {
                    (cfg.sample_rate as i32 - 48_000).abs() / 1000
                        + (cfg.channels as i32 - ideal_channels as i32).abs() * 20
                        + (cfg.bits as i32 - 16).abs() * 5
                };

            let score = audio_type_score + format_score;
            match best {
                Some((best_score, _, _, _)) if best_score <= score => {}
                _ => best = Some((score, svc.id() as u8, cfg, audio_type)),
            }
        }
    }

    best.map(|(score, channel, cfg, audio_type)| (channel, cfg, audio_type, score))
}

async fn update_last_service_discovery_response(
    proxy_type: ProxyType,
    last_service_discovery_response: &SharedServiceDiscoveryResponse,
    msg: &ServiceDiscoveryResponse,
) {
    match protobuf_json_mapping::print_to_string(msg) {
        Ok(json_string) => match serde_json::from_str::<serde_json::Value>(&json_string) {
            Ok(json_value) => {
                *last_service_discovery_response.write().await = Some(json_value.clone());
                // Persist the most recently observed SDR for the web SDR Info page.
                // Failure is non-fatal: keep the live AA session and in-memory SDR.
                if let Err(e) = sdr_snapshot::save(&json_value).await {
                    warn!(
                        "{} could not persist last SDR to {}: {}",
                        get_name(proxy_type),
                        sdr_snapshot::LAST_SDR_PATH,
                        e
                    );
                }
            }
            Err(e) => {
                warn!(
                    "{} failed to parse protobuf JSON ServiceDiscoveryResponse: {}",
                    get_name(proxy_type),
                    e
                );
            }
        },
        Err(e) => {
            warn!(
                "{} failed to convert ServiceDiscoveryResponse to JSON: {}",
                get_name(proxy_type),
                e
            );
        }
    }
}

fn raw_control_version_name(message_id: u16) -> Option<&'static str> {
    match message_id {
        x if x == MESSAGE_VERSION_REQUEST as u16 => Some("MESSAGE_VERSION_REQUEST"),
        x if x == MESSAGE_VERSION_RESPONSE as u16 => Some("MESSAGE_VERSION_RESPONSE"),
        _ => None,
    }
}

/// A plaintext control-channel version frame (layout in maybe_override_raw_control_protocol_version).
pub struct RawVersionFrame {
    pub is_request: bool,
    pub major: u16,
    pub minor: u16,
    pub status: Option<u16>,
}

pub fn raw_version_frame(pkt: &Packet) -> Option<RawVersionFrame> {
    if pkt.channel != 0 || (pkt.flags & ENCRYPTED) != 0 || pkt.payload.len() < 6 {
        return None;
    }
    let message_id = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]);
    raw_control_version_name(message_id)?;
    Some(RawVersionFrame {
        is_request: message_id == MESSAGE_VERSION_REQUEST as u16,
        major: u16::from_be_bytes([pkt.payload[2], pkt.payload[3]]),
        minor: u16::from_be_bytes([pkt.payload[4], pkt.payload[5]]),
        status: (pkt.payload.len() >= 8)
            .then(|| u16::from_be_bytes([pkt.payload[6], pkt.payload[7]])),
    })
}

/// One line for the logs: the version frame, or what arrived instead of one.
pub fn describe_raw_version_frame(pkt: &Packet) -> String {
    match raw_version_frame(pkt) {
        Some(v) => format!(
            "{} {}.{}{}",
            if v.is_request {
                "VERSION_REQUEST"
            } else {
                "VERSION_RESPONSE"
            },
            v.major,
            v.minor,
            v.status
                .map(|s| format!(" status={}", s as i16))
                .unwrap_or_default()
        ),
        None => format!(
            "not a version frame: channel {} flags {:#04x} {} bytes {:02x?}",
            pkt.channel,
            pkt.flags,
            pkt.payload.len(),
            &pkt.payload[..pkt.payload.len().min(16)]
        ),
    }
}

/// Last VERSION_REQUEST version the car sent, as major << 16 | minor. The early version exchange
/// asks the phone with it, so the phone sees the version the car will ask with. It is saved in
/// LAST_HU_VERSION_FILE and loaded at startup (load_last_hu_version()), so the first session
/// after a boot asks with the car's version too. Without a saved version it is 1.5, what the
/// VW MIB3 head unit sends (seen in the AAWireless log).
pub static LAST_HU_VERSION: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new((1 << 16) | 5);

/// Where the car's last VERSION_REQUEST version is kept between boots, as "major.minor".
pub const LAST_HU_VERSION_FILE: &str = "/data/aa-proxy-rs/last-hu-version";

/// Parses a "major.minor" version, as written by format_hu_version().
pub fn parse_hu_version(s: &str) -> Option<u32> {
    let (major, minor) = s.trim().split_once('.')?;
    let major: u16 = major.parse().ok()?;
    let minor: u16 = minor.parse().ok()?;
    Some(((major as u32) << 16) | minor as u32)
}

/// Formats a major << 16 | minor version as "major.minor".
pub fn format_hu_version(version: u32) -> String {
    format!("{}.{}", version >> 16, version & 0xffff)
}

/// Loads the car's last version from LAST_HU_VERSION_FILE, if it was saved in an earlier run.
pub fn load_last_hu_version() {
    let Some(version) = std::fs::read_to_string(LAST_HU_VERSION_FILE)
        .ok()
        .and_then(|s| parse_hu_version(&s))
    else {
        return;
    };
    LAST_HU_VERSION.store(version, Ordering::Relaxed);
    info!(
        "{} early version exchange: using the car's last saved version {}",
        get_name(ProxyType::MobileDevice),
        format_hu_version(version)
    );
}

/// Remembers the version the car asked with, and saves it when it changed, so the flash is
/// written only when the car (or its software) changes.
fn remember_hu_version(version: u32) {
    if LAST_HU_VERSION.swap(version, Ordering::Relaxed) == version {
        return;
    }
    tokio::spawn(async move {
        let path = std::path::Path::new(LAST_HU_VERSION_FILE);
        if let Some(dir) = path.parent() {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        let text = format!("{}\n", format_hu_version(version));
        if let Err(e) = tokio::fs::write(path, text).await {
            warn!(
                "{} cannot save the car's version to {}: {}",
                get_name(ProxyType::HeadUnit),
                LAST_HU_VERSION_FILE,
                e
            );
        }
    });
}

pub fn build_raw_version_request(major: u16, minor: u16) -> Packet {
    let mut payload = (MESSAGE_VERSION_REQUEST as u16).to_be_bytes().to_vec();
    payload.extend_from_slice(&major.to_be_bytes());
    payload.extend_from_slice(&minor.to_be_bytes());
    Packet {
        channel: 0,
        flags: FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    }
}

#[derive(Clone, Copy, Debug)]
struct TcpProtocolVersionOverrideState {
    original: (u16, u16),
    target: (u16, u16),
    applied: bool,
}

static TCP_PROTOCOL_VERSION_OVERRIDE_STATE: Mutex<Option<TcpProtocolVersionOverrideState>> =
    Mutex::new(None);

fn protocol_version_less_than(left: (u16, u16), right: (u16, u16)) -> bool {
    left.0 < right.0 || (left.0 == right.0 && left.1 < right.1)
}

fn current_tcp_protocol_override_state() -> Option<TcpProtocolVersionOverrideState> {
    TCP_PROTOCOL_VERSION_OVERRIDE_STATE
        .lock()
        .ok()
        .and_then(|guard| *guard)
}

fn should_drop_override_induced_vehicle_energy_forecast(
    cfg: &AppConfig,
) -> Option<TcpProtocolVersionOverrideState> {
    if !cfg.protocol_version_override_enabled {
        return None;
    }

    current_tcp_protocol_override_state().filter(|state| state.applied)
}

fn map_album_art_ev_metadata_text_enabled(cfg: &AppConfig) -> bool {
    matches!(
        cfg.map_album_art_ev_text_mode
            .trim()
            .to_ascii_lowercase()
            .replace('-', "_")
            .replace(' ', "_")
            .as_str(),
        "song_prefix"
            | "prefix"
            | "song"
            | "title_prefix"
            | "artist_field"
            | "artist"
            | "artist_slot"
            | "replace_artist"
            | "artist_prefix"
            | "prefix_artist"
            | "artist_title_prefix"
    )
}

pub(crate) fn maybe_override_raw_control_protocol_version(
    proxy_type: ProxyType,
    direction: &str,
    pkt: &mut Packet,
    cfg: &AppConfig,
) {
    if !cfg.protocol_version_override_enabled {
        return;
    }
    if pkt.channel != 0 || pkt.payload.len() < 6 {
        return;
    }

    let message_id = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]);
    let Some(message_name) = raw_control_version_name(message_id) else {
        return;
    };

    // The early plaintext AA transport version frame is not protobuf.
    // Layout observed on DHU / direct TCP:
    //   VERSION_REQUEST:  message_id(2) + major_be_u16 + minor_be_u16
    //   VERSION_RESPONSE: message_id(2) + major_be_u16 + minor_be_u16 + status_be_u16
    //
    // Important: the AA APK uses the HU-requested version for CarInfo/PDK gating.
    // We only raise the request when the HU asks for an older version than the
    // configured target. If the HU already advertises the target or a newer
    // version (for example 6.0), the override is bypassed completely and the
    // response is not normalized.
    let old_major = u16::from_be_bytes([pkt.payload[2], pkt.payload[3]]);
    let old_minor = u16::from_be_bytes([pkt.payload[4], pkt.payload[5]]);

    if message_id == MESSAGE_VERSION_REQUEST as u16 {
        let target = (
            cfg.protocol_version_override_major,
            cfg.protocol_version_override_minor,
        );
        let original = (old_major, old_minor);

        if !protocol_version_less_than(original, target) {
            // The raw version request is seen twice in the current proxy pipeline:
            //   HU proxy: original HU request is raised (for example 1.7 -> 5.1)
            //   MD proxy: the already-raised request is transmitted to the phone
            // Do not let the second observation overwrite the applied=true state,
            // otherwise protocol-version-induced drops (0x8008 VEF) are disarmed.
            if let Some(state) = current_tcp_protocol_override_state() {
                if state.applied && state.target == original {
                    info!(
                        "{} protocol version override {}: {} observed already-raised request {}.{}; keeping applied state original={}.{} target={}.{} payload_len={}",
                        get_name(proxy_type),
                        direction,
                        message_name,
                        old_major,
                        old_minor,
                        state.original.0,
                        state.original.1,
                        state.target.0,
                        state.target.1,
                        pkt.payload.len()
                    );
                    return;
                }
            }

            if let Ok(mut guard) = TCP_PROTOCOL_VERSION_OVERRIDE_STATE.lock() {
                *guard = Some(TcpProtocolVersionOverrideState {
                    original,
                    target,
                    applied: false,
                });
            }

            info!(
                "{} protocol version override {}: {} bypassed because HU request {}.{} is already >= target {}.{}; leaving request unchanged payload_len={}",
                get_name(proxy_type),
                direction,
                message_name,
                old_major,
                old_minor,
                target.0,
                target.1,
                pkt.payload.len()
            );
            return;
        }

        if let Ok(mut guard) = TCP_PROTOCOL_VERSION_OVERRIDE_STATE.lock() {
            *guard = Some(TcpProtocolVersionOverrideState {
                original,
                target,
                applied: true,
            });
        }

        pkt.payload[2..4].copy_from_slice(&target.0.to_be_bytes());
        pkt.payload[4..6].copy_from_slice(&target.1.to_be_bytes());

        info!(
            "{} protocol version override {}: {} phone-side request {}.{} -> {}.{} payload_len={}",
            get_name(proxy_type),
            direction,
            message_name,
            old_major,
            old_minor,
            target.0,
            target.1,
            pkt.payload.len()
        );
        return;
    }

    if message_id == MESSAGE_VERSION_RESPONSE as u16 {
        let Some(state) = current_tcp_protocol_override_state() else {
            debug!(
                "{} protocol version override {}: {} no HU request state cached; leaving response {}.{} unchanged payload_len={}",
                get_name(proxy_type),
                direction,
                message_name,
                old_major,
                old_minor,
                pkt.payload.len()
            );
            return;
        };

        if !state.applied {
            debug!(
                "{} protocol version override {}: {} bypass state active original={}.{} target={}.{}; leaving response {}.{} unchanged payload_len={}",
                get_name(proxy_type),
                direction,
                message_name,
                state.original.0,
                state.original.1,
                state.target.0,
                state.target.1,
                old_major,
                old_minor,
                pkt.payload.len()
            );
            return;
        }

        let (target_major, target_minor) = state.original;
        if old_major != target_major || old_minor != target_minor {
            let status = if pkt.payload.len() >= 8 {
                Some(u16::from_be_bytes([pkt.payload[6], pkt.payload[7]]))
            } else {
                None
            };

            pkt.payload[2..4].copy_from_slice(&target_major.to_be_bytes());
            pkt.payload[4..6].copy_from_slice(&target_minor.to_be_bytes());

            info!(
                "{} protocol version normalize {}: {} HU-side response {}.{} -> original {}.{} status={:?} payload_len={}",
                get_name(proxy_type),
                direction,
                message_name,
                old_major,
                old_minor,
                target_major,
                target_minor,
                status,
                pkt.payload.len()
            );
        } else {
            debug!(
                "{} protocol version normalize {}: {} already original {}.{} payload_len={}",
                get_name(proxy_type),
                direction,
                message_name,
                target_major,
                target_minor,
                pkt.payload.len()
            );
        }
    }
}

const VEHICLE_ENERGY_FORECAST_MESSAGE_ID: i32 = 0x8008;
// Latest Gearhead/AA builds can send this when PDK >= 5.1.
// Keep a raw id here because this gate intentionally works before pretty parsing.
const MEDIA_MESSAGE_MEDIA_OPTIONS_MESSAGE_ID: i32 = 0x8014;

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
struct ParsedEnergyAtDistance {
    distance_meters: Option<i32>,
    arrival_battery_energy_wh: Option<i32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
struct ParsedVehicleEnergyForecast {
    energy_at_next_stop: Option<ParsedEnergyAtDistance>,
    distance_to_empty: Option<ParsedEnergyAtDistance>,
}

#[derive(Clone, Copy, Debug)]
struct CachedVehicleEnergyForecast {
    forecast: ParsedVehicleEnergyForecast,
    updated_ms: u64,
}

static LAST_VEHICLE_ENERGY_FORECAST: Mutex<Option<CachedVehicleEnergyForecast>> = Mutex::new(None);

impl ParsedEnergyAtDistance {
    fn has_any_value(self) -> bool {
        self.distance_meters.is_some() || self.arrival_battery_energy_wh.is_some()
    }
}

impl ParsedVehicleEnergyForecast {
    fn has_any_value(self) -> bool {
        self.energy_at_next_stop
            .map(|value| value.has_any_value())
            .unwrap_or(false)
            || self
                .distance_to_empty
                .map(|value| value.has_any_value())
                .unwrap_or(false)
    }

    fn has_partial_null_over_cached(self, cached: ParsedVehicleEnergyForecast) -> bool {
        let next_stop_lost_arrival = self
            .energy_at_next_stop
            .map(|value| value.arrival_battery_energy_wh.is_none())
            .unwrap_or(true)
            && cached
                .energy_at_next_stop
                .and_then(|value| value.arrival_battery_energy_wh)
                .is_some();

        let missing_distance_to_empty = self.distance_to_empty.is_none()
            && cached
                .distance_to_empty
                .map(|value| value.has_any_value())
                .unwrap_or(false);

        next_stop_lost_arrival || missing_distance_to_empty
    }
}

fn vehicle_energy_forecast_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn merge_energy_at_next_stop_keep_last(
    incoming: Option<ParsedEnergyAtDistance>,
    cached: Option<ParsedEnergyAtDistance>,
) -> Option<ParsedEnergyAtDistance> {
    match (incoming, cached) {
        (Some(value), Some(cached_value)) => {
            // When navigation is stopped Gearhead can keep sending the sub-message with a
            // distance but with arrival_battery_energy_wh=null. Treat that as a stale/empty
            // next-stop forecast and keep the last complete next-stop forecast instead of
            // mixing an old Wh value with a new, unrelated distance.
            if value.arrival_battery_energy_wh.is_none()
                && cached_value.arrival_battery_energy_wh.is_some()
            {
                Some(cached_value)
            } else if value.has_any_value() {
                Some(value)
            } else {
                Some(cached_value)
            }
        }
        (Some(value), None) if value.has_any_value() => Some(value),
        (Some(_), None) => None,
        (None, cached_value) => cached_value,
    }
}

fn merge_distance_to_empty_keep_last(
    incoming: Option<ParsedEnergyAtDistance>,
    cached: Option<ParsedEnergyAtDistance>,
) -> Option<ParsedEnergyAtDistance> {
    match (incoming, cached) {
        (Some(mut value), Some(cached_value)) => {
            if !value.has_any_value() {
                return Some(cached_value);
            }

            // distance_to_empty commonly has arrival_battery_energy_wh=null, so keep the
            // fresh distance and only fill truly missing fields from cache.
            if value.distance_meters.is_none() {
                value.distance_meters = cached_value.distance_meters;
            }
            if value.arrival_battery_energy_wh.is_none() {
                value.arrival_battery_energy_wh = cached_value.arrival_battery_energy_wh;
            }
            Some(value)
        }
        (Some(value), None) if value.has_any_value() => Some(value),
        (Some(_), None) => None,
        (None, cached_value) => cached_value,
    }
}

fn merge_vehicle_energy_forecast_keep_last(
    incoming: ParsedVehicleEnergyForecast,
    cached: ParsedVehicleEnergyForecast,
) -> ParsedVehicleEnergyForecast {
    ParsedVehicleEnergyForecast {
        energy_at_next_stop: merge_energy_at_next_stop_keep_last(
            incoming.energy_at_next_stop,
            cached.energy_at_next_stop,
        ),
        distance_to_empty: merge_distance_to_empty_keep_last(
            incoming.distance_to_empty,
            cached.distance_to_empty,
        ),
    }
}

fn store_vehicle_energy_forecast_cache(forecast: ParsedVehicleEnergyForecast) {
    if !forecast.has_any_value() {
        return;
    }

    if let Ok(mut guard) = LAST_VEHICLE_ENERGY_FORECAST.lock() {
        *guard = Some(CachedVehicleEnergyForecast {
            forecast,
            updated_ms: vehicle_energy_forecast_now_millis(),
        });
    }
}

fn resolve_vehicle_energy_forecast_for_null_policy(
    proxy_type: ProxyType,
    forecast: ParsedVehicleEnergyForecast,
    cfg: &AppConfig,
) -> ParsedVehicleEnergyForecast {
    if !cfg.vehicle_energy_forecast_keep_last_on_null {
        store_vehicle_energy_forecast_cache(forecast);
        if !forecast.has_any_value() {
            debug!(
                "{} ver: VehicleEnergyForecast 0x8008 is empty/null; cache fallback disabled",
                get_name(proxy_type)
            );
        }
        return forecast;
    }

    let cached = LAST_VEHICLE_ENERGY_FORECAST
        .lock()
        .ok()
        .and_then(|guard| *guard);

    let resolved = match (forecast.has_any_value(), cached) {
        (true, Some(cached)) if forecast.has_partial_null_over_cached(cached.forecast) => {
            let merged = merge_vehicle_energy_forecast_keep_last(forecast, cached.forecast);
            if merged != forecast {
                info!(
                    "{} ver: VehicleEnergyForecast 0x8008 has partial/null fields; using cached fields age_ms={} raw_distance_to_empty={:?} raw_energy_at_next_stop={:?} merged_distance_to_empty={:?} merged_energy_at_next_stop={:?}",
                    get_name(proxy_type),
                    vehicle_energy_forecast_now_millis().saturating_sub(cached.updated_ms),
                    forecast.distance_to_empty,
                    forecast.energy_at_next_stop,
                    merged.distance_to_empty,
                    merged.energy_at_next_stop
                );
            }
            merged
        }
        (true, _) => forecast,
        (false, Some(cached)) => {
            info!(
                "{} ver: VehicleEnergyForecast 0x8008 is empty/null; using cached forecast age_ms={} distance_to_empty={:?} energy_at_next_stop={:?}",
                get_name(proxy_type),
                vehicle_energy_forecast_now_millis().saturating_sub(cached.updated_ms),
                cached.forecast.distance_to_empty,
                cached.forecast.energy_at_next_stop
            );
            cached.forecast
        }
        (false, None) => {
            debug!(
                "{} ver: VehicleEnergyForecast 0x8008 is empty/null; no cached forecast available",
                get_name(proxy_type)
            );
            forecast
        }
    };

    store_vehicle_energy_forecast_cache(resolved);
    resolved
}

fn read_proto_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() {
        let byte = data[*pos];
        *pos += 1;
        value |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn skip_proto_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_proto_varint(data, pos)?;
        }
        1 => {
            if data.len().saturating_sub(*pos) < 8 {
                return None;
            }
            *pos += 8;
        }
        2 => {
            let len = read_proto_varint(data, pos)? as usize;
            if data.len().saturating_sub(*pos) < len {
                return None;
            }
            *pos += len;
        }
        5 => {
            if data.len().saturating_sub(*pos) < 4 {
                return None;
            }
            *pos += 4;
        }
        _ => return None,
    }
    Some(())
}

fn read_first_len_field<'a>(data: &'a [u8], target_field: u64) -> Option<&'a [u8]> {
    let mut pos = 0usize;
    while pos < data.len() {
        let key = read_proto_varint(data, &mut pos)?;
        let field_no = key >> 3;
        let wire_type = key & 0x07;
        if wire_type == 2 {
            let len = read_proto_varint(data, &mut pos)? as usize;
            if data.len().saturating_sub(pos) < len {
                return None;
            }
            if field_no == target_field {
                return Some(&data[pos..pos + len]);
            }
            pos += len;
        } else {
            skip_proto_field(data, &mut pos, wire_type)?;
        }
    }
    None
}

fn zigzag_to_i32(value: u64) -> Option<i32> {
    i32::try_from(value).ok()
}

fn parse_energy_at_distance(data: &[u8]) -> Option<ParsedEnergyAtDistance> {
    let mut pos = 0usize;
    let mut out = ParsedEnergyAtDistance::default();
    while pos < data.len() {
        let key = read_proto_varint(data, &mut pos)?;
        let field_no = key >> 3;
        let wire_type = key & 0x07;
        match (field_no, wire_type) {
            (1, 0) => out.distance_meters = zigzag_to_i32(read_proto_varint(data, &mut pos)?),
            (2, 0) => {
                out.arrival_battery_energy_wh = zigzag_to_i32(read_proto_varint(data, &mut pos)?)
            }
            _ => skip_proto_field(data, &mut pos, wire_type)?,
        }
    }
    Some(out)
}

fn parse_vehicle_energy_forecast_message(data: &[u8]) -> Option<ParsedVehicleEnergyForecast> {
    // 0x8008 is a proto2 wrapper with field 1 = serialized VehicleEnergyForecast bytes.
    let inner = read_first_len_field(data, 1)?;
    let mut pos = 0usize;
    let mut out = ParsedVehicleEnergyForecast::default();
    while pos < inner.len() {
        let key = read_proto_varint(inner, &mut pos)?;
        let field_no = key >> 3;
        let wire_type = key & 0x07;
        if wire_type == 2 {
            let len = read_proto_varint(inner, &mut pos)? as usize;
            if inner.len().saturating_sub(pos) < len {
                return None;
            }
            let value = &inner[pos..pos + len];
            match field_no {
                1 => out.energy_at_next_stop = parse_energy_at_distance(value),
                2 => out.distance_to_empty = parse_energy_at_distance(value),
                _ => {}
            }
            pos += len;
        } else {
            skip_proto_field(inner, &mut pos, wire_type)?;
        }
    }
    Some(out)
}

fn maybe_publish_vehicle_energy_forecast_ws(
    proxy_type: ProxyType,
    forecast: ParsedVehicleEnergyForecast,
    ws_event_tx: &BroadcastSender<ServerEvent>,
) {
    match serde_json::to_string(&forecast) {
        Ok(payload) => {
            let _ = ws_event_tx.send(ServerEvent {
                topic: "vehicle_energy_forecast".to_string(),
                payload,
            });
        }
        Err(e) => {
            warn!(
                "{} ver: failed to serialize ParsedVehicleEnergyForecast: {:?}",
                get_name(proxy_type),
                e
            );
        }
    }
}

fn battery_percent_from_last_battery(batt: &BatteryData) -> Option<u32> {
    if let Some(percent) = batt.battery_level_percentage {
        if percent.is_finite() {
            return Some(percent.round().clamp(0.0, 100.0) as u32);
        }
    }

    match (batt.battery_level_wh, batt.battery_capacity_wh) {
        (Some(level_wh), Some(capacity_wh)) if capacity_wh > 0 => Some(
            ((level_wh as f64 / capacity_wh as f64) * 100.0)
                .round()
                .clamp(0.0, 100.0) as u32,
        ),
        _ => None,
    }
}

fn rounded_km_from_distance_meters(distance_meters: i32) -> Option<u32> {
    if distance_meters <= 0 {
        return None;
    }
    Some(((distance_meters as f64) / 1000.0).round().max(1.0) as u32)
}

fn is_phone_to_hu_flow(proxy_type: ProxyType, flow: PacketFlow) -> bool {
    matches!(
        (proxy_type, flow),
        (ProxyType::MobileDevice, PacketFlow::FromEndpoint)
            | (ProxyType::HeadUnit, PacketFlow::ToEndpoint)
    )
}

fn is_known_media_service_channel(ctx: &ModifyContext, channel: u8) -> bool {
    ctx.media_channels.contains_key(&channel)
        || ctx.audio_channels.contains(&channel)
        || ctx.injected_media_display.contains_key(&channel)
        || matches!(
            ctx.debug_channel_kinds.get(&channel),
            Some(PacketDebugServiceKind::MediaSink | PacketDebugServiceKind::MediaSource)
        )
}

fn is_first_or_single_frame(pkt: &Packet) -> bool {
    let frame_type = pkt.flags & FRAME_TYPE_MASK;
    frame_type == FRAME_TYPE_FIRST || frame_type == FRAME_TYPE_MASK
}

fn maybe_handle_override_induced_media_options(
    proxy_type: ProxyType,
    flow: PacketFlow,
    pkt: &Packet,
    ctx: &ModifyContext,
    message_id: i32,
    cfg: &AppConfig,
) -> Option<PacketAction> {
    if message_id != MEDIA_MESSAGE_MEDIA_OPTIONS_MESSAGE_ID
        || !is_phone_to_hu_flow(proxy_type, flow)
        || !is_first_or_single_frame(pkt)
    {
        return None;
    }

    let media_channel = is_known_media_service_channel(ctx, pkt.channel);
    let state = should_drop_override_induced_vehicle_energy_forecast(cfg);

    if let Some(state) = state {
        if media_channel {
            info!(
                "{} protocol version override: consumed MediaOptions 0x8014 locally and dropped before HU because request was raised {}.{} -> {}.{} ch={:#04x} flow={:?} flags={:#04x} len={}",
                get_name(proxy_type),
                state.original.0,
                state.original.1,
                state.target.0,
                state.target.1,
                pkt.channel,
                flow,
                pkt.flags,
                pkt.payload.len()
            );
            return Some(PacketAction::Drop);
        }

        warn!(
            "{} protocol version override: observed MediaOptions 0x8014 on non-media/unknown channel; forwarding ch={:#04x} flow={:?} flags={:#04x} len={} kind={:?}",
            get_name(proxy_type),
            pkt.channel,
            flow,
            pkt.flags,
            pkt.payload.len(),
            ctx.debug_channel_kinds.get(&pkt.channel)
        );
    } else {
        info!(
            "{} observed MediaOptions 0x8014 without override-induced state; forwarding ch={:#04x} flow={:?} flags={:#04x} len={} media_channel={} kind={:?}",
            get_name(proxy_type),
            pkt.channel,
            flow,
            pkt.flags,
            pkt.payload.len(),
            media_channel,
            ctx.debug_channel_kinds.get(&pkt.channel)
        );
    }

    None
}

fn maybe_log_unknown_override_pdk_candidate(
    proxy_type: ProxyType,
    flow: PacketFlow,
    pkt: &Packet,
    ctx: &ModifyContext,
    message_id: i32,
    cfg: &AppConfig,
) {
    if !cfg.protocol_version_override_enabled
        || !is_phone_to_hu_flow(proxy_type, flow)
        || pkt.channel == 0
        || !is_known_media_service_channel(ctx, pkt.channel)
        || !is_first_or_single_frame(pkt)
        || message_id < 0x8000
        || message_id == MEDIA_MESSAGE_MEDIA_OPTIONS_MESSAGE_ID
        || protos::MediaMessageId::from_i32(message_id).is_some()
    {
        return;
    }

    info!(
        "{} protocol version override: unknown media-channel PDK candidate msg=0x{:04X} ch={:#04x} flow={:?} flags={:#04x} len={} kind={:?} first={:02X?}",
        get_name(proxy_type),
        message_id as u16,
        pkt.channel,
        flow,
        pkt.flags,
        pkt.payload.len(),
        ctx.debug_channel_kinds.get(&pkt.channel),
        &pkt.payload[..pkt.payload.len().min(16)]
    );
}

fn build_ev_album_art_prefix(
    batt: Option<&BatteryData>,
    forecast: ParsedVehicleEnergyForecast,
) -> Option<String> {
    let percent = batt.and_then(battery_percent_from_last_battery);
    let distance_meters = forecast
        .distance_to_empty
        .and_then(|value| value.distance_meters)
        .or_else(|| {
            forecast
                .energy_at_next_stop
                .and_then(|value| value.distance_meters)
        });
    let km = distance_meters.and_then(rounded_km_from_distance_meters);

    match (percent, km) {
        (Some(percent), Some(km)) => Some(format!("{}% {}km", percent, km)),
        (Some(percent), None) => Some(format!("{}%", percent)),
        (None, Some(km)) => Some(format!("{}km", km)),
        (None, None) => None,
    }
}

async fn maybe_update_album_art_ev_prefix_from_nav(
    proxy_type: ProxyType,
    forecast: ParsedVehicleEnergyForecast,
    last_battery: Arc<RwLock<Option<BatteryData>>>,
) {
    let batt = last_battery.read().await;
    let prefix = build_ev_album_art_prefix(batt.as_ref(), forecast);
    let generation = set_global_metadata_text_prefix(prefix.clone());

    if let Some(prefix) = prefix {
        info!(
            "{} map album art EV prefix: updated from VehicleEnergyForecast prefix={:?} generation={} distance_to_empty={:?} energy_at_next_stop={:?}",
            get_name(proxy_type),
            prefix,
            generation,
            forecast.distance_to_empty,
            forecast.energy_at_next_stop
        );
    }
}

/// Converts a `LocationData` sensor sample to the JSON published on the `location` topic.
/// Units: degrees, meters, m/s, degrees (bearing); missing optional fields are `null`.
/// `ts_ms` is the proxy wall-clock time (the protocol timestamp is deprecated).
fn location_to_json(loc: &protos::LocationData) -> serde_json::Value {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    serde_json::json!({
        "lat": loc.latitude_e7() as f64 / 1e7,
        "lon": loc.longitude_e7() as f64 / 1e7,
        "accuracy_m": loc.accuracy_e3.map(|v| v as f64 / 1e3),
        "altitude_m": loc.altitude_e2.map(|v| v as f64 / 1e2),
        "speed_mps": loc.speed_e3.map(|v| v as f64 / 1e3),
        "bearing_deg": loc.bearing_e6.map(|v| v as f64 / 1e6),
        "ts_ms": ts_ms,
    })
}

/// Returns the timestamp of an input report of the car.
fn hu_input_report_timestamp(pkt: &Packet, input_channel: Option<u8>) -> Option<u64> {
    let message_id = (INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes();
    if Some(pkt.channel) != input_channel || !pkt.payload.starts_with(&message_id) {
        return None;
    }
    InputReport::parse_from_bytes(&pkt.payload[2..])
        .ok()
        .map(|report| report.timestamp())
        .filter(|timestamp| *timestamp != 0)
}

fn is_injected_input_binding_request(pkt: &Packet, input_channels: &HashSet<u8>) -> bool {
    pkt.payload.len() >= 2
        && input_channels.contains(&pkt.channel)
        && (pkt.flags & FRAME_TYPE_MASK) == FRAME_TYPE_MASK
        && u16::from_be_bytes([pkt.payload[0], pkt.payload[1]])
            == InputMessageId::INPUT_MESSAGE_KEY_BINDING_REQUEST as u16
}

fn build_input_binding_response(channel: u8) -> Result<Packet> {
    let mut response = KeyBindingResponse::new();
    response.set_status(MessageStatus::STATUS_SUCCESS as i32);

    let mut payload = response.write_to_bytes()?;
    let message_id = InputMessageId::INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16;
    payload.splice(0..0, message_id.to_be_bytes());

    Ok(Packet {
        channel,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    })
}

/// packet modification hook
pub async fn pkt_modify_hook(
    proxy_type: ProxyType,
    flow: PacketFlow,
    pkt: &mut Packet,
    ctx: &mut ModifyContext,
    tap_media: bool,
    sensor_channel: Arc<tokio::sync::Mutex<Option<u8>>>,
    input_channel: Arc<tokio::sync::Mutex<Option<u8>>>,
    last_battery: Arc<RwLock<Option<BatteryData>>>,
    last_speed: Arc<RwLock<Option<i32>>>,
    last_service_discovery_response: SharedServiceDiscoveryResponse,
    cfg: &AppConfig,
    config: &mut SharedConfig,
    script_registry: Option<Arc<ScriptRegistry>>,
    ws_event_tx: BroadcastSender<ServerEvent>,
) -> Result<PacketAction> {
    // Before WASM and built-in SDR/sensor rewriting. HU reader path is authoritative.
    if let Some(session) = ctx.raw_vehicle_session.as_ref() {
        if let Some((topic, payload)) = session.observe(pkt, flow == PacketFlow::FromEndpoint) {
            let _ = ws_event_tx.send(ServerEvent {
                topic: topic.into(),
                payload,
            });
        }
    }
    // if for some reason we have too small packet, bail out
    if pkt.payload.len() < 2 {
        return Ok(PacketAction::Forward);
    }

    if proxy_type == ProxyType::HeadUnit && flow == PacketFlow::FromEndpoint {
        if let Some(clock) = &ctx.touch_clock {
            if let Some(timestamp) = hu_input_report_timestamp(pkt, ctx.input_channel) {
                clock.observe(timestamp);
            }
        }
    }

    // Remember the real HU's own video focus (HU -> phone) so the media tap keyframe
    // request never fights it.
    if proxy_type == ProxyType::HeadUnit
        && flow == PacketFlow::FromEndpoint
        && (pkt.flags & _CONTROL) == 0
    {
        crate::display::observe_real_video_focus(pkt, ctx);
    }

    if let Some(action) =
        run_wasm_hooks(proxy_type, flow, pkt, ctx, cfg, script_registry.as_deref()).await?
    {
        return Ok(action);
    }

    // HU button interception (only active when a handler command is configured)
    if proxy_type == ProxyType::HeadUnit && cfg.hu_button_handler.is_some() {
        if let Some(input_ch) = ctx.input_channel {
            let action = handle_hu_input(
                pkt,
                &mut ctx.hu_input_state,
                ctx.hu_tx.as_ref(),
                input_ch,
                cfg.hu_button_handler.as_deref(),
            )
            .await;

            match action {
                PacketAction::Drop => {
                    debug!("{} hu_input: packet dropped", get_name(proxy_type));
                    return Ok(PacketAction::Drop);
                }
                PacketAction::SendBack => {
                    debug!("{} hu_input: sending packet back", get_name(proxy_type));
                    return Ok(PacketAction::SendBack);
                }
                PacketAction::Forward | PacketAction::Replace(_) => {}
            }
        }
    }

    // message_id is the first 2 bytes of payload
    let message_id: i32 = u16::from_be_bytes(pkt.payload[0..=1].try_into()?).into();
    let data = &pkt.payload[2..]; // start of message data

    if let Some(action) =
        maybe_handle_override_induced_media_options(proxy_type, flow, pkt, ctx, message_id, cfg)
    {
        return Ok(action);
    }

    maybe_log_unknown_override_pdk_candidate(proxy_type, flow, pkt, ctx, message_id, cfg);

    // Optional map-preview album art injection.
    // This runs on the phone -> proxy ingress path. Fragmented metadata is buffered,
    // rewritten with the real replacement PNG length, then re-fragmented before
    // forwarding so there is no padding/trailing-data inside album_art.
    if proxy_type == ProxyType::MobileDevice && flow == PacketFlow::FromEndpoint {
        if cfg.map_album_art_enabled {
            match ctx
                .map_album_art_injector
                .process_packet(pkt, message_id, cfg)
            {
                AlbumArtProcessResult::Forward => {}
                AlbumArtProcessResult::Drop => return Ok(PacketAction::Drop),
                AlbumArtProcessResult::Replace(packets) => {
                    return Ok(PacketAction::Replace(packets))
                }
            }
        } else {
            ctx.map_album_art_injector.clear();
        }
    }

    // the head unit's own night mode values, logged with every night_mode setting
    if proxy_type == ProxyType::HeadUnit
        && flow == PacketFlow::FromEndpoint
        && ctx.hu_sensor_channel == Some(pkt.channel)
        && message_id == SENSOR_MESSAGE_BATCH as i32
    {
        if let Ok(msg) = SensorBatch::parse_from_bytes(data) {
            if let Some(nm) = msg.night_mode_data.first() {
                crate::night_mode::hu_night_mode_received(nm.night_mode());
            }
        }
    }

    // handling data on sensor channel
    if let Some(ch) = ctx.sensor_channel {
        if ch == pkt.channel {
            match protos::SensorMessageId::from_i32(message_id).unwrap_or(SENSOR_MESSAGE_ERROR) {
                SENSOR_MESSAGE_REQUEST => {
                    if let Ok(mut msg) = SensorRequest::parse_from_bytes(data) {
                        if msg.type_() == SensorType::SENSOR_NIGHT_MODE
                            && cfg.night_mode != NightMode::Off
                        {
                            // We provide this sensor (see night_mode.rs): answer the phone
                            // ourselves, the head unit may not have it at all.
                            info!(
                                "{} night_mode: AA requested SENSOR_NIGHT_MODE, answering it ourselves (mode: {})",
                                get_name(proxy_type),
                                cfg.night_mode
                            );
                            let mut response = SensorResponse::new();
                            response.set_status(MessageStatus::STATUS_SUCCESS);

                            let mut payload: Vec<u8> = response.write_to_bytes()?;
                            payload.insert(0, ((SENSOR_MESSAGE_RESPONSE as u16) >> 8) as u8);
                            payload.insert(1, ((SENSOR_MESSAGE_RESPONSE as u16) & 0xff) as u8);

                            *pkt = Packet {
                                channel: ch,
                                flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
                                final_length: None,
                                payload,
                            };
                            crate::night_mode::sensor_requested();
                            return Ok(PacketAction::SendBack);
                        }
                        if msg.type_() == SensorType::SENSOR_VEHICLE_ENERGY_MODEL_DATA {
                            let has_sensor_fuel = ctx
                                .sensors
                                .as_ref()
                                .map(|sensors| {
                                    sensors
                                        .iter()
                                        .any(|sensor| sensor.sensor_type() == SENSOR_FUEL)
                                })
                                .unwrap_or(false);

                            info!(
                                "{} EV: AA requested SENSOR_VEHICLE_ENERGY_MODEL_DATA; ev_battery_logger={} has_sensor_fuel={}",
                                get_name(proxy_type),
                                cfg.ev_battery_logger.is_some(),
                                has_sensor_fuel
                            );

                            // check if we have some battery logger configured and the car doesn't
                            // provide SENSOR_FUEL
                            if cfg.ev_battery_logger.is_some() || !has_sensor_fuel {
                                debug!(
                                    "additional SENSOR_MESSAGE_REQUEST for {:?}, making a response with success...",
                                    msg.type_()
                                );
                                let mut response = SensorResponse::new();
                                response.set_status(MessageStatus::STATUS_SUCCESS);

                                let mut payload: Vec<u8> = response.write_to_bytes()?;
                                payload.insert(0, ((SENSOR_MESSAGE_RESPONSE as u16) >> 8) as u8);
                                payload.insert(1, ((SENSOR_MESSAGE_RESPONSE as u16) & 0xff) as u8);

                                let reply = Packet {
                                    channel: ch,
                                    flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
                                    final_length: None,
                                    payload,
                                };
                                *pkt = reply;

                                return Ok(PacketAction::SendBack);
                            } else {
                                // MD requests the energy model sensor from the HU. Since we do not
                                // have any data logger configured for EV data, we assume the following
                                // scenario: the vehicle provides battery level data via SENSOR_FUEL.
                                //
                                // Therefore, we redirect the request to SENSOR_FUEL so that the HU
                                // starts streaming real fuel_data (no need to start eg ABRP on phone).
                                //
                                // We will inject the ENERGY_MODEL_DATA on every SENSOR_MESSAGE_BATCH
                                // that contains fuel_data (see below).
                                info!(
                                    "{} EV: AA requested SENSOR_VEHICLE_ENERGY_MODEL_DATA \
                                     → redirecting to SENSOR_FUEL",
                                    get_name(proxy_type)
                                );
                                msg.set_type(SensorType::SENSOR_FUEL);

                                let mut payload = msg.write_to_bytes()?;
                                payload.insert(0, ((SENSOR_MESSAGE_REQUEST as u16) >> 8) as u8);
                                payload.insert(1, ((SENSOR_MESSAGE_REQUEST as u16) & 0xff) as u8);
                                pkt.payload = payload;

                                // return false = forward the modified request to the HU,
                                // do not send an early reply
                                return Ok(PacketAction::Forward);
                            }
                        }
                    }
                }
                SENSOR_MESSAGE_BATCH => {
                    if let Ok(mut msg) = SensorBatch::parse_from_bytes(data) {
                        // Publish the real GPS location. This must happen before the
                        // video_in_motion spoofing below (it zeroes speed/bearing), and only
                        // on the HU side as the same batch is also seen by the MD proxy.
                        if cfg.collect_location
                            && proxy_type == ProxyType::HeadUnit
                            && flow == PacketFlow::FromEndpoint
                        {
                            for loc in msg.location_data.iter() {
                                let _ = ws_event_tx.send(ServerEvent {
                                    topic: "location".to_string(),
                                    payload: location_to_json(loc).to_string(),
                                });
                            }
                        }

                        if cfg.video_in_motion || cfg.disable_driving_status {
                            // === DRIVING STATUS: must be UNRESTRICTED (0) ===
                            // This is the primary flag AA checks. Value is a bitmask:
                            // 0 = unrestricted, 1 = no video, 2 = no keyboard, etc.
                            if !msg.driving_status_data.is_empty() {
                                msg.driving_status_data[0].set_status(0);
                            }
                        }

                        if cfg.video_in_motion {
                            // === GEAR: force PARK ===
                            if !msg.gear_data.is_empty() {
                                msg.gear_data[0].set_gear(GEAR_PARK);
                            }

                            if cfg.level_video_in_motion == VideoInMotionLevel::Full {
                                // === PARKING BRAKE: engaged ===
                                // Modern AA cross-checks parking brake with gear/speed.
                                if !msg.parking_brake_data.is_empty() {
                                    msg.parking_brake_data[0].set_parking_brake(true);
                                }

                                // === VEHICLE SPEED: zero ===
                                // SpeedData.speed_e3 is speed in m/s * 1000. Zero = stopped.
                                if !msg.speed_data.is_empty() {
                                    msg.speed_data[0].set_speed_e3(0);
                                    // Also ensure cruise control is disengaged
                                    msg.speed_data[0].set_cruise_engaged(false);
                                }

                                // === GPS/LOCATION: zero speed, keep position ===
                                // LocationData.speed_e3 is GPS-derived speed.
                                // Modern AA compares this against SpeedData for consistency.
                                if !msg.location_data.is_empty() {
                                    msg.location_data[0].set_speed_e3(0);
                                    // Zero bearing = not turning
                                    msg.location_data[0].set_bearing_e6(0);
                                }

                                // === ACCELEROMETER: gravity only (stationary) ===
                                // A parked car only feels gravity on Z axis (~9810 mm/s²).
                                // Any X/Y acceleration implies movement/turning.
                                if !msg.accelerometer_data.is_empty() {
                                    msg.accelerometer_data[0].set_acceleration_x_e3(0);
                                    msg.accelerometer_data[0].set_acceleration_y_e3(0);
                                    msg.accelerometer_data[0].set_acceleration_z_e3(9810);
                                }

                                // === GYROSCOPE: zero rotation ===
                                // Any rotation speed implies the vehicle is turning.
                                if !msg.gyroscope_data.is_empty() {
                                    msg.gyroscope_data[0].set_rotation_speed_x_e3(0);
                                    msg.gyroscope_data[0].set_rotation_speed_y_e3(0);
                                    msg.gyroscope_data[0].set_rotation_speed_z_e3(0);
                                }

                                // === DEAD RECKONING: zero wheel speed + steering ===
                                // Wheel speed ticks and steering angle are used by Toyota
                                // and other modern HUs as independent motion verification.
                                if !msg.dead_reckoning_data.is_empty() {
                                    msg.dead_reckoning_data[0].set_steering_angle_e1(0);
                                    msg.dead_reckoning_data[0].wheel_speed_e3.clear();
                                    // Push four zero values for the four wheels
                                    msg.dead_reckoning_data[0].wheel_speed_e3.push(0);
                                    msg.dead_reckoning_data[0].wheel_speed_e3.push(0);
                                    msg.dead_reckoning_data[0].wheel_speed_e3.push(0);
                                    msg.dead_reckoning_data[0].wheel_speed_e3.push(0);
                                }

                                // === COMPASS: freeze bearing ===
                                // Changing compass bearing implies turning/moving.
                                if !msg.compass_data.is_empty() {
                                    msg.compass_data[0].set_pitch_e6(0);
                                    msg.compass_data[0].set_roll_e6(0);
                                }

                                // === RPM: idle engine ===
                                // High RPM with zero speed is suspicious on some HUs.
                                // ~700 RPM idle is realistic for a parked car.
                                if !msg.rpm_data.is_empty() {
                                    msg.rpm_data[0].set_rpm_e3(700_000);
                                }
                            }

                            // Regenerate payload with ALL spoofed fields
                            pkt.payload = msg.write_to_bytes()?;
                            pkt.payload.insert(0, (message_id >> 8) as u8);
                            pkt.payload.insert(1, (message_id & 0xff) as u8);
                        }

                        if cfg.night_mode != NightMode::Off {
                            // the head unit's position for night_mode = "auto"
                            if proxy_type == ProxyType::HeadUnit && flow == PacketFlow::FromEndpoint
                            {
                                if let Some(loc) = msg.location_data.first() {
                                    crate::night_mode::update_hu_location(
                                        loc.latitude_e7(),
                                        loc.longitude_e7(),
                                    );
                                }
                            }
                            // night mode values from the head unit itself: use ours instead
                            if !msg.night_mode_data.is_empty() {
                                if let Some(is_night) = crate::night_mode::current_is_night(
                                    cfg.night_mode,
                                    &cfg.night_mode_location,
                                ) {
                                    for nm in msg.night_mode_data.iter_mut() {
                                        nm.set_night_mode(is_night);
                                    }
                                    pkt.payload = msg.write_to_bytes()?;
                                    pkt.payload.insert(0, (message_id >> 8) as u8);
                                    pkt.payload.insert(1, (message_id & 0xff) as u8);
                                }
                            }
                        }

                        if cfg.collect_speed {
                            if !msg.speed_data.is_empty() {
                                let speed_e3 = msg.speed_data[0].speed_e3();

                                match speed_e3.try_into() {
                                    Ok(speed) => {
                                        *last_speed.write().await = Some(speed);

                                        let _ = ws_event_tx.send(ServerEvent {
                                            topic: "speed".to_string(),
                                            payload: speed_e3.to_string(),
                                        });
                                    }
                                    Err(e) => {
                                        warn!(
                                            "invalid speed_e3 value {}, ignoring speed sample: {:?}",
                                            speed_e3, e
                                        );
                                    }
                                }
                            }
                        }

                        if cfg.odometer {
                            if !msg.odometer_data.is_empty() {
                                let od_json = serde_json::json!({
                                    "kms": msg.odometer_data[0].kms_e1(),
                                    "trip_kms": msg.odometer_data[0].trip_kms_e1(),
                                });

                                let payload = od_json.to_string();

                                //Send to ws
                                let _ = ws_event_tx.send(ServerEvent {
                                    topic: "odometer".to_string(),
                                    payload: payload,
                                });
                            }
                        }

                        // Parse fuel_data from HU SensorBatch (HU proxy only).
                        // The HU sends SENSOR_FUEL data in response to our earlier
                        // SENSOR_MESSAGE_REQUEST
                        // We use the SoC to populate the EV model for MD/Android
                        if cfg.ev && proxy_type == ProxyType::HeadUnit && !msg.fuel_data.is_empty()
                        {
                            let soc = msg.fuel_data[0].fuel_level();
                            info!(
                                "{} EV: received fuel_data from HU, SoC={}, sending as model...",
                                get_name(proxy_type),
                                soc
                            );
                            if let (Some(htx), Some(ch)) = (ctx.hu_tx.clone(), ctx.sensor_channel) {
                                let _ = send_ev_data(
                                    htx,
                                    ch,
                                    BatteryData {
                                        battery_level_percentage: Some(soc as f32),
                                        battery_level_wh: None,
                                        battery_capacity_wh: None,
                                        reference_air_density: None,
                                        external_temp_celsius: None,
                                    },
                                    last_battery,
                                )
                                .await;
                            }
                        }
                    }
                }
                _ => (),
            }
            // end sensors processing
            return Ok(PacketAction::Forward);
        }
    }

    // apply navigation-channel helpers
    if let Some(ch) = ctx.nav_channel {
        if ch == pkt.channel
            && proxy_type == ProxyType::HeadUnit
            && flow == PacketFlow::ToEndpoint
            && message_id == VEHICLE_ENERGY_FORECAST_MESSAGE_ID
        {
            let Some(parsed_forecast) = parse_vehicle_energy_forecast_message(data) else {
                debug!(
                    "{} ver: failed to parse VehicleEnergyForecast 0x8008",
                    get_name(proxy_type)
                );

                if let Some(state) = should_drop_override_induced_vehicle_energy_forecast(cfg) {
                    debug!(
                        "{} protocol version override: consumed unparsable VehicleEnergyForecast 0x8008 locally and dropped before HU because request was raised {}.{} -> {}.{}",
                        get_name(proxy_type),
                        state.original.0,
                        state.original.1,
                        state.target.0,
                        state.target.1
                    );
                    return Ok(PacketAction::Drop);
                }

                return Ok(PacketAction::Forward);
            };

            let forecast =
                resolve_vehicle_energy_forecast_for_null_policy(proxy_type, parsed_forecast, cfg);

            maybe_publish_vehicle_energy_forecast_ws(proxy_type, forecast, &ws_event_tx);

            if map_album_art_ev_metadata_text_enabled(cfg) {
                maybe_update_album_art_ev_prefix_from_nav(
                    proxy_type,
                    forecast,
                    last_battery.clone(),
                )
                .await;
            }

            if let Some(state) = should_drop_override_induced_vehicle_energy_forecast(cfg) {
                debug!(
                    "{} protocol version override: consumed VehicleEnergyForecast 0x8008 locally and dropped before HU because request was raised {}.{} -> {}.{}",
                    get_name(proxy_type),
                    state.original.0,
                    state.original.1,
                    state.target.0,
                    state.target.1
                );
                return Ok(PacketAction::Drop);
            }

            return Ok(PacketAction::Forward);
        }

        // apply waze workaround / roundabout angle synthesis on navigation data:
        // check for channel and a specific packet header only. Each fix below is
        // gated independently so either can be enabled without the other.
        if (cfg.waze_lht_workaround || cfg.roundabout_angle_synthesis_enabled)
            && ch == pkt.channel
            && proxy_type == ProxyType::HeadUnit
            && pkt.payload[0] == 0x80
            && pkt.payload[1] == 0x06
            && pkt.payload[2] == 0x0A
        {
            if let Ok(mut msg) = NavigationState::parse_from_bytes(&data) {
                if cfg.waze_lht_workaround && msg.steps[0].maneuver.type_() == U_TURN_LEFT {
                    msg.steps[0]
                        .maneuver
                        .as_mut()
                        .unwrap()
                        .set_type(U_TURN_RIGHT);
                    info!(
                        "{} swapped U_TURN_LEFT to U_TURN_RIGHT",
                        get_name(proxy_type)
                    );

                    // rewrite payload to new message contents
                    pkt.payload = msg.write_to_bytes()?;
                    // inserting 2 bytes of message_id at the beginning
                    pkt.payload.insert(0, (message_id >> 8) as u8);
                    pkt.payload.insert(1, (message_id & 0xff) as u8);
                    return Ok(PacketAction::Forward);
                }

                if cfg.roundabout_angle_synthesis_enabled {
                    let mtype = msg.steps[0].maneuver.type_();
                    if mtype == ROUNDABOUT_ENTER_AND_EXIT_CW
                        || mtype == ROUNDABOUT_ENTER_AND_EXIT_CCW
                    {
                        if let Some(maneuver) = msg.steps[0].maneuver.as_mut() {
                            let exit_no = maneuver.roundabout_exit_number();

                            // Estimate entry-to-exit angle based on common roundabout layout
                            let angle = match exit_no {
                                1 => 45,
                                2 => 180,
                                3 => 270,
                                4 => 315,
                                _ => (exit_no * 60).min(340),
                            };

                            // Substitute maneuver type & insert target exit angle
                            if mtype == ROUNDABOUT_ENTER_AND_EXIT_CW {
                                maneuver.set_type(ROUNDABOUT_ENTER_AND_EXIT_CW_WITH_ANGLE);
                            } else {
                                maneuver.set_type(ROUNDABOUT_ENTER_AND_EXIT_CCW_WITH_ANGLE);
                            }
                            maneuver.set_roundabout_exit_angle(angle);

                            info!(
                                "{} substituted roundabout type {:?} with _WITH_ANGLE (exit_no={}, angle={})",
                                get_name(proxy_type), mtype, exit_no, angle
                            );

                            // rewrite payload to new message contents
                            pkt.payload = msg.write_to_bytes()?;
                            // inserting 2 bytes of message_id at the beginning
                            pkt.payload.insert(0, (message_id >> 8) as u8);
                            pkt.payload.insert(1, (message_id & 0xff) as u8);
                            return Ok(PacketAction::Forward);
                        }
                    }
                }
            }
            // end navigation service processing
            return Ok(PacketAction::Forward);
        }
    }

    // if configured, override max_unacked for matching audio channels
    if cfg.audio_max_unacked > 0
        && ctx.audio_channels.contains(&pkt.channel)
        && proxy_type == ProxyType::HeadUnit
    {
        match protos::MediaMessageId::from_i32(message_id).unwrap_or(MEDIA_MESSAGE_DATA) {
            m @ MEDIA_MESSAGE_CONFIG => {
                if let Ok(mut msg) = AudioConfig::parse_from_bytes(&data) {
                    // get previous/original value
                    let prev_val = msg.max_unacked();
                    // set new value
                    msg.set_max_unacked(cfg.audio_max_unacked.into());

                    info!(
                        "{} <yellow>{:?}</>: overriding max audio unacked from <b>{}</> to <b>{}</> for channel: <b>{:#04x}</>",
                        get_name(proxy_type),
                        m,
                        prev_val,
                        cfg.audio_max_unacked,
                        pkt.channel,
                    );

                    // FIXME: this code fragment is used multiple times
                    // rewrite payload to new message contents
                    pkt.payload = msg.write_to_bytes()?;
                    // inserting 2 bytes of message_id at the beginning
                    pkt.payload.insert(0, (message_id >> 8) as u8);
                    pkt.payload.insert(1, (message_id & 0xff) as u8);
                    return Ok(PacketAction::Forward);
                }
                // end processing
                return Ok(PacketAction::Forward);
            }
            _ => (),
        }
    }

    if cfg.bt_sco
        && cfg.bt_sco_media_bridge
        && proxy_type == ProxyType::MobileDevice
        && pkt.channel != 0
        && message_id == MEDIA_MESSAGE_CONFIG as i32
    {
        if let Ok(msg) = AudioConfig::parse_from_bytes(data) {
            bt_sco_media_bridge::notify_media_config(pkt.channel, &msg);
        }
    }

    // The HU acknowledges the DATA injected by the SCO media bridge with the bridge's own
    // session id. The phone never sent that data, so keep those ACKs away from it.
    if cfg.bt_sco
        && cfg.bt_sco_media_bridge
        && proxy_type == ProxyType::MobileDevice
        && flow == PacketFlow::ToEndpoint
        && pkt.channel != 0
        && message_id == MEDIA_MESSAGE_ACK as i32
        && bt_sco_media_bridge::consume_bridge_ack(pkt.channel, data)
    {
        return Ok(PacketAction::Drop);
    }

    if cfg.bt_sco
        && cfg.bt_sco_mic_bridge
        && proxy_type == ProxyType::MobileDevice
        && pkt.channel != 0
    {
        match protos::MediaMessageId::from_i32(message_id).unwrap_or(MEDIA_MESSAGE_DATA) {
            MEDIA_MESSAGE_DATA => {
                if let Some((sample_rate, channels, bits)) =
                    bt_sco_media_bridge::microphone_source_config(pkt.channel)
                {
                    // AA media DATA payload is: uint64 timestamp/PTS followed by PCM bytes.
                    if data.len() >= 8 {
                        let mic_pcm = &data[8..];
                        bt_sco::push_sco_uplink_pcm_from_aa_mic(
                            mic_pcm,
                            sample_rate,
                            channels,
                            bits,
                            cfg.bt_sco_mic_uplink_ring_capacity,
                        );
                    } else {
                        warn!(
                            "{} <blue>bt-sco mic bridge:</> DATA on mic channel <b>{:#04x}</> too short: {} bytes",
                            get_name(proxy_type),
                            pkt.channel,
                            data.len()
                        );
                    }
                }
            }
            MEDIA_MESSAGE_MICROPHONE_RESPONSE => {
                bt_sco_media_bridge::notify_microphone_response(pkt.channel, data);
            }
            _ => {}
        }
    }

    // tap media frames for debug streaming and map-album-art H.264 capture
    // (only on MobileDevice path = phone → HU direction).
    // H.264 album-art capture must not depend on an external media tap client;
    // if source=rust_h264 is active, reassemble media packets and feed the
    // selected injected display directly.
    let map_album_art_h264_active = crate::map_album_art_h264::is_active(cfg);
    let tap_media_active =
        tap_media && (ctx.media_dump_base_port.is_some() || !ctx.media_channels.is_empty());
    let overlay_active = proxy_type == ProxyType::MobileDevice
        && flow == PacketFlow::FromEndpoint
        && (pkt.flags & _CONTROL) == 0
        && crate::overlay::is_active_for_packet(
            pkt.channel,
            pkt.flags,
            &cfg.overlay_text_path,
            &cfg.overlay_font_path,
        );
    if proxy_type == ProxyType::MobileDevice
        && flow == PacketFlow::FromEndpoint
        && (pkt.flags & _CONTROL) == 0
        && !overlay_active
        && (pkt.flags & FRAME_TYPE_MASK) == (FRAME_TYPE_FIRST | FRAME_TYPE_LAST)
        && pkt.payload.len() >= 2
        && crate::overlay::is_registered_video_channel(pkt.channel)
    {
        crate::overlay::observe_codec_config(pkt.channel, &pkt.payload);
    }
    if proxy_type == ProxyType::MobileDevice
        && (tap_media || map_album_art_h264_active || overlay_active)
    {
        let was_multi_fragment = (pkt.flags & FRAME_TYPE_MASK) != FRAME_TYPE_MASK;
        match reassemble_media_packet(&mut ctx.media_fragments, pkt) {
            Some(frame_data) => {
                if !overlay_active
                    && frame_data.len() >= 2
                    && crate::overlay::is_registered_video_channel(pkt.channel)
                {
                    crate::overlay::observe_codec_config(pkt.channel, &frame_data);
                }
                if overlay_active
                    && !tap_media_active
                    && !map_album_art_h264_active
                    && frame_data.len() >= 2
                {
                    if let Some(ref hu_tx) = ctx.hu_tx {
                        crate::overlay::enqueue_video_media_message(
                            pkt.channel,
                            pkt.flags,
                            frame_data,
                            hu_tx.clone(),
                        );
                        return Ok(PacketAction::Drop);
                    }
                }
                let (out_frames, overlay_modified) = if overlay_active && frame_data.len() >= 2 {
                    crate::overlay::process_video_media_message(pkt.channel, frame_data)
                } else {
                    (vec![frame_data], false)
                };

                for out_frame in &out_frames {
                    if out_frame.len() < 2 {
                        continue;
                    }

                    if map_album_art_h264_active {
                        crate::map_album_art_h264::maybe_feed_media_frame(
                            cfg,
                            pkt.channel,
                            ctx.injected_media_profile_ids
                                .get(&pkt.channel)
                                .map(|id| id.as_str()),
                            out_frame,
                        );
                    }

                    if tap_media {
                        if let Some(sink) = media_sink_for_channel(ctx, pkt.channel).await {
                            // If video focus on this channel just came back to PROJECTED
                            // (HU-initiated via VideoFocusRequest, or the phone's own
                            // unsolicited indication), the phone is about to restart its
                            // encoder for this channel -- the same "fresh start" as a
                            // reconnect, just without one. Without this, a focus toggle
                            // produces the exact bug a reconnect used to: the next IDR
                            // gets treated as steady-state (seen_first_idr already true
                            // from earlier in this same session) and the preview is left
                            // with a single bare IDR -- often a black/loading frame.
                            let focus_msg_id = out_frame
                                .get(0..2)
                                .map(|b| u16::from_be_bytes([b[0], b[1]]));
                            if focus_msg_id == Some(MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16) {
                                if let Ok(notif) =
                                    VideoFocusNotification::parse_from_bytes(&out_frame[2..])
                                {
                                    if matches!(
                                        notif.focus(),
                                        VideoFocusMode::VIDEO_FOCUS_PROJECTED
                                            | VideoFocusMode::VIDEO_FOCUS_PROJECTED_NO_INPUT_FOCUS
                                    ) {
                                        sink.reset_for_new_session();
                                        info!(
                                            "{} media tap: ch {:#04x} video focus -> PROJECTED; next IDR treated as fresh session start",
                                            get_name(proxy_type),
                                            pkt.channel
                                        );
                                    }
                                }
                            }
                            tap_media_message(proxy_type, pkt, &sink, out_frame).await;
                        } else {
                            debug!(
                                "{} media tap: no sink registered for channel {:#04x}",
                                get_name(proxy_type),
                                pkt.channel
                            );
                        }
                    }
                }

                if overlay_active && (overlay_modified || was_multi_fragment) {
                    let first_chunk = DEFAULT_FIRST_FRAGMENT_PAYLOAD_BYTES;
                    let cont_chunk = openauto_continuation_fragment_payload_bytes(first_chunk);
                    let mut replacement_packets = Vec::new();
                    for out_frame in &out_frames {
                        let opts = PlainPayloadFragmentOptions {
                            channel: pkt.channel,
                            base_flags: pkt.flags,
                            first_fragment_payload_bytes: first_chunk,
                            continuation_fragment_payload_bytes: cont_chunk,
                            first_final_length: u32::try_from(out_frame.len()).ok(),
                        };
                        replacement_packets.extend(fragment_plain_payload(out_frame, opts));
                    }
                    return Ok(PacketAction::Replace(replacement_packets));
                }
            }
            None => {
                if overlay_active {
                    // Drop intermediate fragments while reassembling the video message;
                    // the complete (and possibly overlaid) message will be emitted on FRAME_TYPE_LAST.
                    return Ok(PacketAction::Drop);
                }
            }
        }
    }

    let control = protos::ControlMessageType::from_i32(message_id);

    if pkt.channel != 0 {
        // Non-zero channel AAP lifecycle/control frame.
        // Keep this separate from our custom vendor app-data parser.
        // The custom parser below does not inspect CONTROL flags or AAP control message ids.
        if pkt.payload.len() >= 2 && (pkt.flags & _CONTROL) == _CONTROL {
            let control_msg_id = u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]);

            if control_msg_id == MESSAGE_CHANNEL_OPEN_REQUEST as u16 {
                let req = match ChannelOpenRequest::parse_from_bytes(&pkt.payload[2..]) {
                    Ok(req) => req,
                    Err(e) => {
                        error!(
                            "{} failed to parse non-zero CHANNEL_OPEN_REQUEST on channel {:#04x}: {}",
                            get_name(proxy_type),
                            pkt.channel,
                            e
                        );
                        return Ok(PacketAction::Forward);
                    }
                };

                let service_id = req.service_id() as u8;
                let is_our_vendor_service = is_vendor_service_id(ctx, service_id);

                debug!(
                    "{} non-zero CHANNEL_OPEN_REQUEST channel={:#04x} priority={} service_id={} vendor_match={}",
                    get_name(proxy_type),
                    pkt.channel,
                    req.priority(),
                    service_id,
                    is_our_vendor_service,
                );

                if is_our_vendor_service {
                    let mut resp = ChannelOpenResponse::new();
                    resp.set_status(MessageStatus::STATUS_SUCCESS);

                    let payload = resp.write_to_bytes()?;
                    *pkt = build_control_reply_on_channel(
                        pkt.channel,
                        MESSAGE_CHANNEL_OPEN_RESPONSE,
                        payload,
                    );

                    mark_vendor_channel_open(ctx, pkt.channel);
                    let vec_event_runtime = VecTopicEventRuntime {
                        ws_event_tx: ws_event_tx.clone(),
                        script_registry: script_registry.clone(),
                    };
                    ensure_vendor_topic_event_bridge(ctx, pkt.channel, vec_event_runtime);

                    info!(
                        "{} accepted injected VEC open channel={:#04x} service_id={}; custom app messages will be handled locally",
                        get_name(proxy_type),
                        pkt.channel,
                        service_id,
                    );

                    return Ok(PacketAction::SendBack);
                }
            }
        }

        // Vendor-extension app-data is not an AAP control message, so it must be
        // intercepted before the generic non-zero-channel forward guard below.
        if is_vendor_channel(ctx, pkt.channel) {
            debug!(
                "{} intercepted VEC app-data packet channel=<b>{:#04x}</> len={} proxy_type={:?} state={:?}",
                get_name(proxy_type),
                pkt.channel,
                pkt.payload.len(),
                proxy_type,
                ctx.vendor_channel_states.get(&pkt.channel),
            );

            let vec_event_runtime = VecTopicEventRuntime {
                ws_event_tx: ws_event_tx.clone(),
                script_registry: script_registry.clone(),
            };
            return handle_vendor_channel_packet(pkt, ctx, vec_event_runtime).await;
        }

        let control_allowed_on_service_channel = (pkt.flags & _CONTROL) == _CONTROL
            && matches!(
                control,
                Some(MESSAGE_CHANNEL_OPEN_REQUEST | MESSAGE_CHANNEL_OPEN_RESPONSE)
            );

        if !control_allowed_on_service_channel {
            return Ok(PacketAction::Forward);
        }
    }

    // trying to obtain an Enum from message_id
    debug!(
        "message_id = {:04X}, {:?}, proxy_type: {:?}, flow: {:?}",
        message_id, control, proxy_type, flow
    );

    // parsing data
    match control.unwrap_or(MESSAGE_UNEXPECTED_MESSAGE) {
        MESSAGE_BYEBYE_REQUEST => {
            if cfg.stop_on_disconnect && proxy_type == ProxyType::MobileDevice {
                if let Ok(msg) = ByeByeRequest::parse_from_bytes(data) {
                    if msg.reason.unwrap_or_default() == USER_SELECTION.into() {
                        info!(
                        "{} <bold><blue>Disconnect</> option selected in Android Auto; auto-connect temporarily disabled",
                        get_name(proxy_type),
                    );
                        config.write().await.action_requested = Some(Stop);
                    }
                }
            }
        }
        MESSAGE_CHANNEL_OPEN_REQUEST => {
            let msg = match ChannelOpenRequest::parse_from_bytes(data) {
                Err(e) => {
                    error!(
                        "{} error parsing ChannelOpenRequest: {}, ignored!",
                        get_name(proxy_type),
                        e
                    );
                    return Ok(PacketAction::Forward);
                }
                Ok(msg) => msg,
            };

            let service_id = msg.service_id() as u8;

            if ctx.map_album_art_injector.media_playback_channel() == Some(service_id) {
                info!(
                    "{} map album art: MediaPlaybackStatusService channel open observed flow={:?} service_id/channel={:#04x}",
                    get_name(proxy_type),
                    flow,
                    service_id
                );
            }

            // BT real-HU passthrough owns its synthetic channel lifecycle locally.
            // Handle channel-0 opens here so the channel is marked active before
            // Bluetooth pairing messages arrive on the service channel.
            if let Some(action) =
                bt_maybe_handle_real_hu_passthrough_packet(proxy_type, pkt, ctx, cfg)?
            {
                return Ok(action);
            }

            // display code
            let injected = ctx.injected_service_ids.contains(&msg.service_id());
            let hu_known = ctx.hu_service_ids.contains(&msg.service_id());

            info!(
                "{} <blue>ChannelOpenRequest:</> flow={:?}, service_id=<b>{}</>, priority={}, injected={}, hu_known={}",
                get_name(proxy_type),
                flow,
                service_id,
                msg.priority(),
                injected,
                hu_known
            );

            if injected {
                if proxy_type == ProxyType::HeadUnit && flow == PacketFlow::ToEndpoint {
                    // Keep injected services hidden from HU: answer locally with success.
                    ctx.injected_channels.insert(service_id);

                    let mut response = ChannelOpenResponse::new();
                    response.set_status(MessageStatus::STATUS_SUCCESS);
                    let mut payload = response.write_to_bytes()?;
                    payload.insert(0, ((MESSAGE_CHANNEL_OPEN_RESPONSE as u16) >> 8) as u8);
                    payload.insert(1, ((MESSAGE_CHANNEL_OPEN_RESPONSE as u16) & 0xff) as u8);
                    pkt.payload = payload;

                    info!(
                        "{} <yellow>transparency:</> synthesized CHANNEL_OPEN_RESPONSE for injected service_id <b>{}</>; HU path suppressed",
                        get_name(proxy_type),
                        service_id
                    );

                    // handled=true => send this reply packet back to MD side only.
                    return Ok(PacketAction::SendBack);
                }
            }

            // VEC code
            info!(
                "{} <yellow>{:?}</>: received CHANNEL_OPEN_REQUEST for service_id=<b>{:#04x}</> vendor_match={}",
                get_name(proxy_type),
                control.unwrap(),
                service_id,
                is_vendor_service_id(ctx, service_id),
            );

            // If the phone sends the synthetic vendor open as a normal channel-0
            // CHANNEL_OPEN_REQUEST, catch it in the proxy context that owns
            // vendor_service_ids. In current DHU traces the phone uses channel 0x08,
            // but real phones/HUs may use channel 0 for this control message.
            if is_vendor_service_id(ctx, service_id) {
                let mut response = ChannelOpenResponse::new();
                response.set_status(MessageStatus::STATUS_SUCCESS);

                let payload: Vec<u8> = response.write_to_bytes()?;
                *pkt = build_control_reply(MESSAGE_CHANNEL_OPEN_RESPONSE, payload);

                ensure_vendor_channel_open(ctx, service_id);
                let vec_event_runtime = VecTopicEventRuntime {
                    ws_event_tx: ws_event_tx.clone(),
                    script_registry: script_registry.clone(),
                };
                ensure_vendor_topic_event_bridge(ctx, service_id, vec_event_runtime);

                info!(
                    "{} <yellow>{:?}</>: accepted channel-0 open for injected VEC service_id=<b>{:#04x}</>; replying locally",
                    get_name(proxy_type),
                    control.unwrap(),
                    service_id,
                );

                return Ok(PacketAction::SendBack);
            }
        }
        MESSAGE_SERVICE_DISCOVERY_RESPONSE => {
            let mut msg = match ServiceDiscoveryResponse::parse_from_bytes(data) {
                Err(e) => {
                    error!(
                        "{} error parsing SDR: {}, ignored!",
                        get_name(proxy_type),
                        e
                    );
                    return Ok(PacketAction::Forward);
                }
                Ok(msg) => msg,
            };

            // Strip the BluetoothService payload (not the whole service entry) so
            // Android does not lock the AA session into Car-Kit/HFP-only audio
            // routing. Combined with bt_a2dp_sink_registration in bluetooth.rs,
            // this leaves the vehicle's own Bluetooth media audio untouched.
            // See GH issue #126.
            if cfg.bt_a2dp_sink_enabled {
                for service in msg.services.iter_mut() {
                    service.bluetooth_service = protobuf::MessageField::none();
                }
                info!(
                    "{} bt_a2dp_sink_enabled: stripped BluetoothService from SDR",
                    get_name(proxy_type)
                );
            }

            // Keep a semantic channel map for pkt_debug filters. This is updated
            // again after SDR rewriting/injected services below.
            update_debug_channel_kinds(ctx, &msg);

            if let Some(svc) = msg
                .services
                .iter()
                .find(|svc| !svc.sensor_source_service.sensors.is_empty())
            {
                ctx.sensors = Some(svc.sensor_source_service.sensors.clone());
            }

            if proxy_type == ProxyType::HeadUnit {
                ctx.hu_service_ids = msg.services.iter().map(|s| s.id()).collect();
            }

            if cfg.bt_sco && cfg.bt_sco_media_bridge && proxy_type == ProxyType::MobileDevice {
                if let Some((bridge_channel, acfg, audio_type, score)) =
                    choose_bt_sco_media_bridge_sink(&msg, cfg.bt_sco_media_bridge_audio_type)
                {
                    if let Some(tx) = ctx.hu_tx.clone() {
                        bt_sco_media_bridge::init_or_update(tx);
                        bt_sco_media_bridge::set_target_channel(
                            bridge_channel,
                            acfg.sample_rate,
                            acfg.channels,
                            acfg.bits,
                            cfg.bt_sco_media_bridge_gain_percent,
                            cfg.bt_sco_media_bridge_limiter,
                            cfg.bt_sco_media_bridge_start_existing,
                            cfg.bt_sco_media_bridge_start_on_first_audio,
                            cfg.bt_sco_media_bridge_audio_peak_threshold,
                            cfg.bt_sco_media_bridge_start_timeout_ms,
                            cfg.bt_sco_media_bridge_stop_existing_on_disconnect,
                            cfg.bt_sco_media_bridge_fixed_cadence,
                            cfg.bt_sco_media_bridge_cadence_ms,
                            cfg.bt_sco_media_bridge_jitter_buffer_ms,
                        );
                        info!(
                            "{} <blue>bt-sco media bridge:</> selected PCM sink channel=<b>{:#04x}</> ({:?}, {}Hz, {}ch, {}bit, preference={}, gain={}%, limiter={}, resampler={}, start_existing={}, start_on_first_audio={}, peak_threshold={}, start_timeout={}ms, stop_on_disconnect={}, fixed_cadence={}ms/{}, jitter_buffer={}ms, score={})",
                            get_name(proxy_type),
                            bridge_channel,
                            audio_type,
                            acfg.sample_rate,
                            acfg.channels,
                            acfg.bits,
                            cfg.bt_sco_media_bridge_audio_type,
                            cfg.bt_sco_media_bridge_gain_percent,
                            cfg.bt_sco_media_bridge_limiter,
                            cfg.bt_sco_media_bridge_resampler,
                            cfg.bt_sco_media_bridge_start_existing,
                            cfg.bt_sco_media_bridge_start_on_first_audio,
                            cfg.bt_sco_media_bridge_audio_peak_threshold,
                            cfg.bt_sco_media_bridge_start_timeout_ms,
                            cfg.bt_sco_media_bridge_stop_existing_on_disconnect,
                            cfg.bt_sco_media_bridge_cadence_ms,
                            cfg.bt_sco_media_bridge_fixed_cadence,
                            cfg.bt_sco_media_bridge_jitter_buffer_ms,
                            score
                        );
                    } else {
                        warn!(
                            "{} <blue>bt-sco media bridge:</> cannot start, HU tx is missing",
                            get_name(proxy_type)
                        );
                    }
                } else {
                    warn!(
                        "{} <blue>bt-sco media bridge:</> no usable PCM media sink found in SDR",
                        get_name(proxy_type)
                    );
                }
            }

            if cfg.bt_sco && cfg.bt_sco_mic_bridge && proxy_type == ProxyType::MobileDevice {
                if let Some((mic_channel, acfg, score)) = choose_bt_sco_microphone_source(&msg) {
                    if let Some(tx) = ctx.hu_tx.clone() {
                        bt_sco_media_bridge::init_or_update(tx);
                        bt_sco_media_bridge::set_microphone_source(
                            mic_channel,
                            acfg.sample_rate,
                            acfg.channels,
                            acfg.bits,
                            cfg.bt_sco_mic_request,
                        );
                        info!(
                            "{} <blue>bt-sco mic bridge:</> selected PCM microphone source channel=<b>{:#04x}</> ({}Hz, {}ch, {}bit, score={}, request={})",
                            get_name(proxy_type),
                            mic_channel,
                            acfg.sample_rate,
                            acfg.channels,
                            acfg.bits,
                            score,
                            cfg.bt_sco_mic_request
                        );
                    } else {
                        warn!(
                            "{} <blue>bt-sco mic bridge:</> cannot start, tx is missing",
                            get_name(proxy_type)
                        );
                    }
                } else {
                    warn!(
                        "{} <blue>bt-sco mic bridge:</> no usable PCM media_source/microphone source found in SDR",
                        get_name(proxy_type)
                    );
                }
            }

            // SDR rewriting is HeadUnit-only; MobileDevice sees SDR read-only (for channel map above)
            if proxy_type == ProxyType::MobileDevice {
                return Ok(PacketAction::Forward);
            }

            // Global DPI is a coarse legacy override for the MAIN AA display only.
            // Per-display SDR UI density overrides handle cluster/aux/custom display DPI.
            if cfg.dpi > 0 {
                if let Some(svc) = msg.services.iter_mut().find(|svc| {
                    svc.media_sink_service.display_type() == DisplayType::DISPLAY_TYPE_MAIN
                        && !svc.media_sink_service.video_configs.is_empty()
                }) {
                    for video_cfg in svc
                        .media_sink_service
                        .as_mut()
                        .unwrap()
                        .video_configs
                        .iter_mut()
                    {
                        let prev_density = video_cfg.density();
                        let prev_real_density = video_cfg.real_density();
                        video_cfg.set_density(cfg.dpi.into());
                        video_cfg.set_real_density(cfg.dpi.into());
                        info!(
                            "{} <yellow>{:?}</>: replacing MAIN DPI values: density <b>{}</> -> <b>{}</>, real_density <b>{}</> -> <b>{}</>",
                            get_name(proxy_type),
                            control.unwrap(),
                            prev_density,
                            cfg.dpi,
                            prev_real_density,
                            cfg.dpi
                        );
                    }
                }
            }

            // disable tts sink
            if cfg.disable_tts_sink {
                while let Some(svc) = msg.services.iter_mut().find(|svc| {
                    !svc.media_sink_service.audio_configs.is_empty()
                        && svc.media_sink_service.audio_type() == AUDIO_STREAM_GUIDANCE
                }) {
                    svc.media_sink_service
                        .as_mut()
                        .unwrap()
                        .set_audio_type(AUDIO_STREAM_SYSTEM_AUDIO);
                }
                info!(
                    "{} <yellow>{:?}</>: TTS sink disabled",
                    get_name(proxy_type),
                    control.unwrap(),
                );
            }

            // disable media sink
            if cfg.disable_media_sink {
                msg.services
                    .retain(|svc| svc.media_sink_service.audio_type() != AUDIO_STREAM_MEDIA);
                info!(
                    "{} <yellow>{:?}</>: media sink disabled",
                    get_name(proxy_type),
                    control.unwrap(),
                );
            }

            // save all audio sink channels in context
            if cfg.audio_max_unacked > 0 {
                for svc in msg
                    .services
                    .iter()
                    .filter(|svc| !svc.media_sink_service.audio_configs.is_empty())
                {
                    ctx.audio_channels.push(svc.id() as u8);
                }
                info!(
                    "{} <blue>media_sink_service:</> channels: <b>{:02x?}</>",
                    get_name(proxy_type),
                    ctx.audio_channels
                );
            }

            crate::night_mode::session_started();
            if proxy_type == ProxyType::HeadUnit {
                ctx.hu_sensor_channel = msg
                    .services
                    .iter()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                    .map(|svc| svc.id() as u8);
            }

            // save sensor channel in context
            if cfg.ev
                || cfg.video_in_motion
                || cfg.odometer
                || cfg.collect_speed
                || cfg.collect_location
                || cfg.tire_pressure
                || cfg.night_mode != NightMode::Off
            {
                if let Some(svc) = msg
                    .services
                    .iter()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    // set in local context
                    ctx.sensor_channel = Some(svc.id() as u8);
                    // set in REST server context for remote EV requests
                    let mut sc_lock = sensor_channel.lock().await;
                    *sc_lock = Some(svc.id() as u8);

                    info!(
                        "{} <blue>sensor_source_service</> channel is: <b>{:#04x}</>",
                        get_name(proxy_type),
                        svc.id() as u8
                    );

                    if cfg.collect_location && proxy_type == ProxyType::HeadUnit {
                        let has_location = svc
                            .sensor_source_service
                            .sensors
                            .iter()
                            .any(|s| s.sensor_type() == SensorType::SENSOR_LOCATION);
                        if has_location {
                            info!(
                                "{} collect_location: HU advertises a LOCATION sensor",
                                get_name(proxy_type)
                            );
                        } else {
                            warn!(
                                "{} collect_location is enabled but the HU does not advertise a LOCATION sensor, no location data will be published",
                                get_name(proxy_type)
                            );
                        }
                    }
                }
            }

            // save input source channel
            if let Some(svc) = msg
                .services
                .iter()
                .find(|svc| svc.input_source_service.is_some())
            {
                ctx.input_channel = Some(svc.id() as u8);
                let mut ic_lock = input_channel.lock().await;
                *ic_lock = Some(svc.id() as u8);
                info!(
                    "{} <blue>input_source_service</> channel is: <b>{:#04x}</>",
                    get_name(proxy_type),
                    svc.id() as u8
                );
            }

            // Synthetic navigation_status_service for HUs that do not advertise one (e.g. the
            // GAC Aion head unit): without it the phone never sends VehicleEnergyForecast.
            if cfg.inject_navigation_status
                && !msg
                    .services
                    .iter()
                    .any(|svc| svc.navigation_status_service.is_some())
            {
                let service_id = msg.services.iter().map(|svc| svc.id()).max().unwrap_or(0) + 1;
                let mut nav = NavigationStatusService::new();
                nav.set_minimum_interval_ms(500);
                nav.set_type(navigation_status_service::InstrumentClusterType::ENUM);
                let mut service = Service::new();
                service.set_id(service_id);
                service.navigation_status_service = Some(nav).into();
                msg.services.push(service);

                ctx.injected_service_ids.insert(service_id);
                ctx.injected_channels.insert(service_id as u8);
                ctx.injected_nav_channel = Some(service_id as u8);
                ctx.nav_channel = Some(service_id as u8);

                info!(
                    "{} <yellow>{:?}</>: injected <blue>navigation_status_service</> id=<b>{:#04x}</> (HU has none)",
                    get_name(proxy_type),
                    control.unwrap(),
                    service_id as u8
                );
            }

            // Save navigation channel in context when any feature needs to inspect it.
            // Protocol-version-induced VehicleEnergyForecast dropping is always armed
            // when protocol override is enabled, but it only actually drops if the
            // current HU request was raised by the override state.
            let needs_navigation_status_channel = cfg.waze_lht_workaround
                || cfg.roundabout_angle_synthesis_enabled
                || map_album_art_ev_metadata_text_enabled(cfg)
                || cfg.protocol_version_override_enabled;

            if needs_navigation_status_channel {
                if let Some(svc) = msg
                    .services
                    .iter()
                    .find(|svc| svc.navigation_status_service.is_some())
                {
                    // set in local context
                    ctx.nav_channel = Some(svc.id() as u8);

                    info!(
                        "{} <blue>navigation_status_service</> channel is: <b>{:#04x}</>",
                        get_name(proxy_type),
                        svc.id() as u8
                    );
                }
            }

            // remove tap restriction by removing SENSOR_SPEED
            if cfg.remove_tap_restriction && !cfg.collect_speed {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .sensors
                        .retain(|s| s.sensor_type() != SENSOR_SPEED);
                }
            }

            // video_in_motion: strip motion-related sensors from SDR capabilities
            // and downgrade location_characterization so AA cannot cross-validate
            if cfg.video_in_motion {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    // Remove sensor types that reveal vehicle motion.
                    // Keep DRIVING_STATUS, GEAR, PARKING_BRAKE, LOCATION (we spoof those)
                    // but remove the ones that are harder to spoof consistently per-HU.
                    let sensors_to_strip = [
                        SENSOR_ACCELEROMETER_DATA,
                        SENSOR_GYROSCOPE_DATA,
                        SENSOR_DEAD_RECKONING_DATA,
                        SENSOR_SPEED,
                    ];
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .sensors
                        .retain(|s| !sensors_to_strip.contains(&s.sensor_type()));

                    // Reset location_characterization to RAW_GPS_ONLY (256).
                    // This tells AA the HU does NOT fuse wheel speed, gyroscope,
                    // accelerometer, or dead reckoning into position fixes, so AA
                    // will not expect those signals for cross-validation.
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .set_location_characterization(256); // RAW_GPS_ONLY

                    info!(
                        "{} <yellow>{:?}</> video_in_motion: stripped motion sensors from SDR, location_characterization=RAW_GPS_ONLY",
                        get_name(proxy_type),
                        control.unwrap(),
                    );
                }
            }

            // enabling developer mode
            if cfg.developer_mode {
                msg.set_make(DHU_MAKE.into());
                msg.set_model(DHU_MODEL.into());
                msg.set_head_unit_make(DHU_MAKE.into());
                msg.set_head_unit_model(DHU_MODEL.into());
                if let Some(info) = msg.headunit_info.as_mut() {
                    info.set_make(DHU_MAKE.into());
                    info.set_model(DHU_MODEL.into());
                    info.set_head_unit_make(DHU_MAKE.into());
                    info.set_head_unit_model(DHU_MODEL.into());
                }
                info!(
                    "{} <yellow>{:?}</>: enabling developer mode",
                    get_name(proxy_type),
                    control.unwrap(),
                );
            }

            if cfg.remove_bluetooth {
                msg.services.retain(|svc| svc.bluetooth_service.is_none());
            }

            if cfg.remove_wifi {
                msg.services
                    .retain(|svc| svc.wifi_projection_service.is_none());
            }

            // Must run after remove_bluetooth so the synthetic service is not stripped.
            // This mode only supports phones already paired to the real HU Bluetooth device.
            bt_add_real_hu_passthrough_service(proxy_type, ctx, &mut msg, cfg);

            // EV routing features
            if cfg.ev {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    info!(
                        "{} <yellow>{:?}</>: adding <b><green>EV</> features...",
                        get_name(proxy_type),
                        control.unwrap(),
                    );

                    // add VEHICLE_ENERGY_MODEL_DATA sensor
                    let mut sensor = Sensor::new();
                    sensor.set_sensor_type(SENSOR_VEHICLE_ENERGY_MODEL_DATA);
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .sensors
                        .push(sensor);

                    // set FUEL_TYPE
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .supported_fuel_types = vec![FuelType::FUEL_TYPE_ELECTRIC.into()];

                    // supported connector types
                    let connectors: Vec<EnumOrUnknown<EvConnectorType>> =
                        match &cfg.ev_connector_types.0 {
                            Some(types) => types.iter().map(|&t| t.into()).collect(),
                            None => {
                                vec![EvConnectorType::EV_CONNECTOR_TYPE_MENNEKES.into()]
                            }
                        };
                    info!(
                        "{} <yellow>{:?}</>: EV connectors: {:?}",
                        get_name(proxy_type),
                        control.unwrap(),
                        connectors,
                    );
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .supported_ev_connector_types = connectors;
                }

                // check if we have some battery logger configured
                if let Some(path) = &cfg.ev_battery_logger {
                    // start EV battery logger if needed
                    ctx.ev_tx
                        .send(EvTaskCommand::Start(path.to_string()))
                        .await?;
                }
            }

            // Night mode sensor (night_mode.rs), for head units without a light sensor
            if cfg.night_mode != NightMode::Off {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    let sensors = &mut svc.sensor_source_service.as_mut().unwrap().sensors;
                    if sensors
                        .iter()
                        .any(|s| s.sensor_type() == SensorType::SENSOR_NIGHT_MODE)
                    {
                        info!(
                            "{} <yellow>{:?}</>: the head unit has a NIGHT_MODE sensor, night_mode = {} overrides it",
                            get_name(proxy_type),
                            control.unwrap(),
                            cfg.night_mode
                        );
                    } else {
                        info!(
                            "{} <yellow>{:?}</>: adding <b><green>NIGHT_MODE</> sensor (night_mode = {})...",
                            get_name(proxy_type),
                            control.unwrap(),
                            cfg.night_mode
                        );
                        let mut sensor = Sensor::new();
                        sensor.set_sensor_type(SensorType::SENSOR_NIGHT_MODE);
                        sensors.push(sensor);
                    }
                }
            }

            // Odometer sensor
            if cfg.odometer {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    info!(
                        "{} <yellow>{:?}</>: adding <b><green>ODOMETER</> sensor...",
                        get_name(proxy_type),
                        control.unwrap(),
                    );
                    let mut sensor = Sensor::new();
                    sensor.set_sensor_type(SENSOR_ODOMETER);
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .sensors
                        .push(sensor);
                }
            }

            // Tire pressure sensor
            if cfg.tire_pressure {
                if let Some(svc) = msg
                    .services
                    .iter_mut()
                    .find(|svc| !svc.sensor_source_service.sensors.is_empty())
                {
                    info!(
                        "{} <yellow>{:?}</>: adding <b><green>TIRE_PRESSURE</> sensor...",
                        get_name(proxy_type),
                        control.unwrap(),
                    );
                    let mut sensor = Sensor::new();
                    sensor.set_sensor_type(SENSOR_TIRE_PRESSURE_DATA);
                    svc.sensor_source_service
                        .as_mut()
                        .unwrap()
                        .sensors
                        .push(sensor);
                }
            }

            match sdr_ui::process_service_discovery_response(&mut msg, cfg).await {
                Ok(summary) => {
                    info!(
                        "{} <blue>SDR UI:</> vehicle=<b>{}</> ({}) profile_enabled={} phone_profile_enabled={} patch_applied={} patch_count={}",
                        get_name(proxy_type),
                        summary.vehicle_id,
                        summary.vehicle_name,
                        summary.vehicle_profile_enabled,
                        summary.phone_profile_enabled,
                        summary.patch_applied,
                        summary.patch_count,
                    );
                }
                Err(e) => {
                    warn!(
                        "{} <blue>SDR UI:</> failed to process overrides; forwarding original UI config: {:#}",
                        get_name(proxy_type),
                        e
                    );
                }
            }

            // Inject after SDR UI processing so configured margins are authoritative.
            // SDR overrides only apply to HU-advertised services; injected profiles
            // retain the margins from inject-displays.toml.
            let injected_displays = add_display_services(&mut msg, cfg);
            if !injected_displays.is_empty() {
                let mut added_service_count = 0usize;
                for injected in &injected_displays {
                    ctx.injected_service_ids.insert(injected.media_service_id);
                    ctx.injected_channels
                        .insert(injected.media_service_id as u8);
                    ctx.injected_media_display
                        .insert(injected.media_service_id as u8, injected.display_type);
                    ctx.injected_media_profile_ids.insert(
                        injected.media_service_id as u8,
                        injected.inject_display_id.clone(),
                    );
                    added_service_count += 1;

                    if let Some(input_service_id) = injected.input_service_id {
                        ctx.injected_service_ids.insert(input_service_id);
                        ctx.injected_channels.insert(input_service_id as u8);
                        ctx.injected_input_channels.insert(input_service_id as u8);
                        added_service_count += 1;
                    }
                }
                info!(
                    "{} <yellow>{:?}</>: injected <b>{}</> display service(s)",
                    get_name(proxy_type),
                    control.unwrap(),
                    added_service_count,
                );
                info!(
                    "{} <blue>injected service ids:</> <b>{:?}</>",
                    get_name(proxy_type),
                    ctx.injected_service_ids
                );
            }

            // add vendor channel as extra, do not touch existing HU channels
            // this must be last entry do not replace
            if cfg.add_vendor_channel {
                let already_present = has_vendor_extension_service(&msg);

                info!(
                    "{} SDR_TRACE add_vendor_channel requested; already_present={} current_ids={:?}",
                    get_name(proxy_type),
                    already_present,
                    msg.services.iter().map(|svc| svc.id()).collect::<Vec<_>>()
                );

                if let Some(service_id) = add_vendor_extension_service(&mut msg, ctx) {
                    info!(
                        "{} <yellow>{:?}</>: added extra <blue>vendor_extension_service</> id=<b>{:#04x}</> name=<b>{}</> package=<b>{}</>",
                        get_name(proxy_type),
                        control.unwrap(),
                        service_id,
                        OUR_COMPANION_SERVICE_NAME,
                        OUR_COMPANION_PACKAGE,
                    );
                }
            }

            // Refresh channel kinds after all SDR mutations, especially after adding
            // injected vendor/display services.
            update_debug_channel_kinds(ctx, &msg);
            update_map_album_art_media_playback_channel_from_sdr(proxy_type, ctx, &msg);
            crate::overlay::register_video_channels_from_sdr(
                &mut msg,
                cfg.overlay_enabled,
                &cfg.overlay_text_path,
                &cfg.overlay_font_path,
                cfg.overlay_hw_accel,
                &cfg.overlay_v4l2_decoder,
                &cfg.overlay_v4l2_encoder,
                &ctx.injected_media_profile_ids,
            );
            let outputs = crate::overlay::register_drm_outputs_from_sdr(
                &msg,
                cfg,
                &ctx.injected_media_profile_ids,
            );
            // Only once, even if the car repeats its service discovery response.
            if ctx.touch_clock.is_none() && outputs.iter().any(|o| o.profile.touch_enabled) {
                if let Some(tx) = &ctx.hu_tx {
                    let clock = Arc::new(crate::touch::TouchClock::default());
                    let input_channels = injected_displays
                        .iter()
                        .filter_map(|display| {
                            Some((
                                display.media_service_id as u8,
                                display.input_service_id? as u8,
                            ))
                        })
                        .collect();
                    crate::touch::spawn_for_session(&outputs, &input_channels, tx, &clock);
                    ctx.touch_clock = Some(clock);
                }
            }

            // Populate media tap channels from the final rewritten SDR. Ports are opened
            // lazily and only for the media sinks actually present in this SDR.
            let media_sink_count = ctx.media_sinks.lock().await.len();
            debug!(
                "{} SDR handling: media_sinks.len()={} media_channels.len()={}",
                get_name(proxy_type),
                media_sink_count,
                ctx.media_channels.len()
            );
            populate_media_tap_channels_by_order(proxy_type, ctx, &msg).await;

            info!(
                "{} vendor_service_ids now = {:?}",
                get_name(proxy_type),
                ctx.vendor_service_ids
            );

            info!(
                "{} final SDR service ids: {:?}",
                get_name(proxy_type),
                msg.services.iter().map(|s| s.id()).collect::<Vec<_>>()
            );

            debug!(
                "{} SDR after changes: {}",
                get_name(proxy_type),
                protobuf::text_format::print_to_string_pretty(&msg)
            );

            update_last_service_discovery_response(
                proxy_type,
                &last_service_discovery_response,
                &msg,
            )
            .await;

            // rewrite payload to new message contents
            pkt.payload = msg.write_to_bytes()?;
            // inserting 2 bytes of message_id at the beginning
            pkt.payload.insert(0, (message_id >> 8) as u8);
            pkt.payload.insert(1, (message_id & 0xff) as u8);
        }
        MESSAGE_SERVICE_DISCOVERY_UPDATE => {
            if let Ok(msg) = ServiceDiscoveryUpdate::parse_from_bytes(data) {
                if let Some(service) = msg.service.as_ref() {
                    let sid = service.id();
                    if service.media_playback_service.is_some() {
                        if let Ok(channel) = u8::try_from(sid) {
                            info!(
                                "{} map album art: SDU MediaPlaybackStatusService channel/service_id resolved as {:#04x}",
                                get_name(proxy_type),
                                channel
                            );
                            ctx.map_album_art_injector
                                .set_media_playback_channel(Some(channel));
                        }
                    }
                    let injected = ctx.injected_service_ids.contains(&sid);
                    let hu_advertised = ctx.hu_service_ids.contains(&sid);

                    info!(
                        "{} <blue>SDU:</> flow={:?}, service_id=<b>{}</>, injected={}, hu_advertised={}",
                        get_name(proxy_type),
                        flow,
                        sid,
                        injected,
                        hu_advertised
                    );

                    if proxy_type == ProxyType::HeadUnit && flow == PacketFlow::FromEndpoint {
                        ctx.hu_service_ids.insert(sid);
                    }
                } else {
                    info!(
                        "{} <blue>SDU:</> flow={:?}, no service payload",
                        get_name(proxy_type),
                        flow
                    );
                }
            }
        }
        _ => return Ok(PacketAction::Forward),
    };

    Ok(PacketAction::Forward)
}

pub async fn send_key_event(tx: Sender<Packet>, input_ch: u8, keycode: u32) -> Result<()> {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;

    // Helper to build one InputReport (down=true or down=false)
    let build_pkt = |ch: u8, down: bool, flags: u8| -> Packet {
        let mut key = crate::mitm::protos::key_event::Key::new();
        key.set_keycode(keycode);
        key.set_down(down);
        key.set_metastate(0);
        key.set_longpress(false);

        let mut key_event = KeyEvent::new();
        key_event.keys.push(key);

        let mut report = InputReport::new();
        report.set_timestamp(now_us);
        report.key_event = protobuf::MessageField::some(key_event);

        let mut payload = report.write_to_bytes().expect("serialize InputReport");
        let msg_id = INPUT_MESSAGE_INPUT_REPORT as u16;
        payload.insert(0, (msg_id >> 8) as u8);
        payload.insert(1, (msg_id & 0xff) as u8);

        Packet {
            channel: ch,
            flags,
            final_length: None,
            payload,
        }
    };

    // Send key DOWN
    tx.send(build_pkt(
        input_ch,
        true,
        ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
    ))
    .await?;
    info!("mitm/web: injecting key DOWN (keycode={})", keycode);

    // Send key UP
    tx.send(build_pkt(
        input_ch,
        false,
        ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
    ))
    .await?;
    info!("mitm/web: injecting key UP (keycode={})", keycode);

    Ok(())
}

/// Injects a rotary dial turn event into the input channel.
/// delta: positive = clockwise, negative = counterclockwise
/// Per AAP spec: absolute value of 1 = single UI step, scales linearly
pub async fn send_rotary_event(tx: Sender<Packet>, input_ch: u8, delta: i32) -> Result<()> {
    let now_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;

    let mut rel = relative_event::Rel::new();
    rel.set_keycode(KeyCode::KEYCODE_ROTARY_CONTROLLER as u32);
    rel.set_delta(delta);

    let mut rel_event = RelativeEvent::new();
    rel_event.data.push(rel);

    let mut report = InputReport::new();
    report.set_timestamp(now_us);
    report.relative_event = protobuf::MessageField::some(rel_event);

    let mut payload = report.write_to_bytes()?;
    let msg_id = InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16;
    payload.insert(0, (msg_id >> 8) as u8);
    payload.insert(1, (msg_id & 0xff) as u8);

    let pkt = Packet {
        channel: input_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };

    tx.send(pkt).await?;
    info!("mitm/web: injecting ROTARY delta={}", delta);

    Ok(())
}

/// Inject a key input event on AA input channel.
/// FIXME: make single function from this and send_key_event above
pub async fn send_input_key(
    tx: Sender<Packet>,
    input_ch: u8,
    keycode: u32,
    down: bool,
    longpress: bool,
) -> Result<()> {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;

    let mut key = key_event::Key::new();
    key.set_keycode(keycode);
    key.set_down(down);
    key.set_metastate(0);
    key.set_longpress(longpress);

    let mut key_event = KeyEvent::new();
    key_event.keys.push(key);

    let mut input = InputReport::new();
    input.set_timestamp(ts);
    input.key_event = Some(key_event).into();

    let mut payload: Vec<u8> = input.write_to_bytes()?;
    payload.insert(0, ((INPUT_MESSAGE_INPUT_REPORT as u16) >> 8) as u8);
    payload.insert(1, ((INPUT_MESSAGE_INPUT_REPORT as u16) & 0xff) as u8);

    let pkt = Packet {
        channel: input_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!(
        "mitm/web: injecting INPUT_REPORT key packet (keycode={}, down={}, longpress={})...",
        keycode, down, longpress
    );

    Ok(())
}

/// Inject toll card presence data via sensor batch.
pub async fn send_toll_card(
    tx: Sender<Packet>,
    sensor_ch: u8,
    is_card_present: bool,
) -> Result<()> {
    let mut msg = SensorBatch::new();
    let mut toll = TollCardData::new();
    toll.set_is_card_present(is_card_present);
    msg.toll_card_data.push(toll);

    // creating back binary data for sending
    let mut payload: Vec<u8> = msg.write_to_bytes()?;
    // add SENSOR header
    payload.insert(0, ((SENSOR_MESSAGE_BATCH as u16) >> 8) as u8);
    payload.insert(1, ((SENSOR_MESSAGE_BATCH as u16) & 0xff) as u8);

    let pkt = Packet {
        channel: sensor_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!(
        "mitm/web: injecting TOLL_CARD_DATA packet (is_card_present={})...",
        is_card_present
    );

    Ok(())
}

/// Send a ByeByeRequest on the control channel (channel 0) to the phone,
/// requesting a clean AA session teardown with reason USER_SELECTION.
pub async fn send_byebye(tx: Sender<Packet>) -> Result<()> {
    let mut msg = ByeByeRequest::new();
    msg.set_reason(ByeByeReason::USER_SELECTION);

    let mut payload: Vec<u8> = msg.write_to_bytes()?;
    // prepend 2-byte message_id for MESSAGE_BYEBYE_REQUEST (= 15 = 0x000F)
    let msg_id = ControlMessageType::MESSAGE_BYEBYE_REQUEST as u16;
    payload.insert(0, (msg_id >> 8) as u8);
    payload.insert(1, (msg_id & 0xff) as u8);

    let pkt = Packet {
        channel: 0,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!("mitm: Sending ByeByeRequest (USER_SELECTION) to phone...");
    Ok(())
}

/// Pushes a runtime margin/inset update to the phone on an active video channel,
/// via UpdateUiConfigRequest (wire ID 0x800A, HU->Phone). This is the same message
/// type used inbound at 0x8009 (Phone->HU) -- only the wire ID differs by direction.
/// Fire-and-forget: the phone does not reply to this message.
pub async fn send_ui_config_update(
    tx: Sender<Packet>,
    video_ch: u8,
    config: AdditionalVideoConfig,
) -> Result<()> {
    let mut req = UpdateUiConfigRequest::new();
    req.config = Some(config).into();

    let mut payload = req.write_to_bytes()?;
    let msg_id = MediaMessageId::MEDIA_MESSAGE_UPDATE_UI_CONFIG_REPLY as u16; // 0x800A outbound
    payload.insert(0, (msg_id >> 8) as u8);
    payload.insert(1, (msg_id & 0xff) as u8);

    let pkt = Packet {
        channel: video_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!(
        "mitm/web: pushed live UI config update on video channel {:#04x}",
        video_ch
    );
    Ok(())
}

pub async fn send_odometer_data(
    tx: Sender<Packet>,
    sensor_ch: u8,
    data: OdometerData,
    last_odometer: Arc<RwLock<Option<OdometerData>>>,
    ws_event_tx: BroadcastSender<ServerEvent>,
) -> Result<()> {
    let mut msg = SensorBatch::new();

    let mut od = protos::OdometerData::new();
    // kms_e1 stores kilometers in tenths (0.1 km resolution), so multiply by 10
    od.kms_e1 = Some((data.odometer_km * 10.0).round() as i32);
    if let Some(trip) = data.trip_km {
        od.trip_kms_e1 = Some((trip * 10.0).round() as i32);
    }

    let od_json = serde_json::json!({
        "kms": od.kms_e1,
        "trip_kms": od.trip_kms_e1,
    });

    msg.odometer_data.push(od);

    let payload = od_json.to_string();

    //Send to ws
    let _ = ws_event_tx.send(ServerEvent {
        topic: "odometer".to_string(),
        payload: payload,
    });

    let mut payload: Vec<u8> = msg.write_to_bytes()?;
    payload.insert(0, ((SENSOR_MESSAGE_BATCH as u16) >> 8) as u8);
    payload.insert(1, ((SENSOR_MESSAGE_BATCH as u16) & 0xff) as u8);

    let pkt = Packet {
        channel: sensor_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!(
        "mitm/web: injecting ODOMETER packet ({} km, trip: {:?} km)...",
        data.odometer_km, data.trip_km
    );

    *last_odometer.write().await = Some(data);
    Ok(())
}

pub async fn send_tire_pressure_data(
    tx: Sender<Packet>,
    sensor_ch: u8,
    data: TirePressureData,
    last_tire_pressure: Arc<RwLock<Option<TirePressureData>>>,
    ws_event_tx: BroadcastSender<ServerEvent>,
) -> Result<()> {
    let mut msg = SensorBatch::new();

    let mut tp = protos::TirePressureData::new();
    // tire_pressures_e2 stores kPa in hundredths (0.01 kPa resolution), so multiply by 100
    for p in &data.pressures_kpa {
        tp.tire_pressures_e2.push((p * 100.0).round() as i32);
    }

    let tp_json = serde_json::json!({
        "tire_pressures": tp.tire_pressures_e2,
    });

    msg.tire_pressure_data.push(tp);

    let payload = tp_json.to_string();

    //Send to ws
    let _ = ws_event_tx.send(ServerEvent {
        topic: "tpms".to_string(),
        payload: payload,
    });

    let mut payload: Vec<u8> = msg.write_to_bytes()?;
    payload.insert(0, ((SENSOR_MESSAGE_BATCH as u16) >> 8) as u8);
    payload.insert(1, ((SENSOR_MESSAGE_BATCH as u16) & 0xff) as u8);

    let pkt = Packet {
        channel: sensor_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    };
    tx.send(pkt).await?;
    info!(
        "mitm/web: injecting TIRE_PRESSURE packet ({:?} kPa)...",
        data.pressures_kpa
    );

    *last_tire_pressure.write().await = Some(data);
    Ok(())
}

/// encapsulates SSL data into Packet
fn ssl_encapsulate(outgoing: Vec<u8>) -> Packet {
    let message_type = ControlMessageType::MESSAGE_ENCAPSULATED_SSL as u16;
    let mut payload = outgoing;
    payload.insert(0, (message_type >> 8) as u8);
    payload.insert(1, (message_type & 0xff) as u8);
    Packet {
        channel: 0x00,
        flags: FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    }
}

/// Early phone-side TLS (see AppConfig::early_md_tls): right after the early version exchange,
/// do the MITM's TLS client handshake with the phone on the raw TCP stream, while the phone is
/// still fresh. The MD proxy later reuses the finished connection, so a car that starts the USB
/// accessory late no longer leaves the phone waiting for a ClientHello.
#[cfg(not(feature = "io-uring"))]
pub async fn early_md_tls_handshake(
    stream: &mut tokio::net::TcpStream,
    cfg: &AppConfig,
) -> Result<(AaConnection, SslMemBuf)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let name = get_name(ProxyType::MobileDevice);
    let started = std::time::Instant::now();
    let tls_backend = TlsBackend::from_config(&cfg.tls_backend);
    let (mut ssl_conn, mut mem_buf) =
        crate::ssl::ssl_builder(tls_backend, ProxyType::MobileDevice, KEYS_PATH)?;

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut step: u32 = 0;
        loop {
            ssl_conn
                .process(&mut mem_buf)
                .map_err(|e| format!("TLS error: {}", e))?;
            step += 1;
            info!(
                "{} 🔒 early phone TLS stage #{}: {}",
                name,
                step,
                ssl_conn.state_string()
            );
            let outgoing = mem_buf.drain_outgoing();
            if !outgoing.is_empty() {
                let pkt = ssl_encapsulate(outgoing);
                let len = pkt.payload.len();
                if len > u16::MAX as usize {
                    return Err(format!("TLS record too large for one frame: {} bytes", len).into());
                }
                let mut frame = Vec::with_capacity(HEADER_LENGTH + len);
                frame.extend_from_slice(&[pkt.channel, pkt.flags, (len >> 8) as u8, len as u8]);
                frame.extend_from_slice(&pkt.payload);
                stream.write_all(&frame).await?;
            }
            if !ssl_conn.is_handshaking() {
                break;
            }
            let mut header = [0u8; HEADER_LENGTH];
            stream.read_exact(&mut header).await?;
            let (channel, flags) = (header[0], header[1]);
            if flags & FRAME_TYPE_MASK != FRAME_TYPE_MASK {
                return Err(format!("phone sent a fragmented frame (flags {:#04x})", flags).into());
            }
            let mut payload = vec![0u8; u16::from_be_bytes([header[2], header[3]]) as usize];
            stream.read_exact(&mut payload).await?;
            let pkt = Packet {
                channel,
                flags,
                final_length: None,
                payload,
            };
            pkt.ssl_decapsulate_write(&mut mem_buf).await?;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await
    .map_err(|_| "phone did not finish the TLS handshake within 5 s")??;

    info!(
        "{} 🔒 early phone TLS complete after {} ms, negotiated cipher: <b><blue>{}</>",
        name,
        started.elapsed().as_millis(),
        ssl_conn.cipher_suite(),
    );
    Ok((ssl_conn, mem_buf))
}

/// Phone keepalive while waiting for the car (see AppConfig::early_md_keepalive_secs): an
/// encrypted control-channel PING_REQUEST (or PING_RESPONSE) frame for the phone, on the early
/// TLS session.
#[cfg(not(feature = "io-uring"))]
pub fn early_md_ping_frame(
    conn: &mut AaConnection,
    mem_buf: &mut SslMemBuf,
    response: bool,
    timestamp: i64,
) -> Result<Vec<u8>> {
    let (msg_type, body) = if response {
        let mut msg = protos::PingResponse::new();
        msg.set_timestamp(timestamp);
        (MESSAGE_PING_RESPONSE as u16, msg.write_to_bytes()?)
    } else {
        let mut msg = protos::PingRequest::new();
        msg.set_timestamp(timestamp);
        (MESSAGE_PING_REQUEST as u16, msg.write_to_bytes()?)
    };
    let mut plain = msg_type.to_be_bytes().to_vec();
    plain.extend_from_slice(&body);
    conn.encrypt(&plain, mem_buf)
        .map_err(|e| format!("SSL encrypt: {e}"))?;
    let payload = mem_buf.drain_outgoing();
    let len = payload.len();
    if len > u16::MAX as usize {
        return Err(format!("keepalive frame too large: {} bytes", len).into());
    }
    let mut frame = Vec::with_capacity(HEADER_LENGTH + len);
    frame.extend_from_slice(&[
        0x00,
        ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        (len >> 8) as u8,
        len as u8,
    ]);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Phone keepalive (see AppConfig::early_md_keepalive_secs): the plaintext AUTH_COMPLETE frame
/// the car normally sends the phone after TLS.
#[cfg(not(feature = "io-uring"))]
pub fn early_md_auth_complete_frame() -> Result<Vec<u8>> {
    let mut msg = protos::AuthResponse::new();
    msg.set_status(0);
    let body = msg.write_to_bytes()?;
    let len = 2 + body.len();
    let mut frame = Vec::with_capacity(HEADER_LENGTH + len);
    frame.extend_from_slice(&[
        0x00,
        FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        (len >> 8) as u8,
        len as u8,
    ]);
    frame.extend_from_slice(&0x0004u16.to_be_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Phone refresh: an encrypted BYEBYE_REQUEST (USER_SELECTION) for the phone on the early TLS
/// session, so it ends its session cleanly before it is reconnected (as AAWireless does).
#[cfg(not(feature = "io-uring"))]
pub fn early_md_byebye_frame(conn: &mut AaConnection, mem_buf: &mut SslMemBuf) -> Result<Vec<u8>> {
    let mut msg = ByeByeRequest::new();
    msg.set_reason(ByeByeReason::USER_SELECTION);
    let mut plain = (ControlMessageType::MESSAGE_BYEBYE_REQUEST as u16)
        .to_be_bytes()
        .to_vec();
    plain.extend_from_slice(&msg.write_to_bytes()?);
    conn.encrypt(&plain, mem_buf)
        .map_err(|e| format!("SSL encrypt: {e}"))?;
    let payload = mem_buf.drain_outgoing();
    let len = payload.len();
    if len > u16::MAX as usize {
        return Err(format!("bye-bye frame too large: {} bytes", len).into());
    }
    let mut frame = Vec::with_capacity(HEADER_LENGTH + len);
    frame.extend_from_slice(&[
        0x00,
        ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        (len >> 8) as u8,
        len as u8,
    ]);
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Decrypts one frame payload the phone sent on the early TLS session (keepalive).
#[cfg(not(feature = "io-uring"))]
pub fn early_md_decrypt(
    conn: &mut AaConnection,
    mem_buf: &mut SslMemBuf,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if flags & ENCRYPTED == ENCRYPTED {
        Ok(conn
            .decrypt(payload, mem_buf)
            .map_err(|e| format!("SSL decrypt: {e}"))?)
    } else {
        Ok(payload.to_vec())
    }
}

// ssl_builder is now in ssl_rustls.rs

/// runtime musl detection
fn is_musl() -> bool {
    #[cfg(feature = "io-uring")]
    {
        std::path::Path::new("/lib/ld-musl-riscv64.so.1").exists()
    }
    #[cfg(not(feature = "io-uring"))]
    {
        false
    }
}

/// reads all available data to VecDeque
macro_rules! impl_endpoint_reader {
    ([$($gen:tt)*], $dev_type:ty) => {
        pub async fn endpoint_reader<$($gen)*>(
            mut device: $dev_type,
            tx: Sender<Packet>,
            hu: bool,
        ) -> Result<()> {
            let mut rbuf: VecDeque<u8> = VecDeque::new();
            let incremental_read = !hu && is_musl();
            loop {
                read_input_data(&mut rbuf, &mut device, incremental_read).await?;
                // check if we have complete packet available
                loop {
                    // Accept packets as soon as we have the complete fixed header.
                    // Using >= is required for valid zero-payload frames (frame_size == HEADER_LENGTH).
                    if rbuf.len() >= HEADER_LENGTH {
                        let channel = rbuf[0];
                        let flags = rbuf[1];

                        // FIRST frames carry an extended 8-byte header. If only 4 bytes
                        // are buffered, wait for the remaining header bytes before parsing.
                        if (flags & FRAME_TYPE_MASK) == FRAME_TYPE_FIRST && rbuf.len() < 8 {
                            break;
                        }

                        let mut header_size = HEADER_LENGTH;
                        let mut final_length = None;
                        let payload_size = (rbuf[3] as u16 + ((rbuf[2] as u16) << 8)) as usize;
                        if rbuf.len() >= 8 && (flags & FRAME_TYPE_MASK) == FRAME_TYPE_FIRST {
                            header_size += 4;
                            final_length = Some(
                                ((rbuf[4] as u32) << 24)
                                    + ((rbuf[5] as u32) << 16)
                                    + ((rbuf[6] as u32) << 8)
                                    + (rbuf[7] as u32),
                            );
                        }
                        let frame_size = header_size + payload_size;
                        if rbuf.len() >= frame_size {
                            let mut frame = vec![0u8; frame_size];
                            rbuf.read_exact(&mut frame)?;
                            // we now have all header data analyzed/read, so remove
                            // the header from frame to have payload only left
                            frame.drain(..header_size);
                            let pkt = Packet {
                                channel,
                                flags,
                                final_length,
                                payload: frame,
                            };
                            // send packet to main thread for further process
                            tx.send(pkt).await?;
                            // check if we have another packet
                            continue;
                        }
                    }
                    // no more complete packets available
                    break;
                }
            }
        }
    };
}

// main reader thread for a device — io_uring backend
#[cfg(feature = "io-uring")]
impl_endpoint_reader!([A: Endpoint<A>], IoDevice<A>);

// main reader thread for a device — tokio backend
#[cfg(not(feature = "io-uring"))]
impl_endpoint_reader!([D: IoDeviceTrait], D);

fn build_control_reply(message_id: ControlMessageType, payload: Vec<u8>) -> Packet {
    let mut payload = payload;
    payload.insert(0, ((message_id as u16) >> 8) as u8);
    payload.insert(1, ((message_id as u16) & 0xff) as u8);

    Packet {
        channel: 0,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    }
}

fn build_control_reply_on_channel(
    channel: u8,
    message_id: ControlMessageType,
    payload: Vec<u8>,
) -> Packet {
    let mut payload = payload;
    payload.insert(0, ((message_id as u16) >> 8) as u8);
    payload.insert(1, ((message_id as u16) & 0xff) as u8);

    Packet {
        channel,
        // Non-zero service-channel control frames observed from real HU/DHU use 0x0f:
        // ENCRYPTED | CONTROL | FIRST | LAST. Without CONTROL (0x04), Android may
        // not treat our synthetic CHANNEL_OPEN_RESPONSE as a channel-control frame.
        flags: ENCRYPTED | _CONTROL | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    }
}

/// main thread doing all packet processing of an endpoint/device
pub async fn proxy<D: IoDeviceTrait>(
    proxy_type: ProxyType,
    mut device: D,
    bytes_written: Arc<AtomicUsize>,
    tx: Sender<Packet>,
    mut rx: Receiver<Packet>,
    mut rxr: Receiver<Packet>,
    mut config: SharedConfig,
    sensor_channel: Arc<tokio::sync::Mutex<Option<u8>>>,
    input_channel: Arc<tokio::sync::Mutex<Option<u8>>>,
    last_battery: Arc<RwLock<Option<BatteryData>>>,
    last_speed: Arc<RwLock<Option<i32>>>,
    last_service_discovery_response: SharedServiceDiscoveryResponse,
    ev_tx: Sender<EvTaskCommand>,
    hu_tx: Option<Sender<Packet>>,
    script_registry: Option<Arc<ScriptRegistry>>,
    media_sinks: SharedMediaSinks,
    shared_media_channels: SharedMediaChannels,
    media_tap_endpoints: SharedMediaTapEndpoints,
    ws_event_tx: BroadcastSender<ServerEvent>,
    early_version_response: Option<Packet>,
    early_md_tls: Option<(AaConnection, SslMemBuf)>,
    early_md_held: Option<Vec<Packet>>,
) -> Result<()> {
    let cfg = config.read().await.clone();
    let passthrough = !cfg.mitm || cfg.runtime_mitm_failed;
    let hex_requested = cfg.hexdump_level;

    // Early version exchange (MD side only): io_loop already asked the phone for its version
    // when the phone's TCP connection arrived, so answer the car's VERSION_REQUEST from that
    // reply at once instead of forwarding it to the phone, as AAWireless does.
    let mut version_answered_early = false;
    if let Some(reply) = early_version_response {
        let started = std::time::Instant::now();
        let request = rx.recv().await.ok_or("rx channel hung up")?;
        match raw_version_frame(&request) {
            Some(v) if v.is_request => {
                info!(
                    "{} 🤝 car's {} answered from the phone's early {} after {} ms",
                    get_name(proxy_type),
                    describe_raw_version_frame(&request),
                    describe_raw_version_frame(&reply),
                    started.elapsed().as_millis()
                );
                tx.send(reply).await?;
                version_answered_early = true;
            }
            _ => {
                return Err(format!(
                    "early version exchange: expected the car's VERSION_REQUEST first, got {}",
                    describe_raw_version_frame(&request)
                )
                .into());
            }
        }
    }

    // in full_frames/passthrough mode we only directly pass packets from one endpoint to the other
    if passthrough {
        loop {
            tokio::select! {
            // handling data from opposite device's thread, which needs to be transmitted
            Some(mut pkt) = rx.recv() => {
                debug!("{} rx.recv", get_name(proxy_type));
                maybe_override_raw_control_protocol_version(proxy_type, "passthrough rx -> endpoint", &mut pkt, &cfg);
                let _ = pkt_debug(proxy_type, HexdumpLevel::RawOutput, hex_requested, &pkt, &cfg, None).await;

                pkt.transmit(&mut device)
                    .await
                    .with_context(|| format!("proxy/{}: transmit failed", get_name(proxy_type)))?;

                // Increment byte counters for statistics
                // fixme: compute final_len for precise stats
                bytes_written.fetch_add(HEADER_LENGTH + pkt.payload.len(), Ordering::Relaxed);
            }

            // handling input data from the reader thread
            Some(mut pkt) = rxr.recv() => {
                debug!("{} rxr.recv", get_name(proxy_type));
                maybe_override_raw_control_protocol_version(proxy_type, "passthrough endpoint -> tx", &mut pkt, &cfg);
                let _ = pkt_debug(proxy_type, HexdumpLevel::RawOutput, hex_requested, &pkt, &cfg, None).await;

                tx.send(pkt).await?;
            }
            }
        }
    }

    // Early phone-side TLS: the MD connection was already set up in io_loop.
    let md_tls_done_early = early_md_tls.is_some();
    let tls_backend = TlsBackend::from_config(&cfg.tls_backend);
    let built = match early_md_tls {
        Some(tls) => Ok(tls),
        None => crate::ssl::ssl_builder(tls_backend, proxy_type, KEYS_PATH),
    };
    let (mut ssl_conn, mut mem_buf) = match built {
        Ok(s) => s,
        Err(e) => {
            error!(
                "{} 🔴 SSL/certificate problem ({}), falling back to <yellow>passthrough</> (MITM off) for the rest of this boot",
                get_name(proxy_type),
                e
            );
            config.write().await.runtime_mitm_failed = true;
            return Err(e);
        }
    };

    // initial phase: passing version and doing SSL handshake
    // for both HU and MD
    if proxy_type == ProxyType::HeadUnit {
        // waiting for initial version frame (HU is starting transmission)
        let started = std::time::Instant::now();
        let mut pkt = rxr.recv().await.ok_or("reader channel hung up")?;
        info!(
            "{} 🤝 first frame from the car after {} ms: {}",
            get_name(proxy_type),
            started.elapsed().as_millis(),
            describe_raw_version_frame(&pkt)
        );
        if let Some(v) = raw_version_frame(&pkt).filter(|v| v.is_request) {
            let version = ((v.major as u32) << 16) | v.minor as u32;
            if cfg.early_version_exchange {
                remember_hu_version(version);
            } else {
                LAST_HU_VERSION.store(version, Ordering::Relaxed);
            }
        }
        maybe_override_raw_control_protocol_version(proxy_type, "HU rxr -> MD tx", &mut pkt, &cfg);
        let _ = pkt_debug(
            proxy_type,
            HexdumpLevel::DecryptedInput, // the packet is not encrypted
            hex_requested,
            &pkt,
            &cfg,
            None,
        )
        .await;
        // sending to the MD
        tx.send(pkt).await?;
        // waiting for MD reply
        let mut pkt = rx.recv().await.ok_or("rx channel hung up")?;
        info!(
            "{} 🤝 sending the car {} after {} ms",
            get_name(proxy_type),
            describe_raw_version_frame(&pkt),
            started.elapsed().as_millis()
        );
        maybe_override_raw_control_protocol_version(proxy_type, "MD rx -> HU tx", &mut pkt, &cfg);
        // sending reply back to the HU
        let _ = pkt_debug(
            proxy_type,
            HexdumpLevel::RawOutput,
            hex_requested,
            &pkt,
            &cfg,
            None,
        )
        .await;
        pkt.transmit(&mut device)
            .await
            .with_context(|| format!("proxy/{}: transmit failed", get_name(proxy_type)))?;

        // doing SSL handshake
        let mut step: u32 = 0;
        loop {
            let pkt = rxr.recv().await.ok_or("reader channel hung up")?;
            let _ = pkt_debug(
                proxy_type,
                HexdumpLevel::RawInput,
                hex_requested,
                &pkt,
                &cfg,
                None,
            )
            .await;
            pkt.ssl_decapsulate_write(&mut mem_buf).await?;
            match ssl_conn.process(&mut mem_buf) {
                Err(e) => {
                    error!(
                        "{} 🔴 SSL/certificate problem during handshake ({}), falling back to <yellow>passthrough</> (MITM off) for the rest of this boot",
                        get_name(proxy_type),
                        e
                    );
                    config.write().await.runtime_mitm_failed = true;
                    return Err(Box::new(e));
                }
                Ok(still_handshaking) => {
                    step += 1;
                    info!(
                        "{} 🔒 stage #{}: SSL handshake: {}",
                        get_name(proxy_type),
                        step,
                        ssl_conn.state_string(),
                    );
                    if !still_handshaking {
                        info!(
                            "{} 🔒 SSL init complete, negotiated cipher: <b><blue>{}</>",
                            get_name(proxy_type),
                            ssl_conn.cipher_suite(),
                        );
                    }
                }
            }
            let outgoing = mem_buf.drain_outgoing();
            if !outgoing.is_empty() {
                let pkt = ssl_encapsulate(outgoing);
                let _ = pkt_debug(
                    proxy_type,
                    HexdumpLevel::RawOutput,
                    hex_requested,
                    &pkt,
                    &cfg,
                    None,
                )
                .await;
                pkt.transmit(&mut device)
                    .await
                    .with_context(|| format!("proxy/{}: transmit failed", get_name(proxy_type)))?;
            }
            if !ssl_conn.is_handshaking() {
                break;
            }
        }
    } else if proxy_type == ProxyType::MobileDevice {
        if !version_answered_early {
            // expecting version request from the HU here...
            let mut pkt = rx.recv().await.ok_or("rx channel hung up")?;
            maybe_override_raw_control_protocol_version(
                proxy_type,
                "HU rx -> MD endpoint",
                &mut pkt,
                &cfg,
            );
            // sending to the MD
            let _ = pkt_debug(
                proxy_type,
                HexdumpLevel::RawOutput,
                hex_requested,
                &pkt,
                &cfg,
                None,
            )
            .await;
            pkt.transmit(&mut device)
                .await
                .with_context(|| format!("proxy/{}: transmit failed", get_name(proxy_type)))?;
            info!(
                "{} 🤝 forwarded the car's {} to the phone, waiting for its reply",
                get_name(proxy_type),
                describe_raw_version_frame(&pkt)
            );
            let started = std::time::Instant::now();
            // waiting for MD reply
            let mut pkt = rxr.recv().await.ok_or("reader channel hung up")?;
            info!(
                "{} 🤝 phone replied after {} ms: {}",
                get_name(proxy_type),
                started.elapsed().as_millis(),
                describe_raw_version_frame(&pkt)
            );
            maybe_override_raw_control_protocol_version(
                proxy_type,
                "MD endpoint -> HU tx",
                &mut pkt,
                &cfg,
            );
            let _ = pkt_debug(
                proxy_type,
                HexdumpLevel::DecryptedInput, // the packet is not encrypted
                hex_requested,
                &pkt,
                &cfg,
                None,
            )
            .await;
            // sending reply back to the HU
            tx.send(pkt).await?;
        }

        if md_tls_done_early {
            info!(
                "{} 🔒 using the phone TLS session set up early, cipher: <b><blue>{}</>",
                get_name(proxy_type),
                ssl_conn.cipher_suite(),
            );
        }

        // doing SSL handshake (skipped when it was already done early)
        let mut step: u32 = 0;
        while !md_tls_done_early {
            match ssl_conn.process(&mut mem_buf) {
                Err(e) => {
                    error!(
                        "{} 🔴 SSL/certificate problem during handshake ({}), falling back to <yellow>passthrough</> (MITM off) for the rest of this boot",
                        get_name(proxy_type),
                        e
                    );
                    config.write().await.runtime_mitm_failed = true;
                    return Err(Box::new(e));
                }
                Ok(still_handshaking) => {
                    step += 1;
                    info!(
                        "{} 🔒 stage #{}: SSL handshake: {}",
                        get_name(proxy_type),
                        step,
                        ssl_conn.state_string(),
                    );
                    if !still_handshaking {
                        info!(
                            "{} 🔒 SSL init complete, negotiated cipher: <b><blue>{}</>",
                            get_name(proxy_type),
                            ssl_conn.cipher_suite(),
                        );
                    }
                }
            }
            let outgoing = mem_buf.drain_outgoing();
            if !outgoing.is_empty() {
                let pkt = ssl_encapsulate(outgoing);
                let _ = pkt_debug(
                    proxy_type,
                    HexdumpLevel::RawOutput,
                    hex_requested,
                    &pkt,
                    &cfg,
                    None,
                )
                .await;
                pkt.transmit(&mut device)
                    .await
                    .with_context(|| format!("proxy/{}: transmit failed", get_name(proxy_type)))?;
            }
            if !ssl_conn.is_handshaking() {
                break;
            }
            let pkt = rxr.recv().await.ok_or("reader channel hung up")?;
            let _ = pkt_debug(
                proxy_type,
                HexdumpLevel::RawInput,
                hex_requested,
                &pkt,
                &cfg,
                None,
            )
            .await;
            pkt.ssl_decapsulate_write(&mut mem_buf).await?;
        }
    }

    // Early AUTH_COMPLETE (see AppConfig::early_md_keepalive_secs): the phone already got
    // AUTH_COMPLETE from io_loop, so the car's own one is dropped, and what the phone sent
    // since (its SERVICE_DISCOVERY_REQUEST first) is held until then, so the car sees the
    // usual order.
    let mut md_released = early_md_held.is_none();
    let mut md_held: VecDeque<Packet> = early_md_held.unwrap_or_default().into();
    if !md_released {
        info!(
            "{} 🔐 the phone got AUTH_COMPLETE early; holding {} phone message(s) until the car's AUTH_COMPLETE",
            get_name(proxy_type),
            md_held.len()
        );
    }

    // main data processing/transfer loop
    let mut ctx = ModifyContext {
        #[cfg(feature = "wasm-scripting")]
        wasm_video_channels: HashSet::new(),
        raw_vehicle_session: (proxy_type == ProxyType::HeadUnit)
            .then(crate::vehicle_data::Session::start),
        sensor_channel: None,
        hu_sensor_channel: None,
        sensors: None,
        input_channel: None,
        nav_channel: None,
        audio_channels: vec![],
        ev_tx,
        hu_tx,
        touch_clock: None,
        hu_input_state: HuInputState::default(),
        media_sinks,
        shared_media_channels,
        media_tap_endpoints,
        media_dump_base_port: cfg.media_dump_base_port,
        media_wait_for_live_idr: cfg.media_wait_for_live_idr,
        media_channels: HashMap::new(),
        media_fragments: HashMap::new(),
        map_album_art_injector: MapAlbumArtInjector::default(),
        hu_service_ids: HashSet::new(),
        injected_service_ids: HashSet::new(),
        injected_channels: HashSet::new(),
        injected_input_channels: HashSet::new(),
        injected_nav_channel: None,
        injected_nav_seen: HashSet::new(),
        injected_bluetooth_channel: None,
        bt_real_hu_passthrough_channel_open: false,
        injected_media_display: HashMap::new(),
        injected_media_profile_ids: HashMap::new(),
        injected_media_state: HashMap::new(),
        injected_media_connect_gen: HashMap::new(),
        real_video_channels: HashMap::new(),
        real_video_connect_gen: HashMap::new(),
        real_video_hu_focus: HashMap::new(),
        real_video_last_toggle: HashMap::new(),
        injected_media_had_tap_client: HashMap::new(),
        map_album_art_h264_virtual_taps: HashMap::new(),
        vendor_service_ids: HashSet::new(),
        vendor_channel_states: HashMap::new(),
        vendor_topic_event_bridges: HashMap::new(),
        debug_channel_kinds: HashMap::from([(0, PacketDebugServiceKind::Control)]),
        pkt_debug_full_frames: HashMap::new(),
    };
    let mut focus_poll = tokio::time::interval(Duration::from_millis(100));
    focus_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    focus_poll.tick().await;

    // map_album_art_source=rust_h264 stores artwork from an async decoder worker.
    // The PNG can appear after the media packet that triggered decode has already
    // crossed the normal MD -> HU safe-boundary emit point. Poll lightly so the
    // first captured frame can be advertised even before a real song metadata
    // packet arrives.
    let mut map_album_art_h264_poll = tokio::time::interval(Duration::from_millis(250));
    map_album_art_h264_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    map_album_art_h264_poll.tick().await;

    #[cfg(feature = "wasm-scripting")]
    let mut local_audio_source = if proxy_type == ProxyType::HeadUnit {
        audio_source_test::Bench::new(&cfg)
    } else {
        None
    };
    let mut local_audio_tick = tokio::time::interval(Duration::from_millis(20));
    local_audio_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    local_audio_tick.tick().await;
    #[cfg(feature = "wasm-scripting")]
    macro_rules! send_local_source {
        ($packet:expr, $hooks:expr) => {{
            let mut local_pkt = $packet;
            let is_data = local_pkt.payload.get(..2) == Some(&[0u8, 0u8][..]);
            if !is_data || $hooks {
                local_audio_source_hooks(
                    &mut local_pkt,
                    &mut ctx,
                    &cfg,
                    script_registry.as_deref(),
                    is_data && $hooks,
                )
                .await;
            }
            if let Some(source) = local_audio_source.as_mut() {
                source.record(&mut local_pkt);
            }
            local_pkt
                .encrypt_payload(&mut mem_buf, &mut ssl_conn)
                .await?;
            local_pkt.transmit(&mut device).await?;
            bytes_written.fetch_add(HEADER_LENGTH + local_pkt.payload.len(), Ordering::Relaxed);
        }};
    }

    let mut ssl_trace_seq: u64 = 0;
    let mut ssl_trace_ring: VecDeque<String> = VecDeque::with_capacity(SSL_PACKET_TRACE_RING_CAP);
    let mut ssl_trace_media_throttle: HashMap<String, u128> = HashMap::new();

    #[cfg(feature = "wasm-scripting")]
    let local_audio_enabled = local_audio_source.is_some();
    #[cfg(not(feature = "wasm-scripting"))]
    let local_audio_enabled = false;
    loop {
        tokio::select! {
        _ = local_audio_tick.tick(), if local_audio_enabled => {
            #[cfg(feature = "wasm-scripting")]
            if let Some((pkt, hooks)) = local_audio_source.as_mut().and_then(|s| s.tick_with_hooks(
                matches!(cfg.wasm_script_packet_effect_policy.as_str(), "legacy" | "same-size")
                && script_registry.as_deref().is_some_and(|r| r.list_scripts().iter().any(|s| !s.engine.runtime_quarantined()))
            )) {
                send_local_source!(pkt, hooks);
            }
        }
        // handling data from opposite device's thread, which needs to be transmitted
        Some(mut pkt) = rx.recv() => {
            if !md_released
                && pkt.channel == 0
                && pkt.payload.get(0..2) == Some(&[0x00u8, 0x04u8][..])
            {
                md_released = true;
                info!(
                    "{} 🔐 dropped the car's AUTH_COMPLETE (the phone got one early); passing on {} held phone message(s)",
                    get_name(proxy_type),
                    md_held.len()
                );
                continue;
            }
            #[cfg(feature = "wasm-scripting")]
            if let Some(source) = local_audio_source.as_mut() {
                let (stop, _) = source.observe(&pkt, false);
                if let Some(stop) = stop { send_local_source!(stop, false); }
            }
            if proxy_type == ProxyType::HeadUnit {
                maybe_emit_pending_injected_focus(proxy_type, &mut ctx, &cfg, &tx)?;
            }

            // Keep injected-only channels invisible to HU.
            if proxy_type == ProxyType::HeadUnit
                && pkt.channel != 0
                && ctx.injected_channels.contains(&pkt.channel)
            {
                // Only FIRST/standalone frames carry a real control message-id header;
                // MIDDLE/LAST media fragments are raw continuation bytes and must not
                // be misread as control messages here.
                let raw_msg_id = if (pkt.flags & _CONTROL) == _CONTROL {
                    pkt.payload
                        .get(0..2)
                        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
                } else {
                    None
                };

                if is_injected_input_binding_request(&pkt, &ctx.injected_input_channels) {
                    match KeyBindingRequest::parse_from_bytes(&pkt.payload[2..]) {
                        Ok(_) => {
                            pkt = build_input_binding_response(pkt.channel)?;
                            info!(
                                "{} synthesized INPUT_MESSAGE_KEY_BINDING_RESPONSE on injected input channel <b>{:#04x}</>",
                                get_name(proxy_type),
                                pkt.channel
                            );
                            tx.send(pkt).await?;
                        }
                        Err(err) => {
                            warn!(
                                "{} dropping malformed INPUT_MESSAGE_KEY_BINDING_REQUEST on injected input channel <b>{:#04x}</>: {}",
                                get_name(proxy_type),
                                pkt.channel,
                                err
                            );
                        }
                    }
                    continue;
                }

                if let Some(action) = bt_maybe_handle_real_hu_passthrough_packet(
                    proxy_type,
                    &mut pkt,
                    &mut ctx,
                    &cfg,
                )? {
                    match action {
                        PacketAction::SendBack => tx.send(pkt).await?,
                        PacketAction::Drop => {}
                        PacketAction::Forward | PacketAction::Replace(_) => {}
                    }
                    continue;
                }

                // Service-channel CHANNEL_OPEN_REQUESTs for injected services are sent on
                // the service channel itself (for example 0x08/0x0a), not always on channel 0.
                // Keep the synthetic service hidden from the real HU, but answer the phone
                // locally with CHANNEL_OPEN_RESPONSE. Otherwise the request falls through to
                // injected media emulation and can be mistaken for a media/data message, which
                // leaves Gearhead stuck during startup.
                if raw_msg_id == Some(MESSAGE_CHANNEL_OPEN_REQUEST as u16) {
                    let service_id = pkt
                        .payload
                        .get(2..)
                        .and_then(|data| ChannelOpenRequest::parse_from_bytes(data).ok())
                        .map(|req| req.service_id() as u8)
                        .unwrap_or(pkt.channel);

                    let mut response = ChannelOpenResponse::new();
                    response.set_status(MessageStatus::STATUS_SUCCESS);
                    let payload = response.write_to_bytes()?;
                    pkt = build_control_reply_on_channel(
                        pkt.channel,
                        MESSAGE_CHANNEL_OPEN_RESPONSE,
                        payload,
                    );

                    info!(
                        "{} <yellow>transparency:</> synthesized CHANNEL_OPEN_RESPONSE for injected channel <b>{:#04x}</> service_id=<b>{}</>; HU path suppressed",
                        get_name(proxy_type),
                        pkt.channel,
                        service_id
                    );

                    let channel = pkt.channel;
                    tx.send(pkt).await?;

                    // A real cluster HU sends INSTRUMENT_CLUSTER_START after opening the channel;
                    // nav apps (CarNavigationStatusManager onStart) only send status after it.
                    if ctx.injected_nav_channel == Some(channel) {
                        let id = NavigationStatusMessageId::INSTRUMENT_CLUSTER_START as u16;
                        let mut payload = vec![(id >> 8) as u8, (id & 0xff) as u8];
                        payload.extend(NavigationStatusStart::new().write_to_bytes()?);
                        tx.send(Packet {
                            channel,
                            flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
                            final_length: None,
                            payload,
                        })
                        .await?;
                        info!(
                            "{} <yellow>transparency:</> sent INSTRUMENT_CLUSTER_START on injected navigation channel <b>{:#04x}</>",
                            get_name(proxy_type),
                            channel
                        );
                    }
                    continue;
                }

                if ctx.injected_media_display.contains_key(&pkt.channel) {
                    let had_fragment_state = ctx.media_fragments.contains_key(&pkt.channel);
                    // Injected media packets were already tapped on the MobileDevice ingress path.
                    // Reassemble here only so ACK synthesis can track whole media messages.
                    let reassembled_frame = reassemble_media_packet(&mut ctx.media_fragments, &pkt);

                    if emulate_injected_media_packet(
                        proxy_type,
                        &mut pkt,
                        &mut ctx,
                        reassembled_frame.as_deref(),
                        had_fragment_state,
                    )? {
                        debug!(
                            "{} synthesized injected media reply on channel <b>{:#04x}</>",
                            get_name(proxy_type),
                            pkt.channel
                        );
                        tx.send(pkt).await?;

                        maybe_emit_pending_injected_focus(proxy_type, &mut ctx, &cfg, &tx)?;

                        continue;
                    }
                }

                // Synthetic navigation channel: let pkt_modify_hook see whole messages
                // (VehicleEnergyForecast -> websocket, WASM navigation hooks), then drop.
                if ctx.injected_nav_channel == Some(pkt.channel) {
                    let first_id = (pkt.flags & FRAME_TYPE_FIRST != 0)
                        .then(|| pkt.payload.get(0..2))
                        .flatten()
                        .map(|b| u16::from_be_bytes([b[0], b[1]]));
                    if let Some(id) = first_id {
                        if ctx.injected_nav_seen.insert(id) {
                            info!(
                                "{} injected navigation channel: first {} (0x{:04X}), {} bytes",
                                get_name(proxy_type),
                                ssl_trace_navigation_msg_name(id),
                                id,
                                pkt.payload.len()
                            );
                        }
                    }
                    if pkt.flags & FRAME_TYPE_MASK == FRAME_TYPE_MASK {
                        let _ = pkt_modify_hook(
                            proxy_type,
                            PacketFlow::ToEndpoint,
                            &mut pkt,
                            &mut ctx,
                            false,
                            sensor_channel.clone(),
                            input_channel.clone(),
                            last_battery.clone(),
                            last_speed.clone(),
                            last_service_discovery_response.clone(),
                            &cfg,
                            &mut config,
                            script_registry.clone(),
                            ws_event_tx.clone()
                        )
                        .await?;
                    } else {
                        debug!(
                            "{} injected navigation channel: skipping fragmented frame flags={:#04x}",
                            get_name(proxy_type),
                            pkt.flags
                        );
                    }
                    continue;
                }

                let msg_id = raw_msg_id
                    .map(|id| format!("0x{:04X}", id))
                    .unwrap_or_else(|| "none".to_string());

                debug!(
                    "{} dropping injected channel packet towards HU on channel <b>{:#04x}</> message_id={}",
                    get_name(proxy_type),
                    pkt.channel,
                    msg_id
                );
                continue;
            }

            let action = pkt_modify_hook(
                proxy_type,
                PacketFlow::ToEndpoint,
                &mut pkt,
                &mut ctx,
                false,
                sensor_channel.clone(),
                input_channel.clone(),
                last_battery.clone(),
                last_speed.clone(),
                last_service_discovery_response.clone(),
                &cfg,
                &mut config,
                script_registry.clone(),
                ws_event_tx.clone()
            )
            .await?;
            let _ = pkt_debug_with_full_frame(
                proxy_type,
                HexdumpLevel::DecryptedOutput,
                hex_requested,
                &pkt,
                &cfg,
                &mut ctx,
            )
            .await;
            ssl_trace_record_packet(
                proxy_type,
                "dec->endpoint",
                &pkt,
                Some(&ctx.debug_channel_kinds),
                &mut ssl_trace_seq,
                &mut ssl_trace_ring,
                &mut ssl_trace_media_throttle,
                false,
            );

            match action {
                PacketAction::Drop => {
                    debug!("{} pkt_modify_hook: packet dropped", get_name(proxy_type));
                    ssl_trace_record_packet(
                        proxy_type,
                        "drop->endpoint",
                        &pkt,
                        Some(&ctx.debug_channel_kinds),
                        &mut ssl_trace_seq,
                        &mut ssl_trace_ring,
                        &mut ssl_trace_media_throttle,
                        true,
                    );
                }
                PacketAction::SendBack => {
                    debug!(
                        "{} pkt_modify_hook: message has been handled, sending reply packet only...",
                        get_name(proxy_type)
                    );
                    tx.send(pkt).await?;
                }
                PacketAction::Forward => {
                    pkt.encrypt_payload(&mut mem_buf, &mut ssl_conn).await?;
                    let _ =
                        pkt_debug(proxy_type, HexdumpLevel::RawOutput, hex_requested, &pkt, &cfg, Some(&ctx.debug_channel_kinds)).await;
                    ssl_trace_record_packet(
                        proxy_type,
                        "raw->endpoint",
                        &pkt,
                        Some(&ctx.debug_channel_kinds),
                        &mut ssl_trace_seq,
                        &mut ssl_trace_ring,
                        &mut ssl_trace_media_throttle,
                        false,
                    );
                    pkt.transmit(&mut device).await.with_context(|| {
                        format!("proxy/{}: transmit failed", get_name(proxy_type))
                    })?;

                    // Increment byte counters for statistics
                    // fixme: compute final_len for precise stats
                    bytes_written.fetch_add(HEADER_LENGTH + pkt.payload.len(), Ordering::Relaxed);
                }
                PacketAction::Replace(packets) => {
                    debug!(
                        "{} pkt_modify_hook: replacing packet with {} packet(s)",
                        get_name(proxy_type),
                        packets.len()
                    );
                    for mut out_pkt in packets {
                        let _ = pkt_debug_with_full_frame(
                            proxy_type,
                            HexdumpLevel::DecryptedOutput,
                            hex_requested,
                            &out_pkt,
                            &cfg,
                            &mut ctx,
                        )
                        .await;
                        ssl_trace_record_packet(
                            proxy_type,
                            "dec->endpoint/replace",
                            &out_pkt,
                            Some(&ctx.debug_channel_kinds),
                            &mut ssl_trace_seq,
                            &mut ssl_trace_ring,
                            &mut ssl_trace_media_throttle,
                            false,
                        );
                        out_pkt.encrypt_payload(&mut mem_buf, &mut ssl_conn).await?;
                        let _ = pkt_debug(
                            proxy_type,
                            HexdumpLevel::RawOutput,
                            hex_requested,
                            &out_pkt,
                            &cfg,
                            Some(&ctx.debug_channel_kinds),
                        )
                        .await;
                        ssl_trace_record_packet(
                            proxy_type,
                            "raw->endpoint/replace",
                            &out_pkt,
                            Some(&ctx.debug_channel_kinds),
                            &mut ssl_trace_seq,
                            &mut ssl_trace_ring,
                            &mut ssl_trace_media_throttle,
                            false,
                        );
                        out_pkt.transmit(&mut device).await.with_context(|| {
                            format!("proxy/{}: transmit failed", get_name(proxy_type))
                        })?;
                        bytes_written.fetch_add(
                            HEADER_LENGTH + out_pkt.payload.len(),
                            Ordering::Relaxed,
                        );
                    }
                }
            }
        }

        // handling input data from the reader thread
        Some((mut pkt, predecrypted)) = async {
            if md_released {
                if let Some(held) = md_held.pop_front() {
                    return Some((held, true));
                }
            }
            rxr.recv().await.map(|p| (p, false))
        } => {
            let _ = pkt_debug(proxy_type, HexdumpLevel::RawInput, hex_requested, &pkt, &cfg, Some(&ctx.debug_channel_kinds)).await;
            ssl_trace_record_packet(
                proxy_type,
                "raw<-endpoint",
                &pkt,
                Some(&ctx.debug_channel_kinds),
                &mut ssl_trace_seq,
                &mut ssl_trace_ring,
                &mut ssl_trace_media_throttle,
                false,
            );
            let decrypted = if predecrypted {
                Ok(())
            } else {
                pkt.decrypt_payload(&mut mem_buf, &mut ssl_conn).await
            };
            match decrypted {
                Ok(_) => {
                    if !md_released {
                        info!(
                            "{} 🔐 holding a phone message on channel {} until the car's AUTH_COMPLETE",
                            get_name(proxy_type),
                            pkt.channel
                        );
                        md_held.push_back(pkt);
                        continue;
                    }
                    #[cfg(feature = "wasm-scripting")]
                    if let Some(source) = local_audio_source.as_mut() {
                        let (stop, consume) = source.observe(&pkt, true);
                        if let Some(stop) = stop { send_local_source!(stop, false); }
                        if consume { continue; }
                    }
                    ssl_trace_record_packet(
                        proxy_type,
                        "dec<-endpoint",
                        &pkt,
                        Some(&ctx.debug_channel_kinds),
                        &mut ssl_trace_seq,
                        &mut ssl_trace_ring,
                        &mut ssl_trace_media_throttle,
                        false,
                    );
                    let action = pkt_modify_hook(
                        proxy_type,
                        PacketFlow::FromEndpoint,
                        &mut pkt,
                        &mut ctx,
                        proxy_type == ProxyType::MobileDevice,
                        sensor_channel.clone(),
                        input_channel.clone(),
                        last_battery.clone(),
                        last_speed.clone(),
                        last_service_discovery_response.clone(),
                        &cfg,
                        &mut config,
                        script_registry.clone(),
                        ws_event_tx.clone(),
                    )
                    .await?;
                    let _ = pkt_debug_with_full_frame(
                        proxy_type,
                        HexdumpLevel::DecryptedInput,
                        hex_requested,
                        &pkt,
                        &cfg,
                        &mut ctx,
                    )
                    .await;
                    match action {
                        PacketAction::Drop => {}
                        PacketAction::SendBack => {
                            tx.send(pkt).await?;
                        }
                        PacketAction::Forward => {
                            let emit_pending_metadata_after_forward =
                                should_emit_pending_map_album_art_metadata(proxy_type, &pkt, &cfg);

                            tx.send(pkt).await?;

                            // If REST/companion/rust_h264 updated the album art, re-emit the
                            // cached MediaPlaybackMetadata only after forwarding the current
                            // complete message. Emitting before the packet (or while the current
                            // packet is a FIRST/MIDDLE fragment) can interleave synthetic metadata
                            // into an active fragmented stream and upset some HUs/DHU builds.
                            if emit_pending_metadata_after_forward {
                                if let Some(packets) =
                                    ctx.map_album_art_injector.take_pending_metadata_emit(&cfg)
                                {
                                    debug!(
                                        "{} map album art: sending cached MEDIA_PLAYBACK_METADATA after safe boundary ({} packet(s))",
                                        get_name(proxy_type),
                                        packets.len()
                                    );
                                    for out_pkt in packets {
                                        tx.send(out_pkt).await?;
                                    }
                                }
                            }
                        }
                        PacketAction::Replace(packets) => {
                            debug!(
                                "{} pkt_modify_hook: replacing inbound packet with {} packet(s)",
                                get_name(proxy_type),
                                packets.len()
                            );
                            for out_pkt in packets {
                                tx.send(out_pkt).await?;
                            }
                        }
                    }
                }
                Err(e) => {
                    ssl_trace_record_packet(
                        proxy_type,
                        "decrypt_error raw<-endpoint",
                        &pkt,
                        Some(&ctx.debug_channel_kinds),
                        &mut ssl_trace_seq,
                        &mut ssl_trace_ring,
                        &mut ssl_trace_media_throttle,
                        true,
                    );
                    ssl_trace_dump_ring(proxy_type, "decrypt_payload", &ssl_trace_ring);
                    error!("decrypt_payload: {:?}", e);
                }
            }
        }

        _ = focus_poll.tick(), if proxy_type == ProxyType::HeadUnit => {
            maybe_emit_pending_injected_focus(proxy_type, &mut ctx, &cfg, &tx)?;
        }

        _ = map_album_art_h264_poll.tick(), if proxy_type == ProxyType::MobileDevice && crate::map_album_art_h264::is_active(&cfg) => {
            if let Some(packets) = ctx.map_album_art_injector.take_pending_metadata_emit(&cfg) {
                debug!(
                    "{} map album art h264: sending pending MEDIA_PLAYBACK_METADATA from poll ({} packet(s))",
                    get_name(proxy_type),
                    packets.len()
                );
                for out_pkt in packets {
                    tx.send(out_pkt).await?;
                }
            }
        }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn hu_version_round_trips() {
        assert_eq!(parse_hu_version("1.5\n"), Some((1 << 16) | 5));
        assert_eq!(
            parse_hu_version(&format_hu_version((1 << 16) | 7)),
            Some((1 << 16) | 7)
        );
        assert_eq!(format_hu_version((2 << 16) | 10), "2.10");
        assert_eq!(parse_hu_version(""), None);
        assert_eq!(parse_hu_version("1"), None);
        assert_eq!(parse_hu_version("1.x"), None);
        assert_eq!(parse_hu_version("70000.1"), None);
    }

    fn test_ctx() -> ModifyContext {
        let (ev_tx, _) = mpsc::channel(1);
        ModifyContext {
            #[cfg(feature = "wasm-scripting")]
            wasm_video_channels: HashSet::new(),
            raw_vehicle_session: None,
            sensor_channel: None,
            hu_sensor_channel: None,
            sensors: None,
            nav_channel: None,
            audio_channels: vec![],
            ev_tx,
            input_channel: None,
            hu_tx: None,
            touch_clock: None,
            hu_input_state: HuInputState::default(),
            media_sinks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            shared_media_channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            media_tap_endpoints: Arc::new(RwLock::new(Vec::new())),
            media_dump_base_port: None,
            media_wait_for_live_idr: false,
            media_channels: HashMap::new(),
            media_fragments: HashMap::new(),
            map_album_art_injector: MapAlbumArtInjector::default(),
            hu_service_ids: HashSet::new(),
            injected_service_ids: HashSet::new(),
            injected_channels: HashSet::new(),
            injected_input_channels: HashSet::new(),
            injected_nav_channel: None,
            injected_nav_seen: HashSet::new(),
            injected_bluetooth_channel: None,
            bt_real_hu_passthrough_channel_open: false,
            injected_media_display: HashMap::new(),
            injected_media_profile_ids: HashMap::new(),
            injected_media_state: HashMap::new(),
            injected_media_connect_gen: HashMap::new(),
            real_video_channels: HashMap::new(),
            real_video_connect_gen: HashMap::new(),
            real_video_hu_focus: HashMap::new(),
            real_video_last_toggle: HashMap::new(),
            injected_media_had_tap_client: HashMap::new(),
            map_album_art_h264_virtual_taps: HashMap::new(),
            vendor_service_ids: HashSet::new(),
            vendor_channel_states: HashMap::new(),
            vendor_topic_event_bridges: HashMap::new(),
            debug_channel_kinds: HashMap::from([(0, PacketDebugServiceKind::Control)]),
            pkt_debug_full_frames: HashMap::new(),
        }
    }

    fn test_packet(channel: u8, flags: u8, final_length: Option<u32>, payload: &[u8]) -> Packet {
        Packet {
            channel,
            flags,
            final_length,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn captures_hu_input_report_timestamp_only_on_main_input_channel() {
        let mut report = InputReport::new();
        report.set_timestamp(1_798_442_727_386_567_000);
        let mut payload = report.write_to_bytes().expect("InputReport");
        payload.splice(
            0..0,
            [
                (INPUT_MESSAGE_INPUT_REPORT as u16 >> 8) as u8,
                INPUT_MESSAGE_INPUT_REPORT as u16 as u8,
            ],
        );
        let pkt = test_packet(0x03, FRAME_TYPE_FIRST | FRAME_TYPE_LAST, None, &payload);

        assert_eq!(
            hu_input_report_timestamp(&pkt, Some(0x03)),
            Some(1_798_442_727_386_567_000)
        );
        assert_eq!(hu_input_report_timestamp(&pkt, Some(0x0b)), None);
    }

    #[test]
    fn injected_input_binding_request_routes_only_to_matching_channel() {
        let mut request = KeyBindingRequest::new();
        request.keycodes.push(19);
        let mut payload = request.write_to_bytes().expect("KeyBindingRequest");
        let message_id = InputMessageId::INPUT_MESSAGE_KEY_BINDING_REQUEST as u16;
        payload.splice(0..0, [(message_id >> 8) as u8, message_id as u8]);
        let pkt = test_packet(0x0f, FRAME_TYPE_FIRST | FRAME_TYPE_LAST, None, &payload);
        let injected_input_channels = HashSet::from([0x0f]);

        assert!(is_injected_input_binding_request(
            &pkt,
            &injected_input_channels
        ));
        assert!(!is_injected_input_binding_request(
            &test_packet(0x03, FRAME_TYPE_FIRST | FRAME_TYPE_LAST, None, &payload,),
            &injected_input_channels
        ));
    }

    #[test]
    fn input_binding_response_is_success_on_same_channel() {
        let response = build_input_binding_response(0x0f).expect("KeyBindingResponse");
        assert_eq!(response.channel, 0x0f);
        assert_eq!(
            u16::from_be_bytes([response.payload[0], response.payload[1]]),
            InputMessageId::INPUT_MESSAGE_KEY_BINDING_RESPONSE as u16
        );
        let parsed = KeyBindingResponse::parse_from_bytes(&response.payload[2..])
            .expect("parse KeyBindingResponse");
        assert_eq!(parsed.status(), MessageStatus::STATUS_SUCCESS as i32);
    }

    #[test]
    fn media_tap_keeps_single_frame_packets_intact() {
        let mut ctx = test_ctx();
        let pkt = test_packet(
            0x21,
            FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
            None,
            &[0x00, 0x01, 0xAA, 0xBB],
        );

        let assembled = reassemble_media_packet(&mut ctx.media_fragments, &pkt);

        assert_eq!(assembled, Some(vec![0x00, 0x01, 0xAA, 0xBB]));
        assert!(!ctx.media_fragments.contains_key(&0x21));
    }

    #[test]
    fn media_tap_reassembles_fragmented_packets() {
        let mut ctx = test_ctx();
        let first = test_packet(0x21, FRAME_TYPE_FIRST, Some(6), &[0x00, 0x01, 0xAA]);
        let middle = test_packet(0x21, 0, None, &[0xBB]);
        let last = test_packet(0x21, FRAME_TYPE_LAST, None, &[0xCC, 0xDD]);

        assert_eq!(
            reassemble_media_packet(&mut ctx.media_fragments, &first),
            None
        );
        assert_eq!(
            reassemble_media_packet(&mut ctx.media_fragments, &middle),
            None
        );
        assert_eq!(
            reassemble_media_packet(&mut ctx.media_fragments, &last),
            Some(vec![0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD])
        );
        assert!(!ctx.media_fragments.contains_key(&0x21));
    }

    #[test]
    fn media_tap_drops_length_mismatches() {
        let mut ctx = test_ctx();
        let first = test_packet(0x21, FRAME_TYPE_FIRST, Some(7), &[0x00, 0x01, 0xAA]);
        let last = test_packet(0x21, FRAME_TYPE_LAST, None, &[0xBB, 0xCC]);

        assert_eq!(
            reassemble_media_packet(&mut ctx.media_fragments, &first),
            None
        );
        assert_eq!(
            reassemble_media_packet(&mut ctx.media_fragments, &last),
            None
        );
        assert!(!ctx.media_fragments.contains_key(&0x21));
    }

    #[cfg(feature = "wasm-scripting")]
    #[test]
    fn wasm_decision_maps_drop_and_sendback_by_replacement() {
        assert!(matches!(
            wasm_decision_to_packet_action(Decision::Forward, false),
            None
        ));
        assert!(matches!(
            wasm_decision_to_packet_action(Decision::Forward, true),
            None
        ));
        assert!(matches!(
            wasm_decision_to_packet_action(Decision::Drop, true),
            Some(PacketAction::SendBack)
        ));
        assert!(matches!(
            wasm_decision_to_packet_action(Decision::Drop, false),
            Some(PacketAction::Drop)
        ));
    }
}
