use crate::config::AppConfig;
use crate::inject_displays::{
    read_inject_displays_file_sync, InjectDisplayInsets, InjectDisplayProfile,
};
pub use crate::media_tap::{
    media_tcp_server, AudioStreamConfig, MediaSink, MediaStreamInfo, MediaStreamKind,
};
use crate::mitm::get_name;
use crate::mitm::protos::config::Status;
use crate::mitm::protos::Config as ProtoConfig;
use crate::mitm::protos::MediaMessageId::*;
use crate::mitm::protos::*;
use crate::mitm::ModifyContext;
use crate::mitm::Packet;
use crate::mitm::ProxyType;
use crate::mitm::{ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST, FRAME_TYPE_MASK};
use protobuf::Enum;
use protobuf::Message;
use simplelog::*;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::Sender;

// Just a generic Result type to ease error handling for us. Errors in multithreaded
// async contexts needs some extra restrictions
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum InjectedMediaPhase {
    #[default]
    Idle,
    SetupSeen,
    FocusSent,
    Started,
    Streaming,
}

impl InjectedMediaPhase {
    fn can_stream(self) -> bool {
        matches!(self, Self::Started | Self::Streaming)
    }

    fn awaiting_focus(self) -> bool {
        matches!(self, Self::SetupSeen)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct InjectedMediaState {
    phase: InjectedMediaPhase,
    session_id: i32,
    ack_counter: u32,
    last_flags: u8,
    trace_after_start: u16,
}

#[derive(Clone, Debug)]
pub struct InjectedDisplayService {
    pub media_service_id: i32,
    pub input_service_id: Option<i32>,
    pub display_type: DisplayType,
    pub inject_display_id: String,
}

#[derive(Clone)]
struct DisplayProfile {
    inject_display_id: String,
    display_type: DisplayType,
    display_id: u32,
    codec_resolution: VideoCodecResolutionType,
    frame_rate: VideoFrameRateType,
    initial_content_keycode: Option<KeyCode>,
    width_margin: u32,
    height_margin: u32,
    content_insets: Option<InjectDisplayInsets>,
    stable_content_insets: Option<InjectDisplayInsets>,
    density: u32,
    viewing_distance: u32,
    input_touchscreen: bool,
    input_source: bool,
}

fn injected_display_label(display_type: DisplayType) -> &'static str {
    match display_type {
        DisplayType::DISPLAY_TYPE_MAIN => "main",
        DisplayType::DISPLAY_TYPE_CLUSTER => "cluster",
        DisplayType::DISPLAY_TYPE_AUXILIARY => "aux",
    }
}

fn max_existing_video_display_id(msg: &ServiceDiscoveryResponse) -> u32 {
    msg.services
        .iter()
        .filter(|svc| !svc.media_sink_service.video_configs.is_empty())
        .map(|svc| svc.media_sink_service.display_id())
        .max()
        .unwrap_or(0)
}

fn profile_from_config(profile: &InjectDisplayProfile, display_id: u32) -> DisplayProfile {
    DisplayProfile {
        inject_display_id: profile.id.clone(),
        display_type: profile.display_type,
        display_id,
        codec_resolution: profile.codec_resolution,
        frame_rate: profile.frame_rate,
        initial_content_keycode: if profile.display_type == DisplayType::DISPLAY_TYPE_AUXILIARY {
            Some(
                profile
                    .initial_content_keycode
                    .unwrap_or(KeyCode::KEYCODE_NAVIGATION),
            )
        } else {
            None
        },
        width_margin: profile.width_margin,
        height_margin: profile.height_margin,
        content_insets: profile.content_insets.clone(),
        stable_content_insets: profile.stable_content_insets.clone(),
        density: profile.density,
        viewing_distance: profile.viewing_distance,
        input_touchscreen: profile.input_touchscreen,
        input_source: profile.input_source,
    }
}

fn display_profiles(msg: &ServiceDiscoveryResponse, cfg: &AppConfig) -> Vec<DisplayProfile> {
    let file = match read_inject_displays_file_sync(&cfg.inject_displays_file) {
        Ok(file) => file,
        Err(err) => {
            warn!(
                "<yellow>display injection:</> failed to read {}: {:#}",
                cfg.inject_displays_file.display(),
                err
            );
            return Vec::new();
        }
    };

    if !file.enabled {
        return Vec::new();
    }

    let mut next_display_id = max_existing_video_display_id(msg).saturating_add(1);
    let mut profiles = Vec::new();

    for profile in file.displays.iter().filter(|profile| profile.enabled) {
        profiles.push(profile_from_config(profile, next_display_id));
        next_display_id = next_display_id.saturating_add(1);
    }

    profiles
}

fn has_input_display(msg: &ServiceDiscoveryResponse, display_id: u32) -> bool {
    msg.services.iter().any(|svc| {
        svc.input_source_service.is_some() && svc.input_source_service.display_id() == display_id
    })
}

fn next_service_id(msg: &ServiceDiscoveryResponse) -> i32 {
    msg.services.iter().map(|s| s.id()).max().unwrap_or(0) + 1
}

fn insets_from_profile(value: Option<&InjectDisplayInsets>) -> Insets {
    let mut insets = Insets::new();
    if let Some(value) = value {
        insets.set_top(value.top);
        insets.set_bottom(value.bottom);
        insets.set_left(value.left);
        insets.set_right(value.right);
    }
    insets
}

fn create_media_sink_service(id: i32, profile: DisplayProfile) -> Service {
    let mut margins = Insets::new();
    margins.set_top(profile.height_margin / 2);
    margins.set_bottom(profile.height_margin / 2);
    margins.set_left(profile.width_margin / 2);
    margins.set_right(profile.width_margin / 2);

    let mut ui_config = UiConfig::new();
    ui_config.margins = Some(margins).into();
    ui_config.content_insets = Some(insets_from_profile(profile.content_insets.as_ref())).into();
    ui_config.stable_content_insets =
        Some(insets_from_profile(profile.stable_content_insets.as_ref())).into();
    ui_config.set_ui_theme(UiTheme::UI_THEME_AUTOMATIC);

    let mut video_cfg = VideoConfiguration::new();
    video_cfg.set_codec_resolution(profile.codec_resolution);
    video_cfg.set_frame_rate(profile.frame_rate);
    video_cfg.set_width_margin(profile.width_margin);
    video_cfg.set_height_margin(profile.height_margin);
    video_cfg.set_density(profile.density);
    video_cfg.set_decoder_additional_depth(0);
    video_cfg.set_viewing_distance(profile.viewing_distance);
    video_cfg.set_pixel_aspect_ratio_e4(10000);
    video_cfg.set_real_density(profile.density);
    video_cfg.set_video_codec_type(MediaCodecType::MEDIA_CODEC_VIDEO_H264_BP);
    video_cfg.ui_config = Some(ui_config).into();

    let mut sink = MediaSinkService::new();
    sink.set_available_type(MediaCodecType::MEDIA_CODEC_VIDEO_H264_BP);
    sink.video_configs.push(video_cfg);
    sink.set_display_id(profile.display_id);
    sink.set_display_type(profile.display_type);
    if profile.display_type == DisplayType::DISPLAY_TYPE_AUXILIARY {
        if let Some(keycode) = profile.initial_content_keycode {
            sink.set_initial_content_keycode(keycode);
        }
    }

    let mut service = Service::new();
    service.set_id(id);
    service.media_sink_service = Some(sink).into();
    service
}

fn content_dimension(codec_dimension: i32, margin: u32) -> i32 {
    let codec_dimension = codec_dimension.max(1) as u32;
    codec_dimension
        .saturating_sub(margin.min(codec_dimension.saturating_sub(1)))
        .max(1) as i32
}

fn touchscreen_dimensions(profile: &DisplayProfile) -> (i32, i32) {
    let (codec_width, codec_height) =
        crate::inject_displays::video_resolution_dimensions(profile.codec_resolution);
    (
        content_dimension(codec_width, profile.width_margin),
        content_dimension(codec_height, profile.height_margin),
    )
}

fn create_input_source_service(id: i32, profile: DisplayProfile) -> Service {
    let keycodes = match profile.display_type {
        DisplayType::DISPLAY_TYPE_CLUSTER => vec![19, 20, 21, 22, 23],
        DisplayType::DISPLAY_TYPE_AUXILIARY => {
            vec![3, 4, 5, 6, 84, 85, 87, 88, 126, 127, 65537, 65538, 65540]
        }
        DisplayType::DISPLAY_TYPE_MAIN => Vec::new(),
    };

    let mut source = InputSourceService::new();
    source.keycodes_supported = keycodes;
    if profile.input_touchscreen {
        let mut touchscreen = input_source_service::TouchScreen::new();
        let (touch_width, touch_height) = touchscreen_dimensions(&profile);
        touchscreen.set_width(touch_width);
        touchscreen.set_height(touch_height);
        touchscreen.set_type(TouchScreenType::RESISTIVE);
        touchscreen.set_is_secondary(profile.display_type != DisplayType::DISPLAY_TYPE_MAIN);
        source.touchscreen.push(touchscreen);
    }
    source.set_display_id(profile.display_id);

    let mut service = Service::new();
    service.set_id(id);
    service.input_source_service = Some(source).into();
    service
}

pub fn add_display_services(
    msg: &mut ServiceDiscoveryResponse,
    cfg: &AppConfig,
) -> Vec<InjectedDisplayService> {
    if !cfg.mitm {
        return Vec::new();
    }

    let mut injected = Vec::new();
    for profile in display_profiles(msg, cfg) {
        let media_service_id = next_service_id(msg);
        msg.services
            .push(create_media_sink_service(media_service_id, profile.clone()));

        let input_service_id =
            if profile.input_source && !has_input_display(msg, profile.display_id) {
                let input_service_id = next_service_id(msg);
                msg.services.push(create_input_source_service(
                    input_service_id,
                    profile.clone(),
                ));
                Some(input_service_id)
            } else {
                None
            };

        injected.push(InjectedDisplayService {
            media_service_id,
            input_service_id,
            display_type: profile.display_type,
            inject_display_id: profile.inject_display_id.clone(),
        });
    }

    injected
}

fn injected_max_unacked(_display_type: DisplayType) -> u32 {
    // This is a virtual/injected sink: we do not actually render/buffer frames
    // like a native HU display. Keep the phone-side unacked window to one
    // complete media frame for every injected display. ACK values themselves
    // remain cumulative counters, matching open-android-auto's AVMediaAck
    // handling.
    1
}

fn first_fragment_message_id(pkt: &Packet) -> Option<u16> {
    if pkt.payload.len() < 2 {
        return None;
    }

    match pkt.flags & FRAME_TYPE_MASK {
        f if f == FRAME_TYPE_FIRST || f == (FRAME_TYPE_FIRST | FRAME_TYPE_LAST) => {
            Some(u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]))
        }
        _ => None,
    }
}

fn rewrite_media_config_ready(pkt: &mut Packet, max_unacked: u32) -> Result<()> {
    let mut cfg = ProtoConfig::new();
    cfg.set_status(Status::STATUS_READY);
    cfg.set_max_unacked(max_unacked);
    cfg.configuration_indices.push(0);

    let mut payload = cfg.write_to_bytes()?;
    payload.insert(0, ((MEDIA_MESSAGE_CONFIG as u16) >> 8) as u8);
    payload.insert(1, ((MEDIA_MESSAGE_CONFIG as u16) & 0xff) as u8);
    pkt.payload = payload;
    // Payload was rebuilt, so any old fragment metadata must be cleared.
    pkt.final_length = None;
    pkt.flags = (pkt.flags & !FRAME_TYPE_MASK) | FRAME_TYPE_FIRST | FRAME_TYPE_LAST;
    Ok(())
}

fn rewrite_media_ack(pkt: &mut Packet, session_id: i32, ack_counter: u32) -> Result<()> {
    let mut ack = Ack::new();
    ack.set_session_id(session_id);
    ack.set_ack(ack_counter);

    let mut payload = ack.write_to_bytes()?;
    payload.insert(0, ((MEDIA_MESSAGE_ACK as u16) >> 8) as u8);
    payload.insert(1, ((MEDIA_MESSAGE_ACK as u16) & 0xff) as u8);
    pkt.payload = payload;
    // Payload was rebuilt, so any old fragment metadata must be cleared.
    pkt.final_length = None;
    pkt.flags = (pkt.flags & !FRAME_TYPE_MASK) | FRAME_TYPE_FIRST | FRAME_TYPE_LAST;
    Ok(())
}

fn rewrite_video_focus_notification(
    pkt: &mut Packet,
    focus: VideoFocusMode,
    unsolicited: bool,
) -> Result<()> {
    let mut notification = VideoFocusNotification::new();
    notification.set_focus(focus);
    notification.set_unsolicited(unsolicited);

    let mut payload = notification.write_to_bytes()?;
    payload.insert(
        0,
        ((MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16) >> 8) as u8,
    );
    payload.insert(
        1,
        ((MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16) & 0xff) as u8,
    );
    pkt.payload = payload;
    // Payload was rebuilt, so any old fragment metadata must be cleared.
    pkt.final_length = None;
    pkt.flags = (pkt.flags & !FRAME_TYPE_MASK) | FRAME_TYPE_FIRST | FRAME_TYPE_LAST;
    Ok(())
}

fn ensure_map_album_art_h264_virtual_tap(
    proxy_type: ProxyType,
    ctx: &mut ModifyContext,
    cfg: &AppConfig,
) {
    let Some(target_display_id) = crate::map_album_art_h264::target_display_id(cfg) else {
        if !ctx.map_album_art_h264_virtual_taps.is_empty() {
            info!(
                "{} <blue>map album art h264:</> dropping internal video tap(s); source is no longer rust_h264",
                get_name(proxy_type)
            );
            ctx.map_album_art_h264_virtual_taps.clear();
            crate::map_album_art_h264::clear_internal_tap_channel();
        }
        return;
    };

    let target_channels: Vec<u8> = ctx
        .injected_media_profile_ids
        .iter()
        .filter_map(|(&channel, profile_id)| {
            if profile_id == target_display_id {
                Some(channel)
            } else {
                None
            }
        })
        .collect();

    if target_channels.is_empty() {
        if !ctx.map_album_art_h264_virtual_taps.is_empty() {
            info!(
                "{} <blue>map album art h264:</> dropping internal video tap(s); target display <b>{}</> is not currently mapped",
                get_name(proxy_type),
                target_display_id
            );
            ctx.map_album_art_h264_virtual_taps.clear();
            crate::map_album_art_h264::clear_internal_tap_channel();
        }
        return;
    }

    if let Some(&channel) = target_channels.first() {
        crate::map_album_art_h264::set_internal_tap_channel(target_display_id, channel);
    }

    ctx.map_album_art_h264_virtual_taps
        .retain(|channel, _| target_channels.contains(channel));

    for channel in target_channels {
        if ctx.map_album_art_h264_virtual_taps.contains_key(&channel) {
            continue;
        }

        let Some(sink) = ctx.media_channels.get(&channel).cloned() else {
            continue;
        };

        let receiver = sink.subscribe();
        sink.note_client_connected();
        ctx.map_album_art_h264_virtual_taps
            .insert(channel, receiver);

        info!(
            "{} <blue>map album art h264:</> internal video tap subscribed display=<b>{}</> channel=<b>{:#04x}</>; requesting injected media stream",
            get_name(proxy_type),
            target_display_id,
            channel
        );
    }
}

/// Minimum gap between two keyframe-request focus toggles on the same real video
/// channel. Each toggle restarts the phone's encoder and is visible on the real HU,
/// so a flapping tap client must not turn into a stream of restarts.
const REAL_VIDEO_KEYFRAME_COOLDOWN: Duration = Duration::from_secs(5);

/// Parse a plain (decrypted, single-frame) VIDEO_FOCUS_NOTIFICATION payload
/// (2-byte message id + protobuf) and return its focus mode.
fn parse_video_focus_notification(payload: &[u8]) -> Option<VideoFocusMode> {
    let id = u16::from_be_bytes([*payload.first()?, *payload.get(1)?]);
    if id != MEDIA_MESSAGE_VIDEO_FOCUS_NOTIFICATION as u16 {
        return None;
    }
    VideoFocusNotification::parse_from_bytes(&payload[2..])
        .ok()
        .map(|n| n.focus())
}

/// Record the focus the real HU reports on a real (non-injected) video channel.
/// Called for HU -> phone packets only.
pub fn observe_real_video_focus(pkt: &Packet, ctx: &mut ModifyContext) {
    if !ctx.real_video_channels.contains_key(&pkt.channel)
        || (pkt.flags & FRAME_TYPE_MASK) != (FRAME_TYPE_FIRST | FRAME_TYPE_LAST)
    {
        return;
    }
    if let Some(focus) = parse_video_focus_notification(&pkt.payload) {
        ctx.real_video_hu_focus.insert(pkt.channel, focus);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum KeyframeToggleDecision {
    /// Toggle NATIVE -> `restore` (the focus the HU currently holds).
    Toggle { restore: VideoFocusMode },
    /// The HU itself is not projecting this channel; do not force it.
    SkipHuNotProjected,
    /// A toggle ran too recently; try again later.
    SkipCooldown,
}

fn keyframe_toggle_decision(
    hu_focus: Option<VideoFocusMode>,
    last_toggle: Option<Instant>,
    now: Instant,
) -> KeyframeToggleDecision {
    // Unknown focus (HU has not reported any yet) while the phone is already
    // streaming means projected; fall back to plain PROJECTED.
    let restore = match hu_focus {
        None => VideoFocusMode::VIDEO_FOCUS_PROJECTED,
        Some(
            f @ (VideoFocusMode::VIDEO_FOCUS_PROJECTED
            | VideoFocusMode::VIDEO_FOCUS_PROJECTED_NO_INPUT_FOCUS),
        ) => f,
        Some(_) => return KeyframeToggleDecision::SkipHuNotProjected,
    };
    match last_toggle {
        Some(t) if now.duration_since(t) < REAL_VIDEO_KEYFRAME_COOLDOWN => {
            KeyframeToggleDecision::SkipCooldown
        }
        _ => KeyframeToggleDecision::Toggle { restore },
    }
}

/// On a fresh media tap client for a real (HU-advertised) video channel (main,
/// cluster or aux), ask the phone for a new IDR by sending an unsolicited
/// VIDEO_FOCUS_NOTIFICATION native→projected toggle -- the same toggle used for
/// injected displays on tap connect. Without it the tap waits for the phone's
/// next natural keyframe, which on the main channel was observed at ~65 s.
///
/// Unlike injected displays the real HU shows this stream too, so:
/// - nothing is sent while the HU itself holds NATIVE focus on the channel;
/// - the focus restored afterwards is the one the HU last reported;
/// - toggles are rate-limited per channel (a client that connected during the
///   cooldown is kept pending and served once it expires);
/// - both packets are queued atomically (reserved together) or not at all, so
///   the phone is never left stuck in NATIVE.
///
/// The first sighting of a channel (new session) only records the current
/// connect generation: a session start already produces an IDR by itself.
fn maybe_request_real_video_keyframe(
    proxy_type: ProxyType,
    ctx: &mut ModifyContext,
    cfg: &AppConfig,
    tx: &Sender<Packet>,
) -> Result<()> {
    if proxy_type != ProxyType::HeadUnit
        || !cfg.media_tap_keyframe_toggle
        || ctx.real_video_channels.is_empty()
    {
        return Ok(());
    }

    let now = Instant::now();
    let mut candidates: Vec<(u8, DisplayType, u64)> = Vec::new();
    for (&channel, &display_type) in &ctx.real_video_channels {
        let Some(sink) = ctx.media_channels.get(&channel) else {
            continue;
        };
        let connect_gen = sink.client_connect_generation();
        let has_tap_client = sink.has_subscribers();
        match ctx.real_video_connect_gen.get(&channel).copied() {
            // First sighting this session: only record.
            None => {
                ctx.real_video_connect_gen.insert(channel, connect_gen);
            }
            Some(seen) if connect_gen > seen => {
                if has_tap_client {
                    candidates.push((channel, display_type, connect_gen));
                } else {
                    // Client already gone again; nothing to serve.
                    ctx.real_video_connect_gen.insert(channel, connect_gen);
                }
            }
            Some(_) => {}
        }
    }

    for (channel, display_type, connect_gen) in candidates {
        let restore = match keyframe_toggle_decision(
            ctx.real_video_hu_focus.get(&channel).copied(),
            ctx.real_video_last_toggle.get(&channel).copied(),
            now,
        ) {
            KeyframeToggleDecision::Toggle { restore } => restore,
            KeyframeToggleDecision::SkipHuNotProjected => {
                debug!(
                    "{} media tap keyframe request: HU focus on channel <b>{:#04x}</> is not projected; skipped",
                    get_name(proxy_type),
                    channel
                );
                ctx.real_video_connect_gen.insert(channel, connect_gen);
                continue;
            }
            // Generation left unconsumed: retried once the cooldown has passed.
            KeyframeToggleDecision::SkipCooldown => continue,
        };

        let flags = ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST;
        let mut native_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(
            &mut native_pkt,
            VideoFocusMode::VIDEO_FOCUS_NATIVE,
            true,
        )?;
        let mut restore_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(&mut restore_pkt, restore, true)?;

        // Reserve both slots up front: both packets go out or neither does.
        let permits = match tx.try_reserve_many(2) {
            Ok(permits) => permits,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                // Generation left unconsumed: retried on the next call.
                debug!(
                    "{} media tap keyframe request: queue busy on channel <b>{:#04x}</>; will retry",
                    get_name(proxy_type),
                    channel
                );
                continue;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err("media tap keyframe request queue closed".into());
            }
        };

        info!(
            "{} <blue>media tap:</> new tap client on real video channel <b>{:#04x}</> ({:?}); requesting keyframe via VIDEO_FOCUS_NOTIFICATION native→{:?}",
            get_name(proxy_type),
            channel,
            display_type,
            restore
        );

        for (permit, pkt) in permits.zip([native_pkt, restore_pkt]) {
            permit.send(pkt);
        }
        ctx.real_video_connect_gen.insert(channel, connect_gen);
        ctx.real_video_last_toggle.insert(channel, now);
    }

    Ok(())
}

pub fn maybe_emit_pending_injected_focus(
    proxy_type: ProxyType,
    ctx: &mut ModifyContext,
    cfg: &AppConfig,
    tx: &Sender<Packet>,
) -> Result<()> {
    ensure_map_album_art_h264_virtual_tap(proxy_type, ctx, cfg);
    maybe_request_real_video_keyframe(proxy_type, ctx, cfg, tx)?;

    let mut ready_channels: Vec<(u8, u8, bool, DisplayType)> = Vec::new();
    let mut toggle_channels: Vec<(u8, u8, DisplayType)> = Vec::new();
    let mut release_channels: Vec<(u8, u8, DisplayType)> = Vec::new();
    let mut connect_gen_updates: Vec<(u8, u64)> = Vec::new();
    let mut tap_presence_updates: Vec<(u8, bool)> = Vec::new();

    for (&channel, state) in &ctx.injected_media_state {
        let sink = ctx.media_channels.get(&channel);
        let has_tap_client = sink.map(|s| s.has_subscribers()).unwrap_or(false);
        let connect_gen = sink
            .map(|s| s.client_connect_generation())
            .unwrap_or_default();
        let seen_connect_gen = ctx
            .injected_media_connect_gen
            .get(&channel)
            .copied()
            .unwrap_or_default();
        let new_connection = connect_gen > seen_connect_gen;
        let had_tap_client = ctx
            .injected_media_had_tap_client
            .get(&channel)
            .copied()
            .unwrap_or(false);
        let lost_last_consumer = had_tap_client && !has_tap_client;

        connect_gen_updates.push((channel, connect_gen));
        tap_presence_updates.push((channel, has_tap_client));

        let Some(&display_type) = ctx.injected_media_display.get(&channel) else {
            continue;
        };
        let display_label = injected_display_label(display_type);

        if new_connection
            && has_tap_client
            && matches!(
                state.phase,
                InjectedMediaPhase::FocusSent
                    | InjectedMediaPhase::Started
                    | InjectedMediaPhase::Streaming
            )
        {
            toggle_channels.push((channel, state.last_flags, display_type));
        }

        // Reconnect into Idle: re-acquire projected focus so the phone restarts the stream.
        if new_connection && has_tap_client && state.phase == InjectedMediaPhase::Idle {
            info!(
                "{} <blue>injected media:</> new {} tap client on channel {:#04x} in idle phase; re-acquiring projected focus",
                get_name(proxy_type),
                display_label,
                channel
            );
            ready_channels.push((channel, state.last_flags, has_tap_client, display_type));
        }

        if lost_last_consumer
            && !cfg.inject_force_focus_without_tap
            && matches!(
                state.phase,
                InjectedMediaPhase::FocusSent
                    | InjectedMediaPhase::Started
                    | InjectedMediaPhase::Streaming
            )
        {
            release_channels.push((channel, state.last_flags, display_type));
        }

        if !state.phase.awaiting_focus() {
            continue;
        }

        debug!(
            "{} deferred_focus check: ch={:#04x} tap_client={} force={} media_channels_has_sink={} connect_gen={} seen_connect_gen={} new_connection={}",
            get_name(proxy_type),
            channel,
            has_tap_client,
            cfg.inject_force_focus_without_tap,
            ctx.media_channels.contains_key(&channel),
            connect_gen,
            seen_connect_gen,
            new_connection
        );

        if has_tap_client || cfg.inject_force_focus_without_tap {
            ready_channels.push((channel, state.last_flags, has_tap_client, display_type));
        }
    }

    // Reacquire projected focus on fresh injected-video tap connections even if we do not
    // currently have injected media runtime state for that channel.
    for (&channel, &display_type) in &ctx.injected_media_display {
        if ctx.injected_media_state.contains_key(&channel) {
            continue;
        }

        let Some(sink) = ctx.media_channels.get(&channel) else {
            continue;
        };

        let has_tap_client = sink.has_subscribers();
        let connect_gen = sink.client_connect_generation();
        let seen_connect_gen = ctx
            .injected_media_connect_gen
            .get(&channel)
            .copied()
            .unwrap_or_default();
        let new_connection = connect_gen > seen_connect_gen;

        connect_gen_updates.push((channel, connect_gen));
        tap_presence_updates.push((channel, has_tap_client));

        if new_connection && has_tap_client {
            debug!(
                "{} deferred_focus check: ch={:#04x} phase=absent tap_client=true force={} media_channels_has_sink=true connect_gen={} seen_connect_gen={} new_connection=true",
                get_name(proxy_type),
                channel,
                cfg.inject_force_focus_without_tap,
                connect_gen,
                seen_connect_gen,
            );
            toggle_channels.push((
                channel,
                ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
                display_type,
            ));
        }
    }

    for (channel, connect_gen) in connect_gen_updates {
        ctx.injected_media_connect_gen.insert(channel, connect_gen);
    }

    for (channel, has_tap_client) in tap_presence_updates {
        ctx.injected_media_had_tap_client
            .insert(channel, has_tap_client);
    }

    for (channel, flags, display_type) in release_channels {
        let mut release_focus_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(
            &mut release_focus_pkt,
            VideoFocusMode::VIDEO_FOCUS_NATIVE,
            true,
        )?;

        info!(
            "{} <blue>injected media:</> last {} tap client disconnected on channel <b>{:#04x}</>; releasing projected focus",
            get_name(proxy_type),
            injected_display_label(display_type),
            channel
        );

        match tx.try_send(release_focus_pkt) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "{} <yellow>injected focus release backpressure:</> queue full while sending native focus for channel <b>{:#04x}</>; will retry",
                    get_name(proxy_type),
                    channel
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err("injected focus queue closed".into());
            }
        }
    }

    for (channel, flags, display_type) in toggle_channels {
        let mut drop_focus_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(
            &mut drop_focus_pkt,
            VideoFocusMode::VIDEO_FOCUS_NATIVE,
            true,
        )?;

        let mut project_focus_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(
            &mut project_focus_pkt,
            VideoFocusMode::VIDEO_FOCUS_PROJECTED,
            true,
        )?;

        info!(
            "{} <blue>injected media:</> {} tap client connected on channel <b>{:#04x}</>; toggling VIDEO_FOCUS_NOTIFICATION native→projected",
            get_name(proxy_type),
            injected_display_label(display_type),
            channel
        );

        let mut drop_sent = false;
        match tx.try_send(drop_focus_pkt) {
            Ok(()) => {
                drop_sent = true;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "{} <yellow>injected focus toggle backpressure:</> queue full while sending native focus for channel <b>{:#04x}</>; will retry",
                    get_name(proxy_type),
                    channel
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err("injected focus queue closed".into());
            }
        }

        match tx.try_send(project_focus_pkt) {
            Ok(()) => {
                debug!(
                    "{} injected focus toggle on channel <b>{:#04x}</>: display={} native_sent={} projected_sent=true",
                    get_name(proxy_type),
                    channel,
                    injected_display_label(display_type),
                    drop_sent
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "{} <yellow>injected focus toggle backpressure:</> queue full while sending projected focus for channel <b>{:#04x}</>; will retry",
                    get_name(proxy_type),
                    channel
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err("injected focus queue closed".into());
            }
        }
    }

    for (channel, flags, has_tap_client, display_type) in ready_channels {
        let mut focus_pkt = Packet {
            channel,
            flags,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(
            &mut focus_pkt,
            VideoFocusMode::VIDEO_FOCUS_PROJECTED,
            true,
        )?;
        info!(
            "{} <blue>injected media:</> synthesized VIDEO_FOCUS_NOTIFICATION on channel <b>{:#04x}</> display={} tap_client={} force={}",
            get_name(proxy_type),
            channel,
            injected_display_label(display_type),
            has_tap_client,
            cfg.inject_force_focus_without_tap
        );

        match tx.try_send(focus_pkt) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "{} <yellow>deferred focus backpressure:</> queue full while emitting focus for channel <b>{:#04x}</>; will retry",
                    get_name(proxy_type),
                    channel
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                return Err("injected focus queue closed".into());
            }
        }
    }

    Ok(())
}

pub fn emulate_injected_media_packet(
    proxy_type: ProxyType,
    pkt: &mut Packet,
    ctx: &mut ModifyContext,
    reassembled_frame: Option<&[u8]>,
    has_fragment_state: bool,
) -> Result<bool> {
    let message_id = first_fragment_message_id(pkt)
        .or_else(|| {
            reassembled_frame.and_then(|frame| {
                if frame.len() >= 2 {
                    Some(u16::from_be_bytes([frame[0], frame[1]]))
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            if has_fragment_state {
                Some(MEDIA_MESSAGE_DATA.value() as u16)
            } else {
                None
            }
        });

    let Some(message_id) = message_id else {
        return Ok(false);
    };

    let data = reassembled_frame
        .and_then(|frame| frame.get(2..))
        .or_else(|| pkt.payload.get(2..))
        .unwrap_or_default();
    let state = ctx.injected_media_state.entry(pkt.channel).or_default();
    let display_type = ctx
        .injected_media_display
        .get(&pkt.channel)
        .copied()
        .unwrap_or(DisplayType::DISPLAY_TYPE_CLUSTER);
    let max_unacked = injected_max_unacked(display_type);

    match MediaMessageId::from_i32(message_id.into()).unwrap_or(MEDIA_MESSAGE_DATA) {
        MEDIA_MESSAGE_SETUP => {
            state.phase = InjectedMediaPhase::SetupSeen;
            state.session_id = 0;
            state.ack_counter = 0;
            state.last_flags = pkt.flags;
            info!(
                "{} <blue>injected media:</> SETUP on channel <b>{:#04x}</> display={:?} max_unacked={}",
                get_name(proxy_type),
                pkt.channel,
                display_type,
                max_unacked
            );
            // Virtual sink: immediately advertise readiness and keep unacked window tiny.
            rewrite_media_config_ready(pkt, max_unacked)?;
            Ok(true)
        }
        MEDIA_MESSAGE_START => {
            if let Ok(msg) = Start::parse_from_bytes(data) {
                state.session_id = msg.session_id();
                state.ack_counter = 0;
                state.phase = InjectedMediaPhase::Started;
                state.last_flags = pkt.flags;
                state.trace_after_start = 128;
                info!(
                    "{} <blue>injected media:</> START on channel <b>{:#04x}</> display={:?} session_id={} cfg_index={}",
                    get_name(proxy_type),
                    pkt.channel,
                    display_type,
                    msg.session_id(),
                    msg.configuration_index()
                );
            } else {
                warn!(
                    "{} <yellow>injected media:</> START parse failed on channel <b>{:#04x}</> display={:?}",
                    get_name(proxy_type),
                    pkt.channel,
                    display_type
                );
            }
            // Native sinks do not emit a control reply for START. Emitting CONFIG here
            // can stall phone-side control flow right after injected startup.
            Ok(false)
        }
        MEDIA_MESSAGE_DATA => {
            if reassembled_frame.is_none()
                && (has_fragment_state
                    || pkt.flags & FRAME_TYPE_MASK != (FRAME_TYPE_FIRST | FRAME_TYPE_LAST))
            {
                debug!(
                    "{} <blue>injected media:</> fragment_wait on channel <b>{:#04x}</> display={:?}",
                    get_name(proxy_type),
                    pkt.channel,
                    display_type
                );
                return Ok(false);
            }

            if state.phase.can_stream() {
                state.phase = InjectedMediaPhase::Streaming;
                // ACK is emitted only after a complete media message has been
                // reassembled/received. The ACK value is a cumulative counter
                // for this media session, not a constant credit token.
                state.ack_counter = state.ack_counter.saturating_add(1);
                rewrite_media_ack(pkt, state.session_id, state.ack_counter)?;
                if state.ack_counter == 1 || state.ack_counter % 256 == 0 {
                    debug!(
                        "{} <blue>injected media:</> DATA ack on channel <b>{:#04x}</> display={:?} session_id={} ack={}",
                        get_name(proxy_type),
                        pkt.channel,
                        display_type,
                        state.session_id,
                        state.ack_counter
                    );
                }
                return Ok(true);
            }

            warn!(
                "{} <yellow>injected media:</> state_not_started on channel <b>{:#04x}</> display={:?}",
                get_name(proxy_type),
                pkt.channel,
                display_type
            );
            Ok(false)
        }
        MEDIA_MESSAGE_STOP => {
            info!(
                "{} <blue>injected media:</> STOP on channel <b>{:#04x}</> display={:?} session_id={} final_ack={}",
                get_name(proxy_type),
                pkt.channel,
                display_type,
                state.session_id,
                state.ack_counter
            );
            state.phase = InjectedMediaPhase::Idle;
            state.ack_counter = 0;
            state.session_id = 0;
            state.last_flags = pkt.flags;
            Ok(false)
        }
        MEDIA_MESSAGE_VIDEO_FOCUS_REQUEST => {
            let mut requested_focus = VideoFocusMode::VIDEO_FOCUS_PROJECTED;
            let mut reason = VideoFocusReason::UNKNOWN;
            if let Ok(msg) = VideoFocusRequestNotification::parse_from_bytes(data) {
                requested_focus = msg.mode();
                reason = msg.reason();
            } else {
                warn!(
                    "{} <yellow>injected media:</> VIDEO_FOCUS_REQUEST parse failed on channel <b>{:#04x}</> display={:?}",
                    get_name(proxy_type),
                    pkt.channel,
                    display_type
                );
            }

            info!(
                "{} <blue>injected media:</> VIDEO_FOCUS_REQUEST on channel <b>{:#04x}</> display={:?} focus={:?} reason={:?}",
                get_name(proxy_type),
                pkt.channel,
                display_type,
                requested_focus,
                reason
            );

            rewrite_video_focus_notification(pkt, requested_focus, false)?;
            state.phase = InjectedMediaPhase::FocusSent;
            Ok(true)
        }
        _ => {
            info!(
                "{} <blue>injected media:</> passthrough message_id=0x{:04X} on channel <b>{:#04x}</> display={:?}",
                get_name(proxy_type),
                message_id,
                pkt.channel,
                display_type
            );
            Ok(false)
        }
    }
}

#[cfg(test)]
mod keyframe_toggle_tests {
    use super::*;

    fn notification_payload(focus: VideoFocusMode) -> Vec<u8> {
        let mut pkt = Packet {
            channel: 3,
            flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
            final_length: None,
            payload: Vec::new(),
        };
        rewrite_video_focus_notification(&mut pkt, focus, false).unwrap();
        pkt.payload
    }

    #[test]
    fn parses_focus_notification() {
        for focus in [
            VideoFocusMode::VIDEO_FOCUS_NATIVE,
            VideoFocusMode::VIDEO_FOCUS_PROJECTED,
            VideoFocusMode::VIDEO_FOCUS_PROJECTED_NO_INPUT_FOCUS,
        ] {
            assert_eq!(
                parse_video_focus_notification(&notification_payload(focus)),
                Some(focus)
            );
        }
        assert_eq!(parse_video_focus_notification(&[]), None);
        assert_eq!(parse_video_focus_notification(&[0x80]), None);
        assert_eq!(
            parse_video_focus_notification(&[0x00, 0x00, 0x08, 0x01]),
            None
        );
    }

    #[test]
    fn injected_video_margins_are_consistent() {
        let profile = DisplayProfile {
            inject_display_id: "cluster-1".to_string(),
            display_type: DisplayType::DISPLAY_TYPE_CLUSTER,
            display_id: 1,
            codec_resolution: VideoCodecResolutionType::VIDEO_1920x1080,
            frame_rate: VideoFrameRateType::VIDEO_FPS_60,
            initial_content_keycode: None,
            width_margin: 660,
            height_margin: 700,
            content_insets: None,
            stable_content_insets: None,
            density: 180,
            viewing_distance: 100,
            input_touchscreen: false,
            input_source: true,
        };
        let service = create_media_sink_service(10, profile);
        let video = &service.media_sink_service.video_configs[0];
        assert_eq!(video.width_margin(), 660);
        assert_eq!(video.height_margin(), 700);
        let margins = video.ui_config.as_ref().unwrap().margins.as_ref().unwrap();
        assert_eq!(margins.left(), 330);
        assert_eq!(margins.right(), 330);
        assert_eq!(margins.top(), 350);
        assert_eq!(margins.bottom(), 350);
    }

    #[test]
    fn touchscreen_config_uses_content_dimensions_after_margins() {
        let profile = DisplayProfile {
            inject_display_id: "aux-1".to_string(),
            display_type: DisplayType::DISPLAY_TYPE_AUXILIARY,
            display_id: 2,
            codec_resolution: VideoCodecResolutionType::VIDEO_1920x1080,
            frame_rate: VideoFrameRateType::VIDEO_FPS_30,
            initial_content_keycode: None,
            width_margin: 660,
            height_margin: 700,
            content_insets: None,
            stable_content_insets: None,
            density: 160,
            viewing_distance: 300,
            input_touchscreen: true,
            input_source: true,
        };
        let service = create_input_source_service(10, profile);
        let touchscreen = &service.input_source_service.touchscreen[0];
        assert_eq!(touchscreen.width(), 1260);
        assert_eq!(touchscreen.height(), 380);
    }

    #[test]
    fn secondary_input_source_service_advertises_matched_touchscreen() {
        let profile = DisplayProfile {
            inject_display_id: "aux-1".to_string(),
            display_type: DisplayType::DISPLAY_TYPE_AUXILIARY,
            display_id: 2,
            codec_resolution: VideoCodecResolutionType::VIDEO_1280x720,
            frame_rate: VideoFrameRateType::VIDEO_FPS_30,
            initial_content_keycode: Some(KeyCode::KEYCODE_NAVIGATION),
            width_margin: 0,
            height_margin: 0,
            content_insets: None,
            stable_content_insets: None,
            density: 160,
            viewing_distance: 300,
            input_touchscreen: true,
            input_source: true,
        };
        let service = create_input_source_service(10, profile);
        let source = service.input_source_service.as_ref().unwrap();
        assert_eq!(source.display_id(), 2);
        assert_eq!(
            source.keycodes_supported,
            vec![3, 4, 5, 6, 84, 85, 87, 88, 126, 127, 65537, 65538, 65540]
        );
        assert_eq!(source.touchscreen.len(), 1);
        assert!(source.touchscreen[0].is_secondary());
        assert_eq!(source.touchscreen[0].width(), 1280);
        assert_eq!(source.touchscreen[0].height(), 720);
    }

    #[test]
    fn decision_unknown_focus_toggles_to_projected() {
        assert_eq!(
            keyframe_toggle_decision(None, None, Instant::now()),
            KeyframeToggleDecision::Toggle {
                restore: VideoFocusMode::VIDEO_FOCUS_PROJECTED
            }
        );
    }

    #[test]
    fn decision_restores_hu_focus() {
        let f = VideoFocusMode::VIDEO_FOCUS_PROJECTED_NO_INPUT_FOCUS;
        assert_eq!(
            keyframe_toggle_decision(Some(f), None, Instant::now()),
            KeyframeToggleDecision::Toggle { restore: f }
        );
    }

    #[test]
    fn decision_skips_when_hu_native() {
        assert_eq!(
            keyframe_toggle_decision(
                Some(VideoFocusMode::VIDEO_FOCUS_NATIVE),
                None,
                Instant::now()
            ),
            KeyframeToggleDecision::SkipHuNotProjected
        );
    }

    #[test]
    fn decision_cooldown() {
        let now = Instant::now();
        assert_eq!(
            keyframe_toggle_decision(None, Some(now), now),
            KeyframeToggleDecision::SkipCooldown
        );
        let later = now + REAL_VIDEO_KEYFRAME_COOLDOWN;
        assert!(matches!(
            keyframe_toggle_decision(None, Some(now), later),
            KeyframeToggleDecision::Toggle { .. }
        ));
    }
}
