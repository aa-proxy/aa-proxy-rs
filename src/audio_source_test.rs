//! Opt-in automatic local PCM source for MITM sessions. Never fabricate focus.
//! All sends are serialized on the HU writer. The phone always has priority.
use super::protos::{
    config, Ack, AudioFocusNotification, AudioFocusRequestNotification, AudioFocusRequestType,
    AudioStreamType, AudioUnderflowNotification, Config, MediaCodecType, SensorBatch,
    ServiceDiscoveryResponse, Setup, Start,
};
use super::{AppConfig, Packet, ENCRYPTED, FRAME_TYPE_MASK};
use protobuf::Message;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const FRAME_MS: u64 = 20;
const MAX_LEASE: u64 = 30;
const ACK_TIMEOUT: Duration = Duration::from_secs(1);
const SPEED_TTL: Duration = Duration::from_secs(2);
const FOCUS_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_SESSIONS: usize = 1024;
// Credit is a counter, not a PCM buffer. Honor the actual positive HU window.
// The writer is paced at FRAME_MS and does not queue a window of audio locally.
fn local_ack_window(advertised: u32) -> Option<u64> {
    if advertised > 0 {
        Some(u64::from(advertised))
    } else {
        None
    }
}
fn ack_window_timed_out(full_since: Option<Instant>, now: Instant) -> bool {
    full_since.is_some_and(|t| now.saturating_duration_since(t) >= ACK_TIMEOUT)
}
#[derive(Clone, Copy)]
enum FocusOp {
    Gain,
    Release,
}
static NEXT: AtomicU64 = AtomicU64::new(1);
#[derive(Clone, Copy)]
enum Mode {
    Hooks,
    Tone,
}
#[derive(Clone, Copy)]
enum Command {
    Start(Mode, u64),
    Stop,
}
struct Control {
    owner: u64,
    command: Option<Command>,
    status: Value,
}
fn control() -> &'static Mutex<Control> {
    static C: OnceLock<Mutex<Control>> = OnceLock::new();
    C.get_or_init(|| {
        Mutex::new(Control {
            owner: 0,
            command: None,
            status: json!({"state":"disconnected"}),
        })
    })
}
pub fn status() -> Value {
    control().lock().unwrap().status.clone()
}
pub fn request(mode: &str, seconds: u64) -> Result<Value, &'static str> {
    let mode = match mode {
        "hooks" => Mode::Hooks,
        "tone" => Mode::Tone,
        _ => return Err("mode must be hooks or tone"),
    };
    if !(5..=MAX_LEASE).contains(&seconds) || matches!(mode, Mode::Tone) && seconds != 5 {
        return Err("hooks duration must be 5..30 seconds; tone is exactly 5 seconds");
    }
    let mut c = control().lock().unwrap();
    if c.owner == 0 || c.status["ready"].as_bool() != Some(true) || c.command.is_some() {
        return Err("source not ready; GET /audio-source-test for reason");
    }
    if c.status["manual_test_allowed"].as_bool() != Some(true) {
        return Err(
            "manual test is restricted to TCP/developer sessions; automatic source is independent",
        );
    }
    c.command = Some(Command::Start(mode, seconds));
    Ok(json!({"accepted":true,"seconds":seconds}))
}
pub fn cancel() -> Value {
    let mut c = control().lock().unwrap();
    if c.owner != 0 {
        c.command = Some(Command::Stop);
    }
    json!({"accepted":true})
}
struct Stream {
    mode: Mode,
    id: i32,
    until: Option<Instant>,
    pts: u64,
    sent: u64,
    acked: u64,
    last_ack: Instant,
    window_full_at: Option<Instant>,
}
pub(super) struct Bench {
    owner: u64,
    channel: Option<u8>,
    rate: u32,
    channels: u32,
    setup: bool,
    ready_config: bool,
    credit: u64,
    focus: bool,
    phone_idle: bool,
    protected: HashSet<u8>,
    active_protected: HashSet<u8>,
    auto: bool,
    manual_test_allowed: bool,
    request_focus: bool,
    auto_paused: bool,
    phone_stopped: bool,
    sensor_channels: HashSet<u8>,
    speed_at: Option<Instant>,
    auto_failed: bool,
    silent_frames: u16,
    last_idle_publish: Instant,
    phone_focus_pending: bool,
    phone_released: bool,
    local_focus: bool,
    focus_op: Option<(FocusOp, Instant)>,
    focus_blocked: bool,
    negotiated_credit: u32,
    ack_seen: u64,
    ack_mismatch: u64,
    ack_invalid: u64,
    last_ack_session: Option<i32>,
    last_ack_count: Option<u32>,
    last_local_id: Option<i32>,
    stream: Option<Stream>,
    own_ids: Vec<(u8, i32)>,
    reason: &'static str,
    sent: u64,
    acked: u64,
    changed: u64,
    peak: i32,
}
impl Bench {
    pub(super) fn new(cfg: &AppConfig) -> Option<Self> {
        // Automatic playback is transport-independent. Retain the old lab restriction only for manual POST tests.
        let manual_test_allowed = !cfg.aa_server_tcp_addr.is_empty() && cfg.developer_mode;
        let reason = if cfg.bt_sco_media_bridge || cfg.bt_sco_mic_bridge {
            Some("SCO bridge conflict: automatic local PCM requires both SCO bridges disabled")
        } else if !cfg.wasm_audio_source_auto && !manual_test_allowed {
            Some("automatic local PCM disabled: enable wasm_audio_source_auto")
        } else {
            None
        };
        if let Some(reason) = reason {
            let mut c = control().lock().unwrap();
            if c.owner == 0 {
                c.status = json!({"state":"disabled","ready":false,"reason":reason,"auto":cfg.wasm_audio_source_auto,"bt_sco_media_bridge":cfg.bt_sco_media_bridge,"bt_sco_mic_bridge":cfg.bt_sco_mic_bridge,"manual_test_allowed":false});
            }
            return None;
        }
        let owner = NEXT.fetch_add(1, Ordering::Relaxed);
        let b = Self {
            owner,
            channel: None,
            rate: 0,
            channels: 0,
            setup: false,
            ready_config: false,
            credit: 0,
            focus: false,
            phone_idle: false,
            protected: HashSet::new(),
            active_protected: HashSet::new(),
            auto: cfg.wasm_audio_source_auto,
            manual_test_allowed,
            request_focus: cfg.wasm_audio_source_request_focus,
            auto_paused: false,
            phone_stopped: false,
            sensor_channels: HashSet::new(),
            speed_at: None,
            auto_failed: false,
            silent_frames: 0,
            last_idle_publish: Instant::now(),
            phone_focus_pending: false,
            phone_released: false,
            local_focus: false,
            focus_op: None,
            focus_blocked: false,
            negotiated_credit: 0,
            ack_seen: 0,
            ack_mismatch: 0,
            ack_invalid: 0,
            last_ack_session: None,
            last_ack_count: None,
            last_local_id: None,
            stream: None,
            own_ids: vec![],
            reason: "waiting for SDR",
            sent: 0,
            acked: 0,
            changed: 0,
            peak: 0,
        };
        {
            let mut c = control().lock().unwrap();
            c.owner = owner;
            c.command = None;
        }
        b.publish();
        Some(b)
    }
    fn readiness(&self) -> &'static str {
        if self.channel.is_none() {
            "need one unambiguous PCM media sink"
        } else if !self.setup || !self.ready_config {
            "need phone SETUP and HU READY CONFIG"
        } else if !self.phone_idle {
            "phone media must send STOP (or not have started after setup)"
        } else if !self.focus {
            "need genuine HU media focus (no synthetic focus)"
        } else if !self.active_protected.is_empty() {
            "guidance/system/telephony active"
        } else if self.stream.is_none() && self.own_ids.len() >= MAX_SESSIONS {
            "local session limit reached; reconnect"
        } else {
            "ready"
        }
    }
    fn ready(&self) -> bool {
        self.stream.is_none()
            && self.readiness() == "ready"
            && self.focus_op.is_none()
            && !self.phone_focus_pending
    }
    fn fresh(&self) -> bool {
        self.speed_at.is_some_and(|t| t.elapsed() < SPEED_TTL)
    }
    // A successful SETUP/READY with no phone START or DATA is already idle.
    // An explicit phone STOP is diagnostic, not an automatic playback prerequisite.
    fn automatic_ready(&self) -> bool {
        self.auto
            && !self.auto_paused
            && self.setup
            && self.ready_config
            && self.phone_idle
            && self.fresh()
            && !self.auto_failed
    }
    fn automatic_blocker(&self) -> &'static str {
        if !self.auto {
            "automatic source disabled"
        } else if self.auto_paused {
            "manually paused"
        } else if self.auto_failed {
            "automatic source failed"
        } else if !self.setup || !self.ready_config {
            "media channel not negotiated"
        } else if !self.phone_idle {
            "phone media active"
        } else if !self.fresh() {
            "speed stale or missing"
        } else if !self.active_protected.is_empty() {
            "protected audio active"
        } else if self.phone_focus_pending || self.focus_op.is_some() {
            "focus response pending"
        } else if !self.focus && (!self.request_focus || self.focus_blocked || !self.phone_released)
        {
            "waiting for genuine HU focus; request not permitted"
        } else if !self.focus {
            "eligible to request HU focus"
        } else {
            "none"
        }
    }
    fn focus_packet(op: FocusOp) -> Option<Packet> {
        let mut msg = AudioFocusRequestNotification::new();
        msg.set_request(match op {
            FocusOp::Gain => AudioFocusRequestType::AUDIO_FOCUS_GAIN,
            FocusOp::Release => AudioFocusRequestType::AUDIO_FOCUS_RELEASE,
        });
        Some(Self::packet(0, 18, msg.write_to_bytes().ok()?))
    }
    fn begin_focus(&mut self, op: FocusOp) -> Option<(Packet, bool)> {
        let p = Self::focus_packet(op)?;
        self.focus_op = Some((op, Instant::now()));
        self.reason = match op {
            FocusOp::Gain => "waiting for real HU focus grant",
            FocusOp::Release => "releasing locally acquired focus",
        };
        self.publish();
        Some((p, false))
    }
    fn start(&mut self, mode: Mode, lease: Option<u64>) -> Option<(Packet, bool)> {
        if !self.ready() {
            self.reason = "start refused: readiness changed";
            self.publish();
            return None;
        }
        let ch = self.channel?;
        let id = 0x4155_0000i32 + ((NEXT.fetch_add(1, Ordering::Relaxed) % 65535) as i32);
        let mut start = Start::new();
        start.set_session_id(id);
        start.set_configuration_index(0);
        let body = start.write_to_bytes().ok()?;
        self.ack_seen = 0;
        self.ack_mismatch = 0;
        self.ack_invalid = 0;
        self.last_ack_session = None;
        self.last_ack_count = None;
        self.last_local_id = Some(id);
        self.own_ids.push((ch, id));
        self.stream = Some(Stream {
            mode,
            id,
            until: lease.map(|secs| Instant::now() + Duration::from_secs(secs)),
            pts: 0,
            sent: 0,
            acked: 0,
            last_ack: Instant::now(),
            window_full_at: None,
        });
        self.sent = 0;
        self.acked = 0;
        self.changed = 0;
        self.peak = 0;
        self.silent_frames = 0;
        self.reason = if lease.is_some() {
            "local manual START"
        } else {
            "automatic local START"
        };
        log::info!("[audio-source] START channel={} session={} lease={:?} hu_window={} local_window={} rate={} channels={}",ch,id,lease,self.negotiated_credit,self.credit,self.rate,self.channels);
        self.publish();
        Some((Self::packet(ch, 0x8001, body), false))
    }
    fn publish(&self) {
        let mut c = control().lock().unwrap();
        if c.owner != self.owner {
            return;
        }
        let mut status = json!({"state":if self.stream.is_some(){"playing"}else if self.ready(){"ready"}else{"waiting"},"ready":self.ready(),"reason":self.reason,"readiness":self.readiness(),"channel":self.channel,"rate":self.rate,"channels":self.channels,"focus":self.focus,"phone_idle":self.phone_idle,"phone_stopped":self.phone_stopped,"automatic_ready":self.automatic_ready(),"automatic_blocker":self.automatic_blocker()});
        for part in [
            json!({"setup":self.setup,"ready_config":self.ready_config,"protected_active":self.active_protected.len(),"auto":self.auto,"manual_test_allowed":self.manual_test_allowed,"auto_paused":self.auto_paused,"auto_failed":self.auto_failed,"silent_frames":self.silent_frames,"speed_fresh":self.fresh(),"speed_age_ms":self.speed_at.map(|t|t.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),"phone_released_focus":self.phone_released,"phone_focus_pending":self.phone_focus_pending,"local_focus":self.local_focus,"focus_pending":self.focus_op.is_some(),"focus_request_enabled":self.request_focus,"focus_blocked":self.focus_blocked}),
            json!({"max_unacked":self.credit,"hu_max_unacked":self.negotiated_credit,"local_ack_window_cap":null,"local_session_id":self.last_local_id,"ack_messages":self.ack_seen,"ack_session_mismatch":self.ack_mismatch,"ack_invalid":self.ack_invalid,"last_ack_session_id":self.last_ack_session,"last_ack_count":self.last_ack_count,"sent":self.sent,"acked":self.acked,"changed_packets":self.changed,"peak_s16":self.peak,"mode":self.stream.as_ref().map(|s|match s.mode{Mode::Hooks=>"hooks",Mode::Tone=>"tone"})}),
        ] {
            if let serde_json::Value::Object(fields) = part {
                status
                    .as_object_mut()
                    .expect("status object")
                    .extend(fields);
            }
        }
        let flow = json!({
            "ack_policy":"negotiated-window",
            "outstanding":self.sent.saturating_sub(self.acked),
            "ack_window_full":self.stream.as_ref().is_some_and(|s|s.window_full_at.is_some()),
            "ack_window_wait_ms":self.stream.as_ref().and_then(|s|s.window_full_at).map(|t|t.elapsed().as_millis().min(u128::from(u64::MAX)) as u64),
            "ack_timeout_ms":ACK_TIMEOUT.as_millis() as u64
        });
        if let Value::Object(fields) = flow {
            status
                .as_object_mut()
                .expect("status object")
                .extend(fields);
        }
        c.status = status;
    }
    fn packet(channel: u8, id: u16, body: Vec<u8>) -> Packet {
        let mut payload = id.to_be_bytes().to_vec();
        payload.extend(body);
        Packet {
            channel,
            flags: ENCRYPTED | FRAME_TYPE_MASK,
            final_length: None,
            payload,
        }
    }
    fn stop(&mut self, reason: &'static str) -> Option<Packet> {
        self.reason = reason;
        {
            let mut c = control().lock().unwrap();
            if c.owner == self.owner && matches!(c.command, Some(Command::Start(..))) {
                c.command = None;
            }
        }
        let pkt = self
            .stream
            .take()
            .and_then(|_| self.channel.map(|ch| Self::packet(ch, 0x8002, vec![])));
        if pkt.is_some() {
            log::info!("[audio-source] stopped: {} session={:?} sent={} acked={} ack_messages={} mismatches={} invalid={} last_ack_session={:?} last_ack_count={:?} hu_window={} peak_s16={} changed={}",reason,self.last_local_id,self.sent,self.acked,self.ack_seen,self.ack_mismatch,self.ack_invalid,self.last_ack_session,self.last_ack_count,self.negotiated_credit,self.peak,self.changed);
        }
        self.publish();
        pkt
    }
    fn discover(&mut self, data: &[u8]) {
        self.channel = None;
        self.setup = false;
        self.ready_config = false;
        self.focus = false;
        self.phone_idle = false;
        self.protected.clear();
        self.active_protected.clear();
        self.rate = 0;
        self.channels = 0;
        self.credit = 0;
        self.negotiated_credit = 0;
        self.sensor_channels.clear();
        self.speed_at = None;
        self.phone_stopped = false;
        self.phone_focus_pending = false;
        self.phone_released = false;
        self.local_focus = false;
        self.focus_op = None;
        self.focus_blocked = false;
        self.auto_failed = false;
        let Ok(sdr) = ServiceDiscoveryResponse::parse_from_bytes(data) else {
            return;
        };
        let mut candidates = vec![];
        for svc in &sdr.services {
            let sink = &svc.media_sink_service;
            let id = svc.id();
            if id <= 0 || id > 255 {
                continue;
            }
            let ch = id as u8;
            if svc.sensor_source_service.is_some() {
                self.sensor_channels.insert(ch);
            }
            if svc.phone_status_service.is_some() {
                self.protected.insert(ch);
            }
            if sink.audio_configs.is_empty() {
                continue;
            }
            if sink.audio_type() != AudioStreamType::AUDIO_STREAM_MEDIA {
                self.protected.insert(ch);
                continue;
            }
            if sink.available_type() != MediaCodecType::MEDIA_CODEC_AUDIO_PCM
                || sink.audio_configs.len() != 1
            {
                continue;
            }
            let c = &sink.audio_configs[0];
            let rate = c.sampling_rate();
            let channels = c.number_of_channels();
            if matches!(rate, 44100 | 48000)
                && matches!(channels, 1 | 2)
                && c.number_of_bits() == 16
            {
                candidates.push((ch, rate, channels));
            }
        }
        if candidates.len() == 1 {
            let (ch, r, n) = candidates[0];
            self.channel = Some(ch);
            self.rate = r;
            self.channels = n;
        }
    }
    /// Observe only real HU traffic on the sole HU endpoint loop. Return a local STOP to send
    /// before forwarding conflicting phone traffic; consume only ACKs for our own unique session.
    pub(super) fn observe(&mut self, p: &Packet, from_hu: bool) -> (Option<Packet>, bool) {
        let complete = p.flags & FRAME_TYPE_MASK == FRAME_TYPE_MASK;
        let id = if complete && p.payload.len() >= 2 {
            u16::from_be_bytes([p.payload[0], p.payload[1]])
        } else {
            u16::MAX
        };
        let data = p.payload.get(2..).unwrap_or(&[]);
        let mut stop = None;
        if from_hu && complete && id == 0x8003 && self.sensor_channels.contains(&p.channel) {
            if let Ok(batch) = SensorBatch::parse_from_bytes(data) {
                if !batch.speed_data.is_empty() {
                    self.speed_at = Some(Instant::now());
                    self.publish();
                }
            }
        }
        if p.channel == 0 {
            if !complete || matches!(id, 1 | 2 | 5 | 6 | 15 | 16 | 17 | 24 | 26) {
                stop = self.stop("control/session/voice event");
                self.focus = false;
                self.local_focus = false;
                self.focus_op = None;
                self.phone_released = false;
                self.phone_focus_pending = false;
                self.focus_blocked = true;
                if from_hu && id == 6 {
                    self.discover(data);
                } else if matches!(id, 1 | 2 | 5 | 15 | 16 | 26) {
                    self.setup = false;
                    self.ready_config = false;
                    self.phone_idle = false;
                }
            }
            if from_hu && id == 19 {
                if let Ok(m) = AudioFocusNotification::parse_from_bytes(data) {
                    self.focus = matches!(m.focus_state() as i32, 1 | 6);
                    if !m.unsolicited() {
                        if self.phone_focus_pending {
                            self.phone_focus_pending = false;
                            self.local_focus = false;
                        } else if let Some((op, _)) = self.focus_op.take() {
                            self.local_focus = matches!(op, FocusOp::Gain) && self.focus;
                            if !self.focus && matches!(op, FocusOp::Gain) {
                                self.focus_blocked = true;
                            }
                        }
                    }
                    if !self.focus {
                        if m.unsolicited() {
                            self.focus_blocked = true;
                        }
                        self.local_focus = false;
                        stop = self.stop("HU focus lost").or(stop);
                    }
                } else {
                    self.focus = false;
                    self.local_focus = false;
                    self.focus_op = None;
                    self.focus_blocked = true;
                    stop = self.stop("invalid HU focus notification").or(stop);
                }
            }
            if !from_hu && id == 18 {
                stop = self.stop("phone focus request").or(stop);
                self.focus = false;
                self.local_focus = false;
                let conflict = self.focus_op.take().is_some();
                self.phone_focus_pending = true;
                self.phone_released = AudioFocusRequestNotification::parse_from_bytes(data)
                    .ok()
                    .is_some_and(|m| m.request() == AudioFocusRequestType::AUDIO_FOCUS_RELEASE);
                self.focus_blocked = conflict || !self.phone_released;
            }
        } else if self.channel == Some(p.channel) {
            if !complete {
                stop = self.stop("fragmented media traffic");
                if !from_hu {
                    self.phone_idle = false;
                }
            }
            if from_hu && id == 0x8004 {
                match Ack::parse_from_bytes(data) {
                    Ok(a) => {
                        let id = a.session_id();
                        let count = if a.has_ack() { a.ack() } else { 1 };
                        if let Some(s) = self.stream.as_mut() {
                            self.ack_seen = self.ack_seen.saturating_add(1);
                            self.last_ack_session = Some(id);
                            self.last_ack_count = Some(count);
                            if id == s.id {
                                let before = s.acked;
                                s.acked = s.acked.saturating_add(u64::from(count)).min(s.sent);
                                if s.acked > before {
                                    s.last_ack = Instant::now();
                                    s.window_full_at = None;
                                }
                                self.acked = s.acked;
                                if self.ack_seen <= 3 {
                                    log::info!("[audio-source] HU ACK session={} count={} sent={} acked={}",id,count,s.sent,s.acked);
                                }
                            } else {
                                self.ack_mismatch = self.ack_mismatch.saturating_add(1);
                                if self.ack_mismatch <= 3 {
                                    log::warn!("[audio-source] HU ACK session mismatch: received={} expected={} count={} (not credited)",id,s.id,count);
                                }
                            }
                        }
                        // Never credit or swallow unknown phone session ACKs. Retired local ACKs stay local.
                        if self.own_ids.contains(&(p.channel, id)) {
                            self.publish();
                            return (stop, true);
                        }
                    }
                    Err(e) => {
                        if self.stream.is_some() {
                            self.ack_invalid = self.ack_invalid.saturating_add(1);
                            if self.ack_invalid <= 3 {
                                log::warn!("[audio-source] HU ACK parse failure: {}", e);
                            }
                        }
                    }
                }
            }
            if from_hu && id == 0x800b {
                if let Ok(m) = AudioUnderflowNotification::parse_from_bytes(data) {
                    if self.own_ids.contains(&(p.channel, m.session_id())) {
                        if self.stream.as_ref().map(|s| s.id) == Some(m.session_id()) {
                            self.auto_failed = true;
                            stop = self.stop("HU reported local audio underflow").or(stop);
                        }
                        self.publish();
                        return (stop, true);
                    }
                }
            }
            if !from_hu && id == 0x8000 {
                stop = self.stop("phone setup").or(stop);
                self.setup = Setup::parse_from_bytes(data)
                    .ok()
                    .map(|m| m.type_() == MediaCodecType::MEDIA_CODEC_AUDIO_PCM)
                    .unwrap_or(false);
                self.ready_config = false;
                self.credit = 0;
                self.negotiated_credit = 0;
                self.phone_idle = self.setup;
                self.phone_stopped = false;
            }
            if from_hu && id == 0x8003 {
                stop = self.stop("HU media config changed").or(stop);
                if let Ok(c) = Config::parse_from_bytes(data) {
                    self.negotiated_credit = c.max_unacked();
                    self.credit = local_ack_window(self.negotiated_credit).unwrap_or(0);
                    self.ready_config = c.status() == config::Status::STATUS_READY
                        && c.configuration_indices.as_slice() == [0]
                        && self.credit > 0;
                    self.phone_idle = self.phone_idle && self.setup && self.ready_config;
                    log::info!("[audio-source] HU CONFIG status={:?} hu_window={} local_window={} indices={:?} ready={}",c.status(),self.negotiated_credit,self.credit,c.configuration_indices,self.ready_config);
                } else {
                    self.ready_config = false;
                    self.phone_idle = false;
                }
            }
            if !from_hu && matches!(id, 0 | 1 | 0x8001) {
                stop = self.stop("phone media preempted source").or(stop);
                self.phone_idle = false;
                self.phone_stopped = false;
                self.local_focus = false;
                self.phone_released = false;
                if self.focus_op.take().is_some() {
                    self.focus_blocked = true;
                }
            }
            if !from_hu && id == 0x8002 {
                stop = self.stop("phone media stop").or(stop);
                self.phone_idle = self.setup && self.ready_config;
                self.phone_stopped = self.phone_idle;
                self.auto_failed = false;
            }
        } else if self.protected.contains(&p.channel) && !from_hu {
            if !complete || matches!(id, 0 | 1 | 0x8001) {
                self.active_protected.insert(p.channel);
                self.local_focus = false;
                self.focus_op = None;
                self.phone_released = false;
                self.focus_blocked = true;
                stop = self.stop("protected audio or call").or(stop);
            }
            if id == 0x8002 {
                self.active_protected.remove(&p.channel);
            }
        }
        if p.channel == 0 || self.channel == Some(p.channel) || self.protected.contains(&p.channel)
        {
            self.publish();
        }
        (stop, false)
    }
    #[cfg(test)]
    pub(super) fn tick(&mut self) -> Option<(Packet, bool)> {
        self.tick_with_hooks(true)
    }
    pub(super) fn tick_with_hooks(&mut self, hooks_available: bool) -> Option<(Packet, bool)> {
        let (owner, cmd) = {
            let mut c = control().lock().unwrap();
            let owner = c.owner;
            let cmd = if owner == self.owner {
                c.command.take()
            } else {
                None
            };
            (owner, cmd)
        };
        if owner != self.owner {
            return self.stop("session superseded").map(|p| (p, false));
        }
        if let Some(Command::Stop) = cmd {
            self.auto_paused = true;
            if let Some(p) = self.stop("manual stop") {
                return Some((p, false));
            }
        }
        if self
            .focus_op
            .is_some_and(|(_, t)| t.elapsed() >= FOCUS_TIMEOUT)
        {
            self.focus_op = None;
            self.focus_blocked = true;
            self.local_focus = false;
            self.focus = false;
            self.reason = "HU focus response timeout";
            self.publish();
        }
        if let Some(Command::Start(mode, secs)) = cmd {
            return self.start(mode, Some(secs));
        }
        if self.stream.is_none() {
            if self.last_idle_publish.elapsed() >= Duration::from_millis(250) {
                self.last_idle_publish = Instant::now();
                self.publish();
            }
            if self.local_focus
                && (!self.automatic_ready() || !hooks_available)
                && self.phone_idle
                && self.active_protected.is_empty()
                && !self.phone_focus_pending
                && self.focus_op.is_none()
            {
                return self.begin_focus(FocusOp::Release);
            }
            if !hooks_available || !self.automatic_ready() {
                return None;
            }
            if self.ready() {
                return self.start(Mode::Hooks, None);
            }
            if self.request_focus
                && self.phone_released
                && !self.focus
                && !self.focus_blocked
                && !self.phone_focus_pending
                && self.focus_op.is_none()
                && self.channel.is_some()
                && self.setup
                && self.ready_config
                && self.phone_idle
                && self.active_protected.is_empty()
                && self.own_ids.len() < MAX_SESSIONS
            {
                return self.begin_focus(FocusOp::Gain);
            }
            return None;
        }
        let s = self.stream.as_ref()?;
        if s.until.is_some_and(|t| Instant::now() >= t) {
            return self.stop("lease expired").map(|p| (p, false));
        }
        if s.until.is_none() && self.silent_frames >= 50 {
            self.auto_failed = true;
            return self
                .stop("automatic source: no nonzero hook PCM for 1 second")
                .map(|p| (p, false));
        }
        if s.until.is_none() && (!self.automatic_ready() || !hooks_available) {
            return self
                .stop("automatic source idle: stale speed or unavailable hook")
                .map(|p| (p, false));
        }
        if self.readiness() != "ready" {
            return self.stop("readiness lost").map(|p| (p, false));
        }
        // Do not require an ACK before the negotiated credit is exhausted: a sink
        // may batch its ACKs. Once full, wait at most ACK_TIMEOUT for actual progress.
        if s.sent.saturating_sub(s.acked) >= self.credit {
            if ack_window_timed_out(s.window_full_at, Instant::now()) {
                self.auto_failed = true;
                return self
                    .stop("HU ACK timeout (negotiated window full)")
                    .map(|p| (p, false));
            }
            let s = self.stream.as_mut()?;
            if s.window_full_at.is_none() {
                s.window_full_at = Some(Instant::now());
            }
            self.publish();
            return None;
        }
        let s = self.stream.as_mut()?;
        let frames = (u64::from(self.rate) * FRAME_MS / 1000) as usize;
        let mut data = s.pts.to_be_bytes().to_vec();
        let hooks = matches!(s.mode, Mode::Hooks);
        for i in 0..frames {
            let v = if hooks {
                0i16
            } else {
                let t = (s.pts as f64 / 1e6) + (i as f64 / f64::from(self.rate));
                (0.08 * 32767.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()) as i16
            };
            for _ in 0..self.channels {
                data.extend(v.to_le_bytes());
            }
        }
        if s.sent == s.acked {
            s.last_ack = Instant::now();
        }
        s.sent += 1;
        if s.sent.saturating_sub(s.acked) >= self.credit {
            s.window_full_at = Some(Instant::now());
            log::debug!(
                "[audio-source] HU ACK window full: session={} sent={} acked={} window={}",
                s.id,
                s.sent,
                s.acked,
                self.credit
            );
        }
        s.pts += FRAME_MS * 1000;
        self.sent = s.sent;
        let p = Self::packet(self.channel?, 0, data);
        self.publish();
        Some((p, hooks))
    }
    pub(super) fn record(&mut self, p: &mut Packet) {
        if p.payload.len() <= 10 || p.payload[..2] != [0, 0] {
            return;
        }
        let mut peak = 0;
        for sample in p.payload[10..].chunks_exact_mut(2) {
            let v = i16::from_le_bytes([sample[0], sample[1]]).clamp(-16384, 16384);
            sample.copy_from_slice(&v.to_le_bytes());
            peak = peak.max(i32::from(v).abs());
        }
        if self.sent <= 2 {
            log::info!(
                "[audio-source] local PCM prepared session={:?} packet={} bytes={} peak_s16={}",
                self.last_local_id,
                self.sent,
                p.payload.len(),
                peak
            );
        }
        self.peak = peak;
        if peak > 0 {
            self.changed += 1;
            self.silent_frames = 0;
        } else {
            self.silent_frames = self.silent_frames.saturating_add(1);
        }
        self.publish();
    }
}
impl Drop for Bench {
    fn drop(&mut self) {
        let mut c = control().lock().unwrap();
        if c.owner == self.owner {
            c.owner = 0;
            c.command = None;
            c.status = json!({"state":"disconnected","ready":false});
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_source_lease_credit_preemption_and_ack_isolation() {
        assert_eq!(local_ack_window(8), Some(8));
        assert_eq!(local_ack_window(16), Some(16));
        assert_eq!(local_ack_window(32), Some(32));
        assert_eq!(local_ack_window(0), None);
        assert_eq!(local_ack_window(33), Some(33));
        assert_eq!(local_ack_window(4096), Some(4096));
        assert_eq!(local_ack_window(u32::MAX), Some(u64::from(u32::MAX)));
        let now = Instant::now();
        assert!(!ack_window_timed_out(None, now));
        assert!(!ack_window_timed_out(Some(now), now));
        assert!(ack_window_timed_out(
            Some(now - Duration::from_secs(2)),
            now
        ));
        let mut cfg = AppConfig::default();
        cfg.aa_server_tcp_addr = "127.0.0.1:5277".into();
        cfg.developer_mode = true;
        cfg.bt_sco_media_bridge = false;
        cfg.bt_sco_mic_bridge = false;
        let mut b = Bench::new(&cfg).unwrap();
        assert!(request("hooks", 10).is_err());
        b.channel = Some(5);
        b.rate = 48000;
        b.channels = 2;
        b.setup = true;
        b.ready_config = true;
        b.phone_idle = true;
        b.credit = 2;
        b.focus = true;
        b.publish();
        assert!(request("tone", 10).is_err());
        assert!(request("hooks", 10).is_ok());
        let (start, hooks) = b.tick().unwrap();
        assert!(!hooks);
        assert_eq!(&start.payload[..2], &[0x80, 1]);
        let start = Start::parse_from_bytes(&start.payload[2..]).unwrap();
        let (data, hooks) = b.tick().unwrap();
        assert!(hooks);
        assert_eq!(data.payload.len(), 3850);
        assert!(data.payload[10..].iter().all(|x| *x == 0));
        assert_eq!(&data.payload[2..10], &0u64.to_be_bytes());
        let (data, _) = b.tick().unwrap();
        assert_eq!(&data.payload[2..10], &20000u64.to_be_bytes());
        assert!(b.tick().is_none());
        let mut ack = Ack::new();
        ack.set_session_id(123);
        ack.set_ack(1);
        assert!(
            !b.observe(
                &Bench::packet(5, 0x8004, ack.write_to_bytes().unwrap()),
                true
            )
            .1
        );
        assert_eq!(b.ack_mismatch, 1);
        assert_eq!(b.acked, 0);
        ack.set_session_id(start.session_id());
        ack.set_ack(0);
        let last = b.stream.as_ref().unwrap().last_ack;
        assert!(
            b.observe(
                &Bench::packet(5, 0x8004, ack.write_to_bytes().unwrap()),
                true
            )
            .1
        );
        assert_eq!(b.acked, 0);
        assert_eq!(b.stream.as_ref().unwrap().last_ack, last);
        assert!(b.tick().is_none());
        ack.set_ack(1);
        assert!(
            b.observe(
                &Bench::packet(5, 0x8004, ack.write_to_bytes().unwrap()),
                true
            )
            .1
        );
        assert_eq!(b.acked, 1);
        assert!(b.tick().is_some());
        let (stop, consume) = b.observe(&Bench::packet(5, 0x8001, vec![]), false);
        assert!(!consume);
        assert_eq!(&stop.unwrap().payload[..2], &[0x80, 2]);
        assert!(!b.ready());
        assert!(b.tick().is_none());
        b.observe(&Bench::packet(5, 0x8002, vec![]), false);
        assert!(b.ready());
        assert!(request("tone", 5).is_ok());
        b.tick().unwrap();
        let (mut p, hooks) = b.tick().unwrap();
        assert!(!hooks);
        b.record(&mut p);
        assert!(b.peak > 0 && b.peak <= 16384);
        b.stream.as_mut().unwrap().until = Some(Instant::now());
        assert_eq!(&b.tick().unwrap().0.payload[..2], &[0x80, 2]);
        // Large negotiated window: no early ACK is not a timeout. Model old
        // last_ack without waiting in real time. Then exercise full-credit timeout.
        let mut cfg_msg = Config::new();
        cfg_msg.set_status(config::Status::STATUS_READY);
        cfg_msg.set_max_unacked(4096);
        cfg_msg.configuration_indices.push(0);
        b.observe(
            &Bench::packet(5, 0x8003, cfg_msg.write_to_bytes().unwrap()),
            true,
        );
        assert!(b.ready_config);
        assert_eq!(b.credit, 4096);
        assert!(b.ready());
        assert!(request("hooks", 10).is_ok());
        b.tick().unwrap();
        b.tick().unwrap();
        b.stream.as_mut().unwrap().last_ack = Instant::now() - Duration::from_secs(2);
        assert!(b.tick().unwrap().1);
        assert_eq!(b.sent, 2);
        assert!(b.stream.as_ref().unwrap().window_full_at.is_none());
        {
            let stream = b.stream.as_mut().unwrap();
            stream.sent = 4096;
            stream.acked = 0;
            stream.window_full_at = Some(Instant::now());
        }
        b.sent = 4096;
        assert!(b.tick().is_none());
        assert!(b.stream.is_some());
        let id = b.stream.as_ref().unwrap().id;
        let mut ack = Ack::new();
        ack.set_session_id(id);
        ack.set_ack(0);
        let since = b.stream.as_ref().unwrap().window_full_at;
        assert!(
            b.observe(
                &Bench::packet(5, 0x8004, ack.write_to_bytes().unwrap()),
                true
            )
            .1
        );
        assert_eq!(b.stream.as_ref().unwrap().window_full_at, since);
        ack.set_ack(2);
        assert!(
            b.observe(
                &Bench::packet(5, 0x8004, ack.write_to_bytes().unwrap()),
                true
            )
            .1
        );
        assert_eq!(b.acked, 2);
        assert!(b.stream.as_ref().unwrap().window_full_at.is_none());
        assert!(b.tick().is_some());
        assert!(b.tick().is_some());
        assert!(b.stream.as_ref().unwrap().window_full_at.is_some());
        b.stream.as_mut().unwrap().window_full_at = Some(Instant::now() - Duration::from_secs(2));
        assert_eq!(&b.tick().unwrap().0.payload[..2], &[0x80, 2]);
        assert!(b.auto_failed);
        b.focus = false;
        b.publish();
        assert!(request("hooks", 10).is_err());
        drop(b);
        assert_eq!(status()["state"], "disconnected");
        cfg.aa_server_tcp_addr.clear();
        cfg.developer_mode = false;
        assert!(Bench::new(&cfg).is_none());
        assert_eq!(status()["auto"], false);
        cfg.wasm_audio_source_auto = true;
        cfg.wasm_audio_source_request_focus = true;
        cfg.bt_sco_media_bridge = true;
        assert!(Bench::new(&cfg).is_none());
        assert_eq!(status()["bt_sco_media_bridge"], true);
        cfg.bt_sco_media_bridge = false;
        cfg.bt_sco_mic_bridge = true;
        assert!(Bench::new(&cfg).is_none());
        assert_eq!(status()["bt_sco_mic_bridge"], true);
        cfg.bt_sco_mic_bridge = false;
        let mut b = Bench::new(&cfg).unwrap();
        assert!(!b.manual_test_allowed);
        b.channel = Some(5);
        b.rate = 48000;
        b.channels = 2;
        b.setup = true;
        b.ready_config = true;
        b.phone_idle = true;
        b.credit = 2;
        b.focus = true;
        b.phone_stopped = true;
        b.publish();
        assert!(request("tone", 5).is_err());
        assert!(b.tick().is_none());
        b.speed_at = Some(Instant::now());
        assert!(b.tick_with_hooks(false).is_none());
        assert_eq!(b.tick().unwrap().0.payload[..2], [0x80, 1]);
        assert!(b.stream.as_ref().unwrap().until.is_none());
        assert!(b.tick().unwrap().1);
        b.speed_at = Some(Instant::now() - Duration::from_secs(3));
        assert_eq!(b.tick().unwrap().0.payload[..2], [0x80, 2]);
        assert!(b.tick().is_none());
        b.speed_at = Some(Instant::now());
        b.focus = false;
        assert!(b.tick().is_none());
        let mut req = AudioFocusRequestNotification::new();
        req.set_request(AudioFocusRequestType::AUDIO_FOCUS_RELEASE);
        b.observe(&Bench::packet(0, 18, req.write_to_bytes().unwrap()), false);
        assert!(b.tick().is_none());
        let mut grant = AudioFocusNotification::new();
        grant.set_focus_state(super::super::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_LOSS);
        b.observe(&Bench::packet(0, 19, grant.write_to_bytes().unwrap()), true);
        assert_eq!(b.tick().unwrap().0.payload[..2], [0, 18]);
        assert!(b.tick().is_none());
        grant.set_focus_state(super::super::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_GAIN);
        assert!(
            !b.observe(&Bench::packet(0, 19, grant.write_to_bytes().unwrap()), true)
                .1
        );
        assert!(b.local_focus);
        assert_eq!(b.tick().unwrap().0.payload[..2], [0x80, 1]);
        b.speed_at = Some(Instant::now() - Duration::from_secs(3));
        assert_eq!(b.tick().unwrap().0.payload[..2], [0x80, 2]);
        assert_eq!(b.tick().unwrap().0.payload[..2], [0, 18]);
        drop(b);
        // Cold session: phone has configured the sink but never started or stopped media.
        let mut b = Bench::new(&cfg).unwrap();
        b.channel = Some(5);
        b.rate = 48000;
        b.channels = 2;
        b.credit = 2;
        b.phone_idle = true;
        b.speed_at = Some(Instant::now());
        assert!(!b.automatic_ready());
        assert!(b.tick().is_none());
        b.setup = true;
        assert!(!b.automatic_ready());
        assert!(b.tick().is_none());
        b.ready_config = true;
        assert!(!b.phone_stopped);
        assert!(b.automatic_ready());
        // Never request focus while phone ownership is unknown.
        assert!(b.tick().is_none());
        b.observe(&Bench::packet(0, 18, req.write_to_bytes().unwrap()), false);
        assert!(b.tick().is_none());
        grant.set_focus_state(super::super::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_LOSS);
        b.observe(&Bench::packet(0, 19, grant.write_to_bytes().unwrap()), true);
        assert!(b.tick_with_hooks(false).is_none());
        assert_eq!(b.tick().unwrap().0.payload[..2], [0, 18]);
        assert!(b.tick().is_none());
        grant.set_focus_state(super::super::protos::AudioFocusStateType::AUDIO_FOCUS_STATE_GAIN);
        b.observe(&Bench::packet(0, 19, grant.write_to_bytes().unwrap()), true);
        assert!(b.local_focus);
        assert!(!b.phone_stopped);
        assert_eq!(b.tick().unwrap().0.payload[..2], [0x80, 1]);
        assert!(b.tick().unwrap().1);
        let (stop, consume) = b.observe(&Bench::packet(5, 0x8001, vec![]), false);
        assert!(!consume);
        assert_eq!(stop.unwrap().payload[..2], [0x80, 2]);
        assert!(!b.automatic_ready());
        assert!(b.tick().is_none());
        drop(b);
    }
}
