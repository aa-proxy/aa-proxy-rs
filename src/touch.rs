//! Sends the touches of a touchscreen connected to this device to the injected display shown on
//! the screen behind it (see `drm_output`).

use crate::drm_output::{source_rect, unscaled_copy_window};
use crate::mitm::protos::{touch_event, InputMessageId, InputReport, PointerAction, TouchEvent};
use crate::mitm::{Packet, ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST};
use crate::overlay::ActiveOutput;
use evdev::{Device, EventType};
use protobuf::Message;
use simplelog::*;
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::Sender;

// module name for logging engine
const NAME: &str = "<i><bright-black> touch: </>";

/// How often an idle reader checks whether the session is still running.
const POLL_TIMEOUT_MS: libc::c_int = 1000;

const ABS_X: u16 = 0x00;
const ABS_Y: u16 = 0x01;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
const BTN_TOOL_FINGER: u16 = 0x145;
const BTN_TOUCH: u16 = 0x14a;
const SYN_REPORT: u16 = 0;
const SYN_DROPPED: u16 = 3;

/// One axis, already rotated to the orientation of the video: maps a position from 0 to 1 on the
/// touchscreen to a position in the display content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Axis {
    /// First pixel of the frame shown on the screen.
    first: usize,
    /// Number of the shown pixels.
    count: usize,
    /// Pixels of the screen before the image and in the whole screen. Only without scaling.
    unscaled: Option<(usize, usize)>,
    /// Android Auto expects coordinates in the display content, without the centered margin.
    margin_before: usize,
    content: usize,
}

impl Axis {
    fn map(&self, position: f32) -> u32 {
        let last = self.count.saturating_sub(1);
        let offset = match self.unscaled {
            None => (position * last as f32).round() as usize,
            Some((before, screen)) => {
                let pixel = (position * screen.saturating_sub(1) as f32).round() as usize;
                pixel.saturating_sub(before).min(last)
            }
        };
        (self.first + offset)
            .saturating_sub(self.margin_before)
            .min(self.content.saturating_sub(1)) as u32
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TouchTransform {
    /// Clockwise, in degrees.
    rotation: u16,
    x: Axis,
    y: Axis,
}

impl TouchTransform {
    fn new(output: &ActiveOutput) -> Self {
        let profile = &output.profile;
        let shown = source_rect(
            profile.crop(output.margins).as_ref(),
            output.video_size,
            output.screen_size,
            profile.rotation,
        );
        let rotation = match profile.touch_rotation {
            rotation @ (90 | 180 | 270) => rotation,
            _ => 0,
        };
        let (screen_w, screen_h) = match profile.rotation {
            90 | 270 => (output.screen_size.1, output.screen_size.0),
            _ => output.screen_size,
        };
        let (skip_x, before_x, count_x, skip_y, before_y, count_y) =
            unscaled_copy_window(shown.width, shown.height, screen_w, screen_h);
        let axis = |first, size, skip, before, count, screen, video: usize, margin: usize| {
            let margin = margin.min(video.saturating_sub(1));
            let (first, count, unscaled) = if profile.scaling {
                (first, size, None)
            } else {
                (first + skip, count, Some((before, screen)))
            };
            Axis {
                first,
                count,
                unscaled,
                margin_before: margin / 2,
                content: video - margin,
            }
        };
        Self {
            rotation,
            x: axis(
                shown.left,
                shown.width,
                skip_x,
                before_x,
                count_x,
                screen_w,
                output.video_size.0,
                output.margins.0,
            ),
            y: axis(
                shown.top,
                shown.height,
                skip_y,
                before_y,
                count_y,
                screen_h,
                output.video_size.1,
                output.margins.1,
            ),
        }
    }

    /// `x` and `y` are positions on the touchscreen from 0 to 1.
    fn map(&self, x: f32, y: f32) -> (u32, u32) {
        let (x, y) = match self.rotation {
            90 => (1.0 - y, x),
            180 => (1.0 - x, 1.0 - y),
            270 => (y, 1.0 - x),
            _ => (x, y),
        };
        (self.x.map(x), self.y.map(y))
    }
}

fn normalize(value: i32, (minimum, maximum): (i32, i32)) -> f32 {
    if maximum <= minimum {
        return 0.0;
    }
    (value.clamp(minimum, maximum) - minimum) as f32 / (maximum - minimum) as f32
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TouchSample {
    x: i32,
    y: i32,
    action: PointerAction,
}

/// Follows a single finger: with multitouch the one in the first slot.
#[derive(Debug, Default)]
struct TouchState {
    x: i32,
    y: i32,
    down: bool,
    moved: bool,
    pending: Option<PointerAction>,
    slot: i32,
    /// The device reports the contacts in slots; the single touch events only repeat them.
    slots: bool,
    /// The kernel has lost events: skip the rest of the incomplete report.
    dropped: bool,
}

impl TouchState {
    fn handle_event(
        &mut self,
        event_type: EventType,
        code: u16,
        value: i32,
    ) -> Option<TouchSample> {
        match (event_type, code) {
            (EventType::SYNCHRONIZATION, SYN_DROPPED) => {
                // The end of the touch may be lost as well, so end it here.
                self.set_contact(false);
                self.dropped = true;
            }
            (EventType::SYNCHRONIZATION, SYN_REPORT) => {
                self.dropped = false;
                let moved = std::mem::take(&mut self.moved) && self.down;
                let action = self
                    .pending
                    .take()
                    .or(moved.then_some(PointerAction::ACTION_MOVED))?;
                return Some(TouchSample {
                    x: self.x,
                    y: self.y,
                    action,
                });
            }
            _ if self.dropped => {}
            (EventType::ABSOLUTE, ABS_MT_SLOT) => self.slot = value,
            (EventType::ABSOLUTE, ABS_MT_TRACKING_ID) => {
                self.slots = true;
                if self.slot == 0 {
                    self.set_contact(value >= 0);
                }
            }
            (EventType::ABSOLUTE, ABS_MT_POSITION_X) if self.slot == 0 => self.move_x(value),
            (EventType::ABSOLUTE, ABS_MT_POSITION_Y) if self.slot == 0 => self.move_y(value),
            (EventType::ABSOLUTE, ABS_X) if !self.slots => self.move_x(value),
            (EventType::ABSOLUTE, ABS_Y) if !self.slots => self.move_y(value),
            (EventType::KEY, BTN_TOUCH | BTN_TOOL_FINGER) if !self.slots => {
                self.set_contact(value != 0);
            }
            _ => {}
        }
        None
    }

    fn move_x(&mut self, value: i32) {
        self.x = value;
        self.moved = true;
    }

    fn move_y(&mut self, value: i32) {
        self.y = value;
        self.moved = true;
    }

    fn set_contact(&mut self, down: bool) {
        if self.down == down {
            return;
        }
        self.down = down;
        self.pending = match (down, self.pending) {
            (true, _) => Some(PointerAction::ACTION_DOWN),
            // the phone does not know about this touch yet
            (false, Some(PointerAction::ACTION_DOWN)) => None,
            (false, _) => Some(PointerAction::ACTION_UP),
        };
    }
}

/// Provides timestamps for the generated reports in the clock of the car, which is known from
/// its own reports; before the first one the system time is used.
#[derive(Debug, Default)]
pub(crate) struct TouchClock(Mutex<ClockState>);

#[derive(Debug, Default)]
struct ClockState {
    /// Last timestamp of the car and when it was received.
    car: Option<(u64, Instant)>,
    last: u64,
}

impl TouchClock {
    pub(crate) fn observe(&self, timestamp: u64) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.car = Some((timestamp, Instant::now()));
    }

    /// Returns the current time in nanoseconds, always later than the previous one.
    fn now(&self) -> u64 {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = match state.car {
            Some((timestamp, received)) => {
                timestamp.saturating_add(received.elapsed().as_nanos() as u64)
            }
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(1, |duration| duration.as_nanos() as u64),
        };
        state.last = now.max(state.last.saturating_add(1));
        state.last
    }
}

/// Starts a reader for the touchscreen of each output. `input_channels` maps the video channels
/// of the injected displays to their input channels. The readers stop when `tx` is closed.
pub(crate) fn spawn_for_session(
    outputs: &[ActiveOutput],
    input_channels: &HashMap<u8, u8>,
    tx: &Sender<Packet>,
    clock: &Arc<TouchClock>,
) {
    for output in outputs {
        let profile = &output.profile;
        if !profile.touch_enabled || profile.touch_device.as_os_str().is_empty() {
            continue;
        }
        let Some(channel) = input_channels.get(&output.channel).copied() else {
            warn!(
                "{} output {}: display {:?} is not an injected one with an input source",
                NAME, profile.id, profile.display
            );
            continue;
        };
        let device = match Device::open(&profile.touch_device) {
            Ok(device) => device,
            Err(err) => {
                warn!(
                    "{} output {}: failed to open {}: {}",
                    NAME,
                    profile.id,
                    profile.touch_device.display(),
                    err
                );
                continue;
            }
        };
        info!(
            "{} output {}: sending the touches of {} ({}) to channel <b>{:#04x}</>",
            NAME,
            profile.id,
            profile.touch_device.display(),
            device.name().unwrap_or("unknown"),
            channel
        );
        let id = profile.id.clone();
        let transform = TouchTransform::new(output);
        let tx = tx.clone();
        let clock = clock.clone();
        let reader = move || match run_device(&device, channel, transform, &tx, &clock) {
            Ok(()) => debug!("{} output {}: reader stopped", NAME, id),
            Err(err) => warn!("{} output {}: reader stopped: {}", NAME, id, err),
        };
        // A thread of its own: a blocking task would delay the shutdown of the runtime.
        if let Err(err) = std::thread::Builder::new()
            .name("touch".to_string())
            .spawn(reader)
        {
            warn!(
                "{} output {}: failed to start a thread: {}",
                NAME, profile.id, err
            );
        }
    }
}

fn run_device(
    device: &Device,
    channel: u8,
    transform: TouchTransform,
    tx: &Sender<Packet>,
    clock: &TouchClock,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let range_x = axis_range(device, ABS_MT_POSITION_X, ABS_X)?;
    let range_y = axis_range(device, ABS_MT_POSITION_Y, ABS_Y)?;
    let mut state = TouchState::default();
    while !tx.is_closed() {
        let Some((event_type, code, value)) = read_event(device.as_raw_fd())? else {
            continue;
        };
        let Some(sample) = state.handle_event(event_type, code, value) else {
            continue;
        };
        let position = transform.map(normalize(sample.x, range_x), normalize(sample.y, range_y));
        debug!(
            "{} channel {:#04x}: {:?} raw=({}, {}) display={:?}",
            NAME, channel, sample.action, sample.x, sample.y, position
        );
        let pkt = build_touch_packet(channel, position, sample.action, clock.now())?;
        if tx.blocking_send(pkt).is_err() {
            break;
        }
    }
    Ok(())
}

/// Reads one event. Returns `None` if there was none for [`POLL_TIMEOUT_MS`].
fn read_event(fd: RawFd) -> io::Result<Option<(EventType, u16, i32)>> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let interrupted_or = |err: io::Error| match err.kind() {
        io::ErrorKind::Interrupted => Ok(None),
        _ => Err(err),
    };
    match unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) } {
        0 => return Ok(None),
        rc if rc < 0 => return interrupted_or(io::Error::last_os_error()),
        _ => {}
    }
    let mut event = std::mem::MaybeUninit::<libc::input_event>::zeroed();
    let size = std::mem::size_of::<libc::input_event>();
    // The kernel returns only whole events.
    let read = unsafe { libc::read(fd, event.as_mut_ptr().cast(), size) };
    if read < 0 {
        return interrupted_or(io::Error::last_os_error());
    }
    if read as usize != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let event = unsafe { event.assume_init() };
    Ok(Some((EventType(event.type_), event.code, event.value)))
}

fn axis_range(device: &Device, preferred: u16, fallback: u16) -> io::Result<(i32, i32)> {
    let axes: HashMap<u16, (i32, i32)> = device
        .get_absinfo()?
        .map(|(axis, info)| (axis.0, (info.minimum(), info.maximum())))
        .collect();
    axes.get(&preferred)
        .or_else(|| axes.get(&fallback))
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a touchscreen"))
}

fn build_touch_packet(
    channel: u8,
    (x, y): (u32, u32),
    action: PointerAction,
    timestamp: u64,
) -> protobuf::Result<Packet> {
    let mut pointer = touch_event::Pointer::new();
    pointer.set_x(x);
    pointer.set_y(y);
    pointer.set_pointer_id(0);

    let mut touch = TouchEvent::new();
    touch.pointer_data.push(pointer);
    touch.set_action(action);
    touch.set_action_index(0);

    let mut report = InputReport::new();
    report.set_timestamp(timestamp);
    report.touch_event = protobuf::MessageField::some(touch);

    let msg_id = InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16;
    let mut payload = msg_id.to_be_bytes().to_vec();
    payload.extend(report.write_to_bytes()?);

    Ok(Packet {
        channel,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inject_displays::DrmOutputProfile;

    fn output(profile: DrmOutputProfile, screen_size: (usize, usize)) -> ActiveOutput {
        ActiveOutput {
            profile,
            channel: 1,
            video_size: (1920, 1080),
            margins: (0, 0),
            screen_size,
        }
    }

    #[test]
    fn clamps_raw_coordinates() {
        assert_eq!(normalize(-10, (0, 1000)), 0.0);
        assert_eq!(normalize(2000, (0, 1000)), 1.0);
        assert_eq!(normalize(300, (200, 400)), 0.5);
        assert_eq!(normalize(5, (0, 0)), 0.0);
    }

    #[test]
    fn rotates_touch_coordinates() {
        for (touch_rotation, top_left) in [
            (0, (0, 0)),
            (90, (1919, 0)),
            (180, (1919, 1079)),
            (270, (0, 1079)),
        ] {
            let profile = DrmOutputProfile {
                touch_rotation,
                ..DrmOutputProfile::default()
            };
            let transform = TouchTransform::new(&output(profile, (1080, 1920)));
            assert_eq!(transform.map(0.0, 0.0), top_left);
        }
    }

    #[test]
    fn crop_maps_touch_to_the_shown_part_of_the_video() {
        let profile = DrmOutputProfile {
            rotation: 270,
            crop_enabled: true,
            crop_mode: "pixel".to_string(),
            crop_x: 330,
            crop_y: 350,
            crop_w: 1260,
            crop_h: 380,
            ..DrmOutputProfile::default()
        };
        let transform = TouchTransform::new(&output(profile, (400, 1280)));
        assert_eq!(transform.map(0.0, 0.0), (330, 350));
        assert_eq!(transform.map(1.0, 1.0), (1589, 729));
    }

    #[test]
    fn margins_are_not_part_of_the_display_content() {
        let mut output = output(
            DrmOutputProfile {
                crop_enabled: true,
                ..DrmOutputProfile::default()
            },
            (1260, 380),
        );
        output.margins = (660, 700);
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 0.0), (0, 0));
        assert_eq!(transform.map(1.0, 1.0), (1259, 379));

        // touches on the margins end up on the edge of the content
        output.profile.crop_enabled = false;
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 0.0), (0, 0));
        assert_eq!(transform.map(0.5, 0.5), (630, 190));
        assert_eq!(transform.map(1.0, 1.0), (1259, 379));
    }

    #[test]
    fn unscaled_image_is_centered_on_a_rotated_screen() {
        let mut output = output(
            DrmOutputProfile {
                rotation: 270,
                touch_rotation: 90,
                scaling: false,
                ..DrmOutputProfile::default()
            },
            (1200, 2120),
        );
        // In the orientation of the video the screen has 2120x1200 pixels: 100 of them are left
        // and right of the image, 60 above and below.
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.5, 0.5), (960, 540));
        assert_eq!(transform.map(0.5, 1.0), (0, 540));
        assert_eq!(transform.map(0.5, 1.0 - 101.0 / 2119.0).0, 1);

        // a smaller screen shows only the center of the video
        output.screen_size = (1000, 1720);
        let transform = TouchTransform::new(&output);
        assert_eq!(transform.map(0.0, 1.0), (100, 40));
    }

    const DOWN: PointerAction = PointerAction::ACTION_DOWN;
    const MOVED: PointerAction = PointerAction::ACTION_MOVED;
    const UP: PointerAction = PointerAction::ACTION_UP;
    const ABS: EventType = EventType::ABSOLUTE;
    const KEY: EventType = EventType::KEY;
    const SYN: EventType = EventType::SYNCHRONIZATION;

    /// Feeds one report and returns the resulting sample.
    fn report(
        state: &mut TouchState,
        events: &[(EventType, u16, i32)],
    ) -> Option<(i32, i32, PointerAction)> {
        for (event_type, code, value) in events {
            assert_eq!(state.handle_event(*event_type, *code, *value), None);
        }
        state
            .handle_event(SYN, SYN_REPORT, 0)
            .map(|sample| (sample.x, sample.y, sample.action))
    }

    #[test]
    fn single_touch_device() {
        let mut state = TouchState::default();
        // also with another order and unrelated events, as seen on a real device
        let events = [
            (EventType::MISC, 4, 0x90001),
            (KEY, BTN_TOUCH, 1),
            (ABS, ABS_X, 10),
            (ABS, ABS_Y, 20),
        ];
        assert_eq!(report(&mut state, &events), Some((10, 20, DOWN)));
        assert_eq!(report(&mut state, &[]), None);
        assert_eq!(
            report(&mut state, &[(ABS, ABS_X, 11)]),
            Some((11, 20, MOVED))
        );
        assert_eq!(
            report(&mut state, &[(KEY, BTN_TOUCH, 0)]),
            Some((11, 20, UP))
        );
        assert_eq!(report(&mut state, &[(ABS, ABS_X, 12)]), None);
    }

    #[test]
    fn multitouch_follows_only_the_first_slot() {
        let mut state = TouchState::default();
        let events = [
            (ABS, ABS_MT_TRACKING_ID, 42),
            (ABS, ABS_MT_POSITION_X, 100),
            (ABS, ABS_MT_POSITION_Y, 200),
            (KEY, BTN_TOUCH, 1),
            (ABS, ABS_X, 100),
            (ABS, ABS_Y, 200),
        ];
        assert_eq!(report(&mut state, &events), Some((100, 200, DOWN)));
        // a second finger
        let events = [
            (ABS, ABS_MT_SLOT, 1),
            (ABS, ABS_MT_TRACKING_ID, 43),
            (ABS, ABS_MT_POSITION_X, 900),
            (KEY, BTN_TOOL_FINGER, 0),
        ];
        assert_eq!(report(&mut state, &events), None);
        assert_eq!(report(&mut state, &[(ABS, ABS_MT_TRACKING_ID, -1)]), None);
        // the first one goes on
        let events = [(ABS, ABS_MT_SLOT, 0), (ABS, ABS_MT_POSITION_X, 120)];
        assert_eq!(report(&mut state, &events), Some((120, 200, MOVED)));
        assert_eq!(
            report(&mut state, &[(ABS, ABS_MT_TRACKING_ID, -1)]),
            Some((120, 200, UP))
        );
    }

    #[test]
    fn lost_events_end_the_touch() {
        let mut state = TouchState::default();
        let down = [(KEY, BTN_TOUCH, 1), (ABS, ABS_X, 10)];
        assert_eq!(report(&mut state, &down), Some((10, 0, DOWN)));
        let lost = [(SYN, SYN_DROPPED, 0), (ABS, ABS_X, 99), (KEY, BTN_TOUCH, 1)];
        assert_eq!(report(&mut state, &lost), Some((10, 0, UP)));
        assert_eq!(report(&mut state, &down), Some((10, 0, DOWN)));
        // nothing to end if the phone does not know about the touch
        let mut state = TouchState::default();
        let lost = [(KEY, BTN_TOUCH, 1), (SYN, SYN_DROPPED, 0)];
        assert_eq!(report(&mut state, &lost), None);
    }

    #[test]
    fn clock_follows_the_car_and_never_goes_back() {
        let clock = TouchClock::default();
        clock.observe(1_000);
        let first = clock.now();
        assert!(first >= 1_000);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = clock.now();
        assert!(second >= first + 2_000_000);
        clock.observe(500);
        assert!(clock.now() > second);
    }

    #[test]
    fn touch_packet_is_an_input_report() {
        let pkt = build_touch_packet(0x0a, (128, 144), DOWN, 1234).unwrap();
        assert_eq!(pkt.channel, 0x0a);
        assert_eq!(pkt.flags, ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST);
        assert_eq!(pkt.final_length, None);
        assert_eq!(
            pkt.payload[..2],
            (InputMessageId::INPUT_MESSAGE_INPUT_REPORT as u16).to_be_bytes()
        );
        let report = InputReport::parse_from_bytes(&pkt.payload[2..]).unwrap();
        assert_eq!(report.timestamp(), 1234);
        let touch = &report.touch_event;
        assert_eq!((touch.action(), touch.action_index()), (DOWN, 0));
        assert_eq!(touch.pointer_data.len(), 1);
        let pointer = &touch.pointer_data[0];
        assert_eq!((pointer.x(), pointer.y()), (128, 144));
        assert_eq!(pointer.pointer_id(), 0);
    }
}
