//! Day/night map theme for head units without a light sensor (proof of concept).
//!
//! Android Auto renders the map on the phone, but it takes day/night from the head unit's
//! `SENSOR_NIGHT_MODE`. A car without automatic headlights often does not have that sensor at
//! all, so the map stays in day mode. With `night_mode` set, aa-proxy-rs:
//! - adds `SENSOR_NIGHT_MODE` to the head unit's sensors in the service discovery response,
//! - answers the phone's request for that sensor itself,
//! - sends `night_mode_data` batches to the phone: from the sun's position (`auto`, using
//!   `night_mode_location` or the head unit's GPS position) or fixed (`day` / `night`),
//! - overwrites any night mode values the head unit sends itself.

use crate::config::{NightMode, SharedConfig};
use crate::mitm::protos::SensorMessageId::SENSOR_MESSAGE_BATCH;
use crate::mitm::protos::{NightModeData, SensorBatch};
use crate::mitm::Packet;
use crate::mitm::{ENCRYPTED, FRAME_TYPE_FIRST, FRAME_TYPE_LAST};
use protobuf::Message;
use simplelog::*;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::Sender;
use tokio::sync::{Mutex, Notify};

const NAME: &str = "<i><bright-black> night_mode: </>";

/// How often the state is checked and sent again.
const CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Right after the phone's request the state is sent again this often ...
const FAST_RESEND_INTERVAL: Duration = Duration::from_secs(2);
/// ... for this long: Android Auto may not apply a value that arrives right after its request,
/// before its UI is up.
const FAST_RESEND_WINDOW: Duration = Duration::from_secs(20);
/// The sun's elevation (degrees) below which it is night: sunset/sunrise, accounting for the
/// refraction and the sun's radius.
const SUNSET_ELEVATION_DEG: f64 = -0.833;
/// The head unit's last position, used for `auto` after a restart until the head unit reports
/// one again (its GPS may need a while for the first fix).
const LOCATION_FILE: &str = "/data/aa-proxy-rs/night-mode-location";
/// The saved position is updated when the car moved more than this (degrees, about 5 km).
const LOCATION_SAVE_MIN_CHANGE_DEG: f64 = 0.05;
/// A system time before this (2026-01-01 00:00 UTC) is not real: boards without an RTC start
/// in 1970 until the Companion app or the web interface sets the time.
const MIN_VALID_UNIX_SECS: f64 = 1_767_225_600.0;

/// The phone asked for SENSOR_NIGHT_MODE in this session.
static REQUESTED: AtomicBool = AtomicBool::new(false);
/// Last value sent in this session: 0 = none, 1 = day, 2 = night.
static LAST_SENT: AtomicU8 = AtomicU8::new(0);
/// Wakes the injector to send the current state right away.
static WAKE: Notify = Notify::const_new();
/// When the phone requested SENSOR_NIGHT_MODE in this session.
static REQUESTED_AT: StdMutex<Option<Instant>> = StdMutex::new(None);
/// The head unit's GPS timestamp was logged (once per process, for diagnostics).
static GPS_TIME_LOGGED: AtomicBool = AtomicBool::new(false);
/// Last position reported by the head unit (latitude, longitude).
static HU_LOCATION: StdMutex<Option<(f64, f64)>> = StdMutex::new(None);

type SharedPacketSender = Arc<Mutex<Option<Sender<Packet>>>>;
type SharedSensorChannel = Arc<Mutex<Option<u8>>>;

/// A new Android Auto session started (service discovery): forget the previous one.
pub fn session_started() {
    REQUESTED.store(false, Ordering::Relaxed);
    LAST_SENT.store(0, Ordering::Relaxed);
    if let Ok(mut at) = REQUESTED_AT.lock() {
        *at = None;
    }
}

/// The phone requested SENSOR_NIGHT_MODE: send the current state as soon as possible.
pub fn sensor_requested() {
    REQUESTED.store(true, Ordering::Relaxed);
    LAST_SENT.store(0, Ordering::Relaxed);
    if let Ok(mut at) = REQUESTED_AT.lock() {
        *at = Some(Instant::now());
    }
    WAKE.notify_one();
}

/// Remember the head unit's position, used by `auto` without `night_mode_location`.
pub fn update_hu_location(latitude_e7: i32, longitude_e7: i32) {
    let pos = (latitude_e7 as f64 / 1e7, longitude_e7 as f64 / 1e7);
    let first = match HU_LOCATION.lock() {
        Ok(mut loc) => loc.replace(pos).is_none(),
        Err(_) => false,
    };
    if first {
        // the injector may be waiting for a position: send the state now, not in 30 s
        WAKE.notify_one();
    }
}

/// Converts the head unit's `LocationData.timestamp` to Unix seconds. The unit is not
/// documented (the field is deprecated), so seconds, milliseconds and microseconds are
/// accepted; `None` when the value is not a plausible current time.
pub fn gps_timestamp_to_unix_secs(timestamp: u64) -> Option<f64> {
    let t = timestamp as f64;
    let secs = if t >= 1e15 {
        t / 1e6
    } else if t >= 1e12 {
        t / 1e3
    } else {
        t
    };
    // reject garbage far in the future as well
    (clock_is_set(secs) && secs < MIN_VALID_UNIX_SECS + 50.0 * 365.0 * 86400.0).then_some(secs)
}

/// The head unit sent a GPS timestamp with its position. Boards without an RTC start in 1970,
/// so when the system time is not set yet, set it from GPS: `auto` then works without the
/// Companion app. A clock that is already set is left alone.
pub fn update_hu_gps_time(timestamp: Option<u64>) {
    if !GPS_TIME_LOGGED.swap(true, Ordering::Relaxed) {
        info!(
            "{} head unit GPS timestamp: {:?} (system time: {:?})",
            NAME,
            timestamp,
            system_time_secs()
        );
    }
    let Some(secs) = timestamp.and_then(gps_timestamp_to_unix_secs) else {
        return;
    };
    if system_time_secs().is_some_and(clock_is_set) {
        return;
    }
    let ts = libc::timespec {
        tv_sec: secs.trunc() as _,
        tv_nsec: (secs.fract() * 1e9) as _,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        warn!(
            "{} failed to set the system time from GPS: {}",
            NAME,
            std::io::Error::last_os_error()
        );
        return;
    }
    info!(
        "{} 🕰️ system time set from the head unit's GPS: {}",
        NAME, secs
    );
    WAKE.notify_one();
}

/// Parse `night_mode_location` ("lat,lon" in degrees).
pub fn parse_location(s: &str) -> Option<(f64, f64)> {
    let (lat, lon) = s.split_once(',')?;
    let lat: f64 = lat.trim().parse().ok()?;
    let lon: f64 = lon.trim().parse().ok()?;
    if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) {
        Some((lat, lon))
    } else {
        None
    }
}

/// The sun's elevation above the horizon in degrees at `unix_secs` (UTC) for the given position.
/// Low-precision solar position (about 0.01°), plenty for sunset/sunrise.
pub fn sun_elevation_deg(unix_secs: f64, lat_deg: f64, lon_deg: f64) -> f64 {
    // days since J2000.0 (2000-01-01 12:00 UTC)
    let d = (unix_secs - 946_728_000.0) / 86_400.0;
    let mean_lon = (280.460 + 0.985_647_4 * d).rem_euclid(360.0);
    let mean_anomaly = (357.528 + 0.985_600_3 * d).rem_euclid(360.0).to_radians();
    let ecl_lon =
        (mean_lon + 1.915 * mean_anomaly.sin() + 0.020 * (2.0 * mean_anomaly).sin()).to_radians();
    let obliquity = (23.439 - 0.000_000_4 * d).to_radians();

    let right_ascension = (obliquity.cos() * ecl_lon.sin()).atan2(ecl_lon.cos());
    let declination = (obliquity.sin() * ecl_lon.sin()).asin();

    // Greenwich mean sidereal time in degrees, then the local hour angle
    let gmst_deg = (280.460_618_37 + 360.985_647_366_29 * d).rem_euclid(360.0);
    let hour_angle = (gmst_deg + lon_deg - right_ascension.to_degrees()).to_radians();

    let lat = lat_deg.to_radians();
    (lat.sin() * declination.sin() + lat.cos() * declination.cos() * hour_angle.cos())
        .asin()
        .to_degrees()
}

pub fn is_night_at(unix_secs: f64, lat_deg: f64, lon_deg: f64) -> bool {
    sun_elevation_deg(unix_secs, lat_deg, lon_deg) < SUNSET_ELEVATION_DEG
}

/// Whether the map should be dark now, or None if it can't be decided (`off`, no position, or
/// the system time is not set yet).
pub fn current_is_night(mode: NightMode, location: &str) -> Option<bool> {
    match mode {
        NightMode::Off => None,
        NightMode::Day => Some(false),
        NightMode::Night => Some(true),
        NightMode::Auto => {
            let pos = parse_location(location).or_else(hu_location);
            let (lat, lon) = pos?;
            let now = system_time_secs().filter(|now| clock_is_set(*now))?;
            Some(is_night_at(now, lat, lon))
        }
    }
}

fn system_time_secs() -> Option<f64> {
    Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64(),
    )
}

fn clock_is_set(unix_secs: f64) -> bool {
    unix_secs >= MIN_VALID_UNIX_SECS
}

/// The system time was set (web interface / Companion app): send the state now, as `auto`
/// may have been waiting for a real time.
pub fn system_time_changed() {
    WAKE.notify_one();
}

pub fn night_mode_batch_packet(sensor_ch: u8, is_night: bool) -> Result<Packet, protobuf::Error> {
    let mut msg = SensorBatch::new();
    let mut nm = NightModeData::new();
    nm.set_night_mode(is_night);
    msg.night_mode_data.push(nm);

    let mut payload: Vec<u8> = msg.write_to_bytes()?;
    payload.insert(0, ((SENSOR_MESSAGE_BATCH as u16) >> 8) as u8);
    payload.insert(1, ((SENSOR_MESSAGE_BATCH as u16) & 0xff) as u8);

    Ok(Packet {
        channel: sensor_ch,
        flags: ENCRYPTED | FRAME_TYPE_FIRST | FRAME_TYPE_LAST,
        final_length: None,
        payload,
    })
}

fn hu_location() -> Option<(f64, f64)> {
    HU_LOCATION.lock().ok().and_then(|l| *l)
}

/// Loads the position saved in an earlier run and uses it until the head unit reports one.
async fn load_saved_location() -> Option<(f64, f64)> {
    let pos = parse_location(tokio::fs::read_to_string(LOCATION_FILE).await.ok()?.trim())?;
    if let Ok(mut loc) = HU_LOCATION.lock() {
        if loc.is_none() {
            *loc = Some(pos);
            info!(
                "{} using the last saved position {:.2},{:.2} until the head unit reports one",
                NAME, pos.0, pos.1
            );
        }
    }
    Some(pos)
}

/// Saves the head unit's position (rounded to about 1 km) when it moved enough since the
/// last save, so the flash is written rarely.
async fn save_location_if_moved(saved: &mut Option<(f64, f64)>) {
    let Some(pos) = hu_location() else {
        return;
    };
    if saved.is_some_and(|s| {
        (s.0 - pos.0).abs() < LOCATION_SAVE_MIN_CHANGE_DEG
            && (s.1 - pos.1).abs() < LOCATION_SAVE_MIN_CHANGE_DEG
    }) {
        return;
    }
    // remembered even if the write fails, so a read-only /data doesn't log every 30 s
    *saved = Some(pos);
    let path = std::path::Path::new(LOCATION_FILE);
    if let Some(dir) = path.parent() {
        let _ = tokio::fs::create_dir_all(dir).await;
    }
    if let Err(e) = tokio::fs::write(path, format!("{:.2},{:.2}\n", pos.0, pos.1)).await {
        warn!(
            "{} cannot save the position to {}: {}",
            NAME, LOCATION_FILE, e
        );
    }
}

/// How long the injector waits before checking and sending the state again.
fn next_check_interval() -> Duration {
    let requested_at = REQUESTED_AT.lock().ok().and_then(|at| *at);
    match requested_at {
        Some(at) if at.elapsed() < FAST_RESEND_WINDOW => FAST_RESEND_INTERVAL,
        _ => CHECK_INTERVAL,
    }
}

/// Sends the day/night state to the phone after it asked for SENSOR_NIGHT_MODE: every
/// FAST_RESEND_INTERVAL during FAST_RESEND_WINDOW, then every CHECK_INTERVAL.
pub fn spawn_injector(
    config: SharedConfig,
    tx: SharedPacketSender,
    sensor_channel: SharedSensorChannel,
) {
    tokio::spawn(async move {
        let mut warned_no_position = false;
        let mut warned_no_clock = false;
        let mut saved_location = load_saved_location().await;
        loop {
            let _ = tokio::time::timeout(next_check_interval(), WAKE.notified()).await;
            save_location_if_moved(&mut saved_location).await;

            if !REQUESTED.load(Ordering::Relaxed) {
                continue;
            }
            let (mode, location) = {
                let cfg = config.read().await;
                (cfg.night_mode, cfg.night_mode_location.clone())
            };
            if mode == NightMode::Auto && !system_time_secs().is_some_and(clock_is_set) {
                // Don't guess from a 1970 clock: Android Auto keeps its own theme meanwhile.
                if !warned_no_clock {
                    info!("{} the system time is not set yet, waiting for it", NAME);
                    warned_no_clock = true;
                }
                continue;
            }
            warned_no_clock = false;
            let Some(is_night) = current_is_night(mode, &location) else {
                if mode == NightMode::Auto && !warned_no_position {
                    warn!(
                        "{} no position: set night_mode_location or use a head unit with GPS",
                        NAME
                    );
                    warned_no_position = true;
                }
                continue;
            };
            warned_no_position = false;

            // Sent every time, not only on a change: a head unit sends its sensor batches
            // regularly too, and a value Android Auto missed at the start is corrected soon.
            let value = if is_night { 2 } else { 1 };
            let changed = LAST_SENT.load(Ordering::Relaxed) != value;

            let channel = *sensor_channel.lock().await;
            let sender = tx.lock().await.clone();
            let (Some(ch), Some(sender)) = (channel, sender) else {
                continue;
            };
            match night_mode_batch_packet(ch, is_night) {
                Ok(pkt) => {
                    if sender.send(pkt).await.is_ok() {
                        LAST_SENT.store(value, Ordering::Relaxed);
                        let state = if is_night { "night" } else { "day" };
                        if changed {
                            info!(
                                "{} injecting NIGHT_MODE: {} (mode: {:?})",
                                NAME, state, mode
                            );
                        } else {
                            debug!("{} sending NIGHT_MODE again: {}", NAME, state);
                        }
                    }
                }
                Err(e) => error!("{} cannot build the night mode batch: {}", NAME, e),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-21 (UTC); in Warsaw (52.23 N, 21.01 E) the sun sets at about 14:25 UTC
    // and rises at about 06:43 UTC.
    const WARSAW: (f64, f64) = (52.23, 21.01);
    const DEC21_0000_UTC: f64 = 1_797_811_200.0;

    fn at(hour: f64) -> f64 {
        DEC21_0000_UTC + hour * 3600.0
    }

    #[test]
    fn warsaw_winter_solstice() {
        let (lat, lon) = WARSAW;
        assert!(!is_night_at(at(10.0), lat, lon)); // midday
        assert!(!is_night_at(at(14.0), lat, lon)); // before sunset
        assert!(is_night_at(at(15.0), lat, lon)); // after sunset
        assert!(is_night_at(at(22.0), lat, lon));
        assert!(is_night_at(at(6.3), lat, lon)); // before sunrise
        assert!(!is_night_at(at(7.2), lat, lon)); // after sunrise
    }

    #[test]
    fn noon_elevation_is_plausible() {
        // at the winter solstice the sun at local noon is 90 - 52.23 - 23.44 ≈ 14.3° high
        let (lat, lon) = WARSAW;
        let noon = at(12.0 - lon / 15.0);
        let el = sun_elevation_deg(noon, lat, lon);
        assert!((el - 14.3).abs() < 0.5, "elevation {el}");
    }

    #[test]
    fn polar_night_and_day() {
        // Tromsø (69.65 N): no sunrise around the winter solstice
        assert!(is_night_at(at(11.0), 69.65, 18.96));
        // Southern hemisphere summer, Sydney midday (02:00 UTC = 13:00 local)
        assert!(!is_night_at(at(2.0), -33.87, 151.21));
    }

    #[test]
    fn clock_from_1970_is_not_set() {
        assert!(!clock_is_set(19.9));
        assert!(!clock_is_set(1_700_000_000.0));
        assert!(clock_is_set(DEC21_0000_UTC));
    }

    #[test]
    fn gps_timestamp_units() {
        let s = 1_798_000_000u64;
        assert_eq!(gps_timestamp_to_unix_secs(s), Some(s as f64));
        assert_eq!(gps_timestamp_to_unix_secs(s * 1000), Some(s as f64));
        assert_eq!(gps_timestamp_to_unix_secs(s * 1_000_000), Some(s as f64));
        assert_eq!(gps_timestamp_to_unix_secs(0), None);
        assert_eq!(gps_timestamp_to_unix_secs(1_000_000), None);
    }

    #[test]
    fn location_parsing() {
        assert_eq!(parse_location("52.23,21.01"), Some((52.23, 21.01)));
        assert_eq!(parse_location(" -33.87 , 151.21 "), Some((-33.87, 151.21)));
        assert_eq!(parse_location(""), None);
        assert_eq!(parse_location("52.23"), None);
        assert_eq!(parse_location("91,0"), None);
        assert_eq!(parse_location("a,b"), None);
    }

    #[test]
    fn batch_packet_contains_night_mode() {
        let pkt = night_mode_batch_packet(6, true).unwrap();
        assert_eq!(pkt.channel, 6);
        assert_eq!(
            u16::from_be_bytes([pkt.payload[0], pkt.payload[1]]),
            SENSOR_MESSAGE_BATCH as u16
        );
        let batch = SensorBatch::parse_from_bytes(&pkt.payload[2..]).unwrap();
        assert!(batch.night_mode_data[0].night_mode());
    }
}
