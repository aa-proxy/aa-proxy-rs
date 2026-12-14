//! Original HU data, before any MITM rewriting. In-memory, session-scoped.
use crate::mitm::{
    protos::{InputReport, SensorBatch, SensorRequest, ServiceDiscoveryResponse},
    Packet,
};
use protobuf::{Enum, Message};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
    time::Instant,
};
const MAX_SDR: usize = 1024 * 1024;
#[derive(Default)]
struct Snapshot {
    epoch: u64,
    active: bool,
    sdr: Option<Vec<u8>>,
    fragment: Option<Vec<u8>>,
    sensors: BTreeMap<u8, Vec<i32>>,
    inputs: BTreeMap<u8, Vec<i32>>,
    requested: BTreeMap<u8, Vec<i32>>,
    samples: BTreeMap<&'static str, (Value, Instant)>,
    last_key: Option<(Value, Instant)>,
    seq: u64,
    current_key: bool,
    last_publish: Option<Instant>,
}
static SNAP: OnceLock<Mutex<Snapshot>> = OnceLock::new();
fn state() -> &'static Mutex<Snapshot> {
    SNAP.get_or_init(|| Mutex::new(Snapshot::default()))
}
pub(crate) struct Session(u64);
impl Session {
    pub(crate) fn start() -> Self {
        let mut s = state().lock().unwrap_or_else(|e| e.into_inner());
        let epoch = s.epoch.wrapping_add(1);
        *s = Snapshot {
            epoch,
            active: true,
            ..Default::default()
        };
        Self(epoch)
    }
    // Call on HU incoming (original) and outgoing (phone request), never on MD.
    // Returns a small public live event, only on a new observed input/sensor sample.
    pub(crate) fn observe(&self, p: &Packet, incoming: bool) -> Option<(&'static str, String)> {
        let mut s = state().lock().ok()?;
        if !s.active || s.epoch != self.0 {
            return None;
        }
        if incoming {
            s.current_key = false;
        }
        let boundary = p.flags & 3;
        if incoming && p.channel == 0 {
            match boundary {
                3 => {
                    s.fragment = None;
                    if p.payload.starts_with(&[0, 6]) {
                        install_sdr(&mut s, &p.payload[2..]);
                    }
                }
                1 => {
                    s.fragment = if p.payload.starts_with(&[0, 6]) && p.payload.len() <= MAX_SDR {
                        Some(p.payload[2..].to_vec())
                    } else {
                        None
                    };
                }
                0 | 2 => {
                    if let Some(mut b) = s.fragment.take() {
                        if b.len().saturating_add(p.payload.len()) <= MAX_SDR {
                            b.extend_from_slice(&p.payload);
                            if boundary == 2 {
                                install_sdr(&mut s, &b);
                            } else {
                                s.fragment = Some(b);
                            }
                        }
                    }
                }
                _ => {}
            }
            return None;
        }
        if boundary != 3 || p.payload.len() < 2 || p.payload.len() > 65536 {
            return None;
        }
        let id = u16::from_be_bytes([p.payload[0], p.payload[1]]);
        let body = &p.payload[2..];
        if !incoming && id == 0x8001 && s.sensors.contains_key(&p.channel) {
            if let Ok(req) = SensorRequest::parse_from_bytes(body) {
                let t = req.type_().value();
                let list = s.requested.entry(p.channel).or_default();
                if list.len() < 128 && !list.contains(&t) {
                    list.push(t);
                }
            }
            return None;
        }
        if !incoming {
            return None;
        }
        if id == 0x8003 && s.sensors.contains_key(&p.channel) {
            let b = SensorBatch::parse_from_bytes(body).ok()?;
            let t = Instant::now();
            let mut changed = false;
            macro_rules! sample {
                ($name:expr,$value:expr) => {{
                    s.samples.insert($name, ($value, t));
                    changed = true;
                }};
            }
            for x in &b.speed_data {
                sample!("speed_kph", json!(x.speed_e3() as f64 * 0.0036));
            }
            for x in &b.rpm_data {
                sample!("rpm", json!(x.rpm_e3() as f64 / 1000.0));
            }
            for x in &b.gear_data {
                if let Some(g) = x.gear {
                    sample!("gear", json!(g.value()));
                }
            }
            for x in &b.parking_brake_data {
                sample!("parking_brake", json!(x.parking_brake()));
            }
            for x in &b.accelerometer_data {
                sample!(
                    "accelerometer_m_s2",
                    json!([
                        x.acceleration_x_e3.map(|v| v as f64 / 1000.0),
                        x.acceleration_y_e3.map(|v| v as f64 / 1000.0),
                        x.acceleration_z_e3.map(|v| v as f64 / 1000.0)
                    ])
                );
            }
            for x in &b.gyroscope_data {
                sample!(
                    "gyroscope_rad_s",
                    json!([
                        x.rotation_speed_x_e3.map(|v| v as f64 / 1000.0),
                        x.rotation_speed_y_e3.map(|v| v as f64 / 1000.0),
                        x.rotation_speed_z_e3.map(|v| v as f64 / 1000.0)
                    ])
                );
            }
            if changed
                && s.last_publish.map_or(true, |last| {
                    t.duration_since(last) >= std::time::Duration::from_millis(100)
                })
            {
                s.last_publish = Some(t);
                return Some(("vehicle.raw", snapshot_json(&s, false).to_string()));
            }
        }
        if id == 0x8001 && s.inputs.contains_key(&p.channel) {
            let r = InputReport::parse_from_bytes(body).ok()?;
            let keys = r.key_event.as_ref()?;
            if keys.keys.is_empty()
                || !keys
                    .keys
                    .iter()
                    .any(|k| k.keycode.is_some_and(|c| (87..=90).contains(&c)))
            {
                return None;
            }
            // Pure single key only. Never swallow combined touch/rotary/key reports.
            let pure = keys.keys.len() == 1
                && r.touch_event.is_none()
                && r.touchpad_event.is_none()
                && r.absolute_event.is_none()
                && r.relative_event.is_none();
            s.seq = s.seq.wrapping_add(1);
            let values:Vec<_>=keys.keys.iter().filter(|k|k.keycode.is_some_and(|c|(87..=90).contains(&c))).take(32).map(|k|json!({"code":k.keycode,"down":k.down,"longpress":k.longpress.unwrap_or(false)})).collect();
            s.current_key = true;
            s.last_key = Some((
                json!({"seq":s.seq,"channel":p.channel,"pure":pure,"keys":values}),
                Instant::now(),
            ));
            return Some(("vehicle.input", snapshot_json(&s, false).to_string()));
        }
        None
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut s) = state().lock() {
            if s.epoch == self.0 {
                *s = Snapshot {
                    epoch: s.epoch,
                    ..Default::default()
                };
            }
        }
    }
}
fn install_sdr(s: &mut Snapshot, body: &[u8]) {
    s.sdr = None;
    s.sensors.clear();
    s.inputs.clear();
    s.requested.clear();
    s.samples.clear();
    s.last_key = None;
    s.current_key = false;
    if body.len() > MAX_SDR {
        return;
    }
    let Ok(r) = ServiceDiscoveryResponse::parse_from_bytes(body) else {
        return;
    };
    s.sdr = Some(body.to_vec());
    for svc in &r.services {
        let Ok(ch) = u8::try_from(svc.id()) else {
            continue;
        };
        if ch == 0 {
            continue;
        }
        if let Some(sensor) = svc.sensor_source_service.as_ref() {
            s.sensors.insert(
                ch,
                sensor
                    .sensors
                    .iter()
                    .map(|x| x.sensor_type().value())
                    .take(128)
                    .collect(),
            );
        }
        if let Some(input) = svc.input_source_service.as_ref() {
            s.inputs.insert(
                ch,
                input.keycodes_supported.iter().copied().take(256).collect(),
            );
        }
    }
}
fn snapshot_json(s: &Snapshot, raw_hu_packet: bool) -> Value {
    let samples: BTreeMap<_, _> = s
        .samples
        .iter()
        .map(|(k, (v, t))| {
            (
                *k,
                json!({"value":v,"age_ms":t.elapsed().as_millis().min(u64::MAX as u128) as u64}),
            )
        })
        .collect();
    let key = s.last_key.as_ref().map(|(v, t)| {
        let mut v = v.clone();
        v["age_ms"] = json!(t.elapsed().as_millis().min(u64::MAX as u128) as u64);
        v
    });
    json!({"active":s.active,"session":s.epoch,"sdr_bytes":s.sdr.as_ref().map_or(0,|b|b.len()),"sensor_channels":s.sensors,"input_channels":s.inputs,"requested":s.requested,"samples":samples,"last_key":key,"raw_hu_packet":raw_hu_packet && s.active,"current_key_packet":raw_hu_packet && s.current_key && s.active})
}
pub(crate) fn current_pure_media_key(channel: u8) -> bool {
    let Ok(s) = state().lock() else {
        return false;
    };
    if !s.active || !s.current_key {
        return false;
    }
    let Some((v, _)) = s.last_key.as_ref() else {
        return false;
    };
    v["pure"].as_bool() == Some(true)
        && v["channel"].as_u64() == Some(channel as u64)
        && v["keys"][0]["code"]
            .as_u64()
            .is_some_and(|code| (87..=90).contains(&code))
}
pub(crate) fn get_sdr() -> Option<Vec<u8>> {
    state().lock().ok()?.sdr.clone()
}
pub(crate) fn get_state(raw_hu_packet: bool) -> String {
    match state().lock() {
        Ok(s) => snapshot_json(&s, raw_hu_packet).to_string(),
        Err(_) => "{}".into(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lifecycle_and_fragment() {
        let a = Session::start();
        let raw = vec![0x12, 1, b'X'];
        let mut first = vec![0, 6];
        first.extend_from_slice(&raw[..1]);
        a.observe(
            &Packet {
                channel: 0,
                flags: 1,
                final_length: None,
                payload: first,
            },
            true,
        );
        a.observe(
            &Packet {
                channel: 0,
                flags: 2,
                final_length: None,
                payload: raw[1..].to_vec(),
            },
            true,
        );
        assert_eq!(get_sdr(), Some(raw));
        let b = Session::start();
        drop(a);
        assert!(get_sdr().is_none());
        assert!(get_state(false).contains("\"active\":true"));
        drop(b);
        assert!(get_state(false).contains("\"active\":false"));
    }
}
