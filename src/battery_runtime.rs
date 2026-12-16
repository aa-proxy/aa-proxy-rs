//! Optional battery telemetry, separate from legacy VEM packet generation.
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct BatteryRuntime(Arc<Mutex<RuntimeState>>);

#[derive(Default)]
struct RuntimeState {
    active: bool,
    fields: BTreeMap<&'static str, Observation>,
}

struct Observation {
    value: Option<Value>,
    received: Instant,
    sample_time_ms: Option<u64>,
    ttl: Duration,
}

#[derive(Clone, Copy)]
enum Kind {
    Number(f64, f64),
    Integer(u64),
    Boolean,
    ChargingState,
}

// Bounds are deliberately broad sanity limits, not vehicle-specific limits.
// Fast readings expire after 15 s; slow thermal/environment readings after 60 s.
// SOH has a 300 s TTL. No derived values are written to the VEM.
const FIELDS: &[(&str, Kind, u64)] = &[
    ("batterySohPercent", Kind::Number(0.0, 100.0), 300),
    ("batteryTempC", Kind::Number(-100.0, 150.0), 60),
    ("batteryMinTempC", Kind::Number(-100.0, 150.0), 60),
    ("batteryMaxTempC", Kind::Number(-100.0, 150.0), 60),
    ("batteryVoltageV", Kind::Number(0.0, 2000.0), 15),
    ("batteryCurrentA", Kind::Number(-10000.0, 10000.0), 15),
    ("batteryPowerW", Kind::Number(-10000000.0, 10000000.0), 15),
    (
        "maxBatteryDischargePowerW",
        Kind::Number(0.0, 10000000.0),
        15,
    ),
    ("maxBatteryChargePowerW", Kind::Number(0.0, 10000000.0), 15),
    ("maxRegenPowerW", Kind::Number(0.0, 10000000.0), 15),
    ("ambientPressureHpa", Kind::Number(200.0, 1200.0), 60),
    ("relativeHumidityPercent", Kind::Number(0.0, 100.0), 60),
    ("currentVehicleMassKg", Kind::Number(1.0, 100000.0), 60),
    ("cabinTempC", Kind::Number(-100.0, 150.0), 60),
    ("hvacOn", Kind::Boolean, 15),
    ("hvacPowerW", Kind::Number(0.0, 1000000.0), 15),
    ("auxiliaryPowerW", Kind::Number(0.0, 1000000.0), 15),
    ("batteryHeatingPowerW", Kind::Number(0.0, 1000000.0), 15),
    ("batteryCoolingPowerW", Kind::Number(0.0, 1000000.0), 15),
    ("batteryPreconditioningActive", Kind::Boolean, 15),
    (
        "batteryPreconditioningTargetC",
        Kind::Number(-100.0, 150.0),
        60,
    ),
    ("chargingTargetWh", Kind::Integer(100000000), 60),
    ("chargingTargetSocPercent", Kind::Number(0.0, 100.0), 60),
    ("chargingRemainingSec", Kind::Integer(604800), 15),
    ("pluggedIn", Kind::Boolean, 15),
    ("chargingState", Kind::ChargingState, 15),
    ("frontMotorRpm", Kind::Number(-100000.0, 100000.0), 15),
    ("rearMotorRpm", Kind::Number(-100000.0, 100000.0), 15),
    ("frontMotorTorqueNm", Kind::Number(-100000.0, 100000.0), 15),
    ("rearMotorTorqueNm", Kind::Number(-100000.0, 100000.0), 15),
    (
        "frontMotorPowerW",
        Kind::Number(-10000000.0, 10000000.0),
        15,
    ),
    ("rearMotorPowerW", Kind::Number(-10000000.0, 10000000.0), 15),
    (
        "inverterInputPowerW",
        Kind::Number(-10000000.0, 10000000.0),
        15,
    ),
    ("roadGradeRatio", Kind::Number(-2.0, 2.0), 15),
    ("elevationM", Kind::Number(-500.0, 10000.0), 60),
    ("windSpeedMps", Kind::Number(0.0, 150.0), 60),
];

fn valid(kind: Kind, value: &Value) -> bool {
    match kind {
        Kind::Number(min, max) => value
            .as_f64()
            .is_some_and(|v| v.is_finite() && (min..=max).contains(&v)),
        Kind::Integer(max) => value.as_u64().is_some_and(|v| v <= max),
        Kind::Boolean => value.is_boolean(),
        Kind::ChargingState => matches!(
            value.as_str(),
            Some("idle" | "charging" | "paused" | "complete" | "fault" | "unknown")
        ),
    }
}

impl BatteryRuntime {
    pub fn start_session(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.fields.clear();
        state.active = true;
    }

    pub fn end_session(&self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.fields.clear();
        state.active = false;
    }

    /// Returns number of invalid/stale known entries. Unknown fields are ignored.
    /// Invalid extensions never reject or modify a valid legacy battery request.
    pub fn merge(&self, runtime: Option<&Value>) -> usize {
        self.merge_at(runtime, Instant::now())
    }

    fn merge_at(&self, runtime: Option<&Value>, now: Instant) -> usize {
        let Some(runtime) = runtime else {
            return 0;
        };
        if runtime.is_null() {
            return 0;
        }
        let Some(fields) = runtime.as_object() else {
            return 1;
        };
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.active {
            return 0;
        }
        let mut rejected = 0;
        let sample_time_ms = match fields.get("sampleTimeMs") {
            None | Some(Value::Null) => None,
            Some(value) => match value.as_u64().filter(|v| *v > 0 && *v <= 253402300799999) {
                Some(v) => Some(v),
                // Malformed ordering metadata: do not apply this extension.
                None => return 1,
            },
        };
        for &(name, kind, ttl_seconds) in FIELDS {
            let Some(value) = fields.get(name) else {
                continue;
            };
            if !value.is_null() && !valid(kind, value) {
                rejected += 1;
                continue;
            }
            if state.fields.get(name).is_some_and(|v| now < v.received) {
                rejected += 1;
                continue;
            }
            let previous_stamp = state.fields.get(name).and_then(|v| v.sample_time_ms);
            if matches!((sample_time_ms, previous_stamp), (Some(new), Some(old)) if new <= old) {
                rejected += 1;
                continue;
            }
            state.fields.insert(
                name,
                Observation {
                    value: (!value.is_null()).then(|| value.clone()),
                    received: now,
                    // Keep the watermark even after a timestamp-free update or clear.
                    sample_time_ms: sample_time_ms.or(previous_stamp),
                    ttl: Duration::from_secs(ttl_seconds),
                },
            );
        }
        rejected
    }

    pub fn snapshot(&self) -> Value {
        self.snapshot_at(Instant::now())
    }

    fn snapshot_at(&self, now: Instant) -> Value {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut runtime = Map::new();
        let mut age_ms = Map::new();
        for (&name, observation) in &state.fields {
            let age = now.saturating_duration_since(observation.received);
            if age >= observation.ttl {
                continue;
            }
            if let Some(value) = &observation.value {
                runtime.insert(name.to_owned(), value.clone());
                age_ms.insert(name.to_owned(), json!(age.as_millis() as u64));
            }
        }
        json!({"sessionActive": state.active, "runtime": runtime, "runtimeAgeMs": age_ms})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_runtime_field_is_independently_optional() {
        let store = BatteryRuntime::default();
        store.start_session();
        for &(name, kind, _) in FIELDS {
            let value = match kind {
                Kind::Number(min, max) => json!((min + max) / 2.0),
                Kind::Integer(_) => json!(0),
                Kind::Boolean => json!(false),
                Kind::ChargingState => json!("charging"),
            };
            let mut entry = Map::new();
            entry.insert(name.into(), value.clone());
            assert_eq!(store.merge(Some(&Value::Object(entry))), 0, "{name}");
            assert_eq!(store.snapshot()["runtime"][name], value, "{name}");
        }
        assert_eq!(
            store.snapshot()["runtime"].as_object().unwrap().len(),
            FIELDS.len()
        );
    }

    #[test]
    fn partial_updates_null_zero_false_invalid_and_expiration() {
        let store = BatteryRuntime::default();
        store.start_session();
        let now = Instant::now();
        assert_eq!(store.merge_at(Some(&json!({"batteryPowerW":0,"hvacOn":false,"batteryTempC":20,"maxRegenPowerW":-1,"unknown":99})), now), 1);
        assert_eq!(
            store.merge_at(
                Some(&json!({"batteryCurrentA":-10,"hvacOn":null})),
                now + Duration::from_secs(10)
            ),
            0
        );
        let snap = store.snapshot_at(now + Duration::from_secs(11));
        assert_eq!(snap["runtime"]["batteryPowerW"], 0);
        assert_eq!(snap["runtime"]["batteryCurrentA"], -10);
        assert!(snap["runtime"].get("hvacOn").is_none());
        assert!(snap["runtime"].get("maxRegenPowerW").is_none());
        let snap = store.snapshot_at(now + Duration::from_secs(16));
        assert!(snap["runtime"].get("batteryPowerW").is_none());
        assert_eq!(snap["runtime"]["batteryTempC"], 20);
        assert_eq!(snap["runtime"]["batteryCurrentA"], -10);
        assert_eq!(
            store.merge(Some(
                &json!({"hvacOn":"false","batterySohPercent":101,"chargingState":"bad"})
            )),
            3
        );
        assert_eq!(
            store.merge(Some(&json!({"sampleTimeMs":"bad","hvacOn":true}))),
            1
        );
    }

    #[test]
    fn timestamp_watermarks_and_session_reset() {
        let store = BatteryRuntime::default();
        store.merge(Some(&json!({"batteryVoltageV":400})));
        assert_eq!(store.snapshot()["runtime"], json!({}));
        store.start_session();
        assert_eq!(
            store.merge(Some(&json!({"sampleTimeMs":100,"batteryVoltageV":400}))),
            0
        );
        assert_eq!(
            store.merge(Some(
                &json!({"sampleTimeMs":99,"batteryVoltageV":300,"hvacOn":false})
            )),
            1
        );
        assert_eq!(store.snapshot()["runtime"]["batteryVoltageV"], 400);
        assert_eq!(store.snapshot()["runtime"]["hvacOn"], false);
        store.merge(Some(&json!({"batteryVoltageV":null})));
        assert_eq!(
            store.merge(Some(&json!({"sampleTimeMs":100,"batteryVoltageV":300}))),
            1
        );
        assert!(store.snapshot()["runtime"].get("batteryVoltageV").is_none());
        store.end_session();
        assert_eq!(store.snapshot()["sessionActive"], false);
        assert_eq!(store.snapshot()["runtime"], json!({}));
        store.start_session();
        assert_eq!(
            store.merge(Some(&json!({"sampleTimeMs":1,"batteryVoltageV":300}))),
            0
        );
    }
}
