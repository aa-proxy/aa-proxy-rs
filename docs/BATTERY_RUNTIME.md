# Battery runtime telemetry — additive API

## Request and response compatibility

Existing `POST /battery` or reserved `battery` topic payload:

```json
{"battery_level_percentage":75,"battery_capacity_wh":50000}
```

New payload (example only, use actual measured values):

```json
{"battery_level_percentage":75,"runtime":{"batteryTempC":24.5,"batteryVoltageV":398.4,"batteryCurrentA":-31.2,"hvacOn":false,"maxRegenPowerW":0}}
```

The original `BatteryData` struct, validation and packet encoder stay unchanged.
The legacy `battery_level_percentage` (0–100) or `battery_level_wh` is still
required; percentage takes precedence when both are present. Existing optional
`battery_capacity_wh`, `reference_air_density` and `external_temp_celsius` remain
exactly as before. Reuse these names for remaining energy, capacity, density and
ambient temperature: no competing nested aliases. Existing speed, odometer and
tire pressure services are not duplicated. POST still returns `200 OK` with body
`OK` on a valid request; existing validation errors still reject invalid legacy
values. The JSON decoder's detailed error wording can differ for malformed
legacy payloads because of the envelope. No runtime-only request bypasses the
legacy level requirement. No auth or routing changes beyond the exact opt-in
WASM read path.

All new fields, including the `runtime` object, are optional. Missing keys leave
previous readings alone, field-level `null` clears, `runtime:null` is a no-op.
Zero/false are valid observations where physically meaningful. Invalid known
fields are skipped and counted in a warning, without rejecting valid legacy or
other valid runtime fields. Invalid `sampleTimeMs` skips the extension only.
Unknown keys are ignored. No numbers are inferred from strings. Existing legacy
validation remains as it was, including for its environmental fields.

## Fields

| Key | Unit/type | Sanity range | TTL (s) |
|---|---|---|---:|
| `batterySohPercent` | % | 0.0, 100.0 | 300 |
| `batteryTempC` | °C | -100.0, 150.0 | 60 |
| `batteryMinTempC` | °C | -100.0, 150.0 | 60 |
| `batteryMaxTempC` | °C | -100.0, 150.0 | 60 |
| `batteryVoltageV` | V | 0.0, 2000.0 | 15 |
| `batteryCurrentA` | A (positive discharge, negative charge) | -10000.0, 10000.0 | 15 |
| `batteryPowerW` | W (positive discharge, negative charge) | -10000000.0, 10000000.0 | 15 |
| `maxBatteryDischargePowerW` | W | 0.0, 10000000.0 | 15 |
| `maxBatteryChargePowerW` | W | 0.0, 10000000.0 | 15 |
| `maxRegenPowerW` | W | 0.0, 10000000.0 | 15 |
| `ambientPressureHpa` | hPa | 200.0, 1200.0 | 60 |
| `relativeHumidityPercent` | % | 0.0, 100.0 | 60 |
| `currentVehicleMassKg` | kg | 1.0, 100000.0 | 60 |
| `cabinTempC` | °C | -100.0, 150.0 | 60 |
| `hvacOn` | boolean | true/false | 15 |
| `hvacPowerW` | W | 0.0, 1000000.0 | 15 |
| `auxiliaryPowerW` | W | 0.0, 1000000.0 | 15 |
| `batteryHeatingPowerW` | W | 0.0, 1000000.0 | 15 |
| `batteryCoolingPowerW` | W | 0.0, 1000000.0 | 15 |
| `batteryPreconditioningActive` | boolean | true/false | 15 |
| `batteryPreconditioningTargetC` | °C | -100.0, 150.0 | 60 |
| `chargingTargetWh` | Wh | 0, 100000000 | 60 |
| `chargingTargetSocPercent` | % | 0.0, 100.0 | 60 |
| `chargingRemainingSec` | s | 0, 604800 | 15 |
| `pluggedIn` | boolean | true/false | 15 |
| `chargingState` | enum | idle, charging, paused, complete, fault, unknown | 15 |
| `frontMotorRpm` | rpm (signed) | -100000.0, 100000.0 | 15 |
| `rearMotorRpm` | rpm (signed) | -100000.0, 100000.0 | 15 |
| `frontMotorTorqueNm` | Nm (signed) | -100000.0, 100000.0 | 15 |
| `rearMotorTorqueNm` | Nm (signed) | -100000.0, 100000.0 | 15 |
| `frontMotorPowerW` | W (positive propulsion, negative regen) | -10000000.0, 10000000.0 | 15 |
| `rearMotorPowerW` | W (positive propulsion, negative regen) | -10000000.0, 10000000.0 | 15 |
| `inverterInputPowerW` | W (positive discharge, negative charge) | -10000000.0, 10000000.0 | 15 |
| `roadGradeRatio` | fraction (0.05 = 5%) | -2.0, 2.0 | 15 |
| `elevationM` | m | -500.0, 10000.0 | 60 |
| `windSpeedMps` | m/s | 0.0, 150.0 | 60 |

`sampleTimeMs`: optional positive Unix epoch milliseconds, integer. Used for
per-field ordering only (equal/older timestamped updates are ignored); no
synchronized device clock is required for timestamp-free requests. A producer
without timestamps uses receipt order. Timestamp-free updates do not reset the
last timestamp watermark. Freshness uses server monotonic receipt time, not the
producer wall clock; delayed readings that arrive without comparable timestamps
cannot be distinguished from new readings. Producers should stop sending when
vehicle data becomes stale and share a time base if they use timestamps.

## Status and lifecycle

`GET /battery-status` retains its original JSON or 204 response and semantics.
`GET /battery-status?includeRuntime=1` (also `true`) returns runtime-only JSON:

```json
{"sessionActive":true,"runtime":{"batteryTempC":24.5,"hvacOn":false},"runtimeAgeMs":{"batteryTempC":100,"hvacOn":100}}
```

An inactive session returns empty runtime maps with `sessionActive:false` and
HTTP 200. New data is retained only during an active MITM connection (not
web-only mode). Session start/end clears values and timestamp watermarks; fields
are individually expired at read time, and updates to other fields do not
refresh them. This is bounded, in-memory state; no files, no database, no network
requests, no additional packet generation. Delayed requests from an earlier
vehicle arriving after reconnect cannot be identified without producer/session
metadata, so producers must stop old streams; no new mandatory identifiers.
The exact two query variants are allowed for WASM REST; no broad whitelist change.

CAL can use POST or the existing reserved topic; WASM can use `rest_call` /
`rest_call_async` or `send_ws_event("battery", payload)`. Send each observation
through one path, not both. The runtime state is shared between routes; don't
send extra high-frequency battery requests just for the extension. Existing
requests still generate the same legacy packet when a sensor channel is ready.

This patch is ingestion/readback only. No automatically derived density, live
ECM recalibration, AA protobuf additions, driving control or static model
changes. Existing density/temperature fields still use the original encoder.
Real-car signal availability, freshness tuning and downstream consumption of
new fields require separate validation. No source-derived data is uploaded to
an external server.
