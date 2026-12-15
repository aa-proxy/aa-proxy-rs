//! Module-scoped config transactions carried inside the existing authenticated app protocol.
use super::{reserved_config, MAX_REPLY};
use crate::script_wasm::{bindings::aa::packet::types::CustomConfigEntry, WasmScriptEngine};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
const MAX_TRANSFER: usize = 128 * 1024;
const CHUNK: usize = 3500;
const MAX_FIELDS: usize = 256;
const MAX_STRING: usize = 32768;

fn supported(e: &CustomConfigEntry) -> bool {
    !reserved_config(&e.name)
        && !e.name.is_empty()
        && e.name.len() <= 96
        && e.name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && matches!(
            e.typ.as_str(),
            "boolean" | "integer" | "float" | "string" | "select" | "multi-select"
        )
}
fn validate(e: &CustomConfigEntry, v: &Value) -> Result<Value> {
    let options = e.values.as_deref().unwrap_or(&[]);
    ensure!(supported(e), "Unsupported setting");
    match e.typ.as_str() {
        "boolean" => ensure!(v.is_boolean(), "Expected boolean"),
        "integer" => ensure!(v.as_i64().is_some(), "Expected integer"),
        "float" => ensure!(
            v.as_f64().is_some_and(|x| x.is_finite()),
            "Expected finite number"
        ),
        "string" => ensure!(
            v.as_str()
                .is_some_and(|s| s.len() <= MAX_STRING && !s.contains('\0')),
            "Invalid string (max 32 KiB)"
        ),
        "select" => ensure!(
            v.as_str().is_some_and(|s| options.iter().any(|x| x == s)),
            "Invalid option"
        ),
        "multi-select" => {
            let s = v.as_str().context("Expected comma-separated selection")?;
            let mut seen = HashSet::new();
            for choice in s.split(',').filter(|_| !s.is_empty()) {
                ensure!(
                    !choice.is_empty()
                        && options.iter().any(|x| x == choice)
                        && seen.insert(choice),
                    "Invalid multi-selection"
                );
            }
        }
        _ => anyhow::bail!("Unsupported setting"),
    }
    Ok(v.clone())
}
#[derive(Default)]
pub(super) struct ConfigSession {
    snapshot: Vec<u8>,
    upload: Vec<u8>,
    upload_size: Option<usize>,
}
impl ConfigSession {
    pub(super) async fn handle(&mut self, engine: &WasmScriptEngine, cmd: &str) -> String {
        let result = self.run(engine, cmd).await;
        let reply = match result {
            Ok(v) => v,
            Err(err) => {
                self.upload.clear();
                self.upload_size = None;
                json!({"error":err.to_string()})
            }
        }
        .to_string();
        if reply.len() > MAX_REPLY {
            "{\"error\":\"Configuration response too large\"}".into()
        } else {
            reply
        }
    }
    async fn run(&mut self, engine: &WasmScriptEngine, cmd: &str) -> Result<Value> {
        ensure!(
            engine.paired_config_allowed(),
            "Enable Allow paired configuration editing in this module's dashboard first"
        );
        if cmd == "@cfg/open" {
            self.snapshot.clear();
            self.upload.clear();
            self.upload_size = None;
            let mut fields = Vec::new();
            let mut seen = HashSet::new();
            for section in engine.paired_config_schema().await? {
                for e in section.values {
                    if !supported(&e) {
                        continue;
                    }
                    ensure!(seen.insert(e.name.clone()), "Duplicate configuration field");
                    ensure!(fields.len() < MAX_FIELDS, "Too many settings");
                    let value = engine.paired_config_value(&e);
                    fields.push(json!({"section":section.title,"name":e.name,"type":e.typ,"description":e.description,"default":e.default_value,"options":e.values,"value":value}));
                }
            }
            let data = serde_json::to_vec(
                &json!({"schema":1,"module":engine.script_id(),"fields":fields}),
            )?;
            ensure!(data.len() <= MAX_TRANSFER, "Configuration too large");
            self.snapshot = data;
            return Ok(json!({"size": self.snapshot.len()}));
        }
        if let Some(offset) = cmd.strip_prefix("@cfg/read/") {
            let offset: usize = offset.parse()?;
            ensure!(offset < self.snapshot.len(), "Invalid snapshot offset");
            let end = (offset + CHUNK).min(self.snapshot.len());
            return Ok(
                json!({"offset":offset,"data":hex::encode(&self.snapshot[offset..end]),"next":end}),
            );
        }
        if let Some(size) = cmd.strip_prefix("@cfg/begin/") {
            ensure!(!self.snapshot.is_empty(), "Read settings before saving");
            let size: usize = size.parse()?;
            ensure!((1..=MAX_TRANSFER).contains(&size), "Invalid upload size");
            self.upload.clear();
            self.upload_size = Some(size);
            return Ok(json!({"received":0}));
        }
        if let Some(raw) = cmd.strip_prefix("@cfg/chunk/") {
            let size = self.upload_size.context("No pending upload")?;
            ensure!(
                !raw.is_empty() && raw.len() <= CHUNK * 2,
                "Invalid upload chunk"
            );
            let data = hex::decode(raw)?;
            ensure!(self.upload.len() + data.len() <= size, "Upload overflow");
            self.upload.extend_from_slice(&data);
            return Ok(json!({"received":self.upload.len()}));
        }
        if cmd == "@cfg/save" {
            let size = self.upload_size.take().context("No pending upload")?;
            let upload = std::mem::take(&mut self.upload);
            ensure!(upload.len() == size, "Incomplete upload");
            let changes: Vec<Value> =
                serde_json::from_slice(&upload).context("Invalid change list")?;
            ensure!(
                !changes.is_empty() && changes.len() <= MAX_FIELDS,
                "Invalid change count"
            );
            let mut allowed = HashMap::new();
            for section in engine.paired_config_schema().await? {
                for e in section.values {
                    if supported(&e) {
                        ensure!(
                            allowed.insert(e.name.clone(), e).is_none(),
                            "Duplicate config field"
                        );
                    }
                }
            }
            let mut validated = Vec::new();
            let mut seen = HashSet::new();
            for c in changes {
                let name = c
                    .get("name")
                    .and_then(Value::as_str)
                    .context("Missing setting name")?;
                ensure!(seen.insert(name.to_owned()), "Duplicate change");
                let e = allowed.get(name).context("Unknown or reserved setting")?;
                let expected = c.get("expected").context("Missing previous value")?.clone();
                let value = validate(e, c.get("value").context("Missing new value")?)?;
                validated.push((name.to_owned(), expected, value));
            }
            self.snapshot.clear();
            return engine.paired_config_commit(validated).await;
        }
        anyhow::bail!("Unknown config operation")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn entry(name: &str, typ: &str) -> CustomConfigEntry {
        CustomConfigEntry {
            name: name.into(),
            typ: typ.into(),
            description: String::new(),
            default_value: String::new(),
            values: Some(vec!["a".into(), "b".into()]),
        }
    }
    #[test]
    fn transactional_store() {
        use crate::wasm_config::WasmConfigStore;
        let dir = std::env::temp_dir().join(format!("aap-config-test-{}", uuid::Uuid::new_v4()));
        let file = dir.join("config.toml");
        let store = WasmConfigStore::load_from_path(&file);
        store.set_json("one", "x", json!(1)).unwrap();
        store.set_json("two", "x", json!(2)).unwrap();
        let change = vec![("x".into(), json!(1), json!(3))];
        assert!(store.compare_and_save("one", &change).is_err());
        store
            .set_json("one", super::super::CONFIG_EDIT_FIELD, json!(true))
            .unwrap();
        assert!(store
            .compare_and_save(
                "one",
                &[("app-pairing-key".into(), json!(null), json!("bad"))]
            )
            .is_err());
        assert!(store
            .compare_and_save("one", &[("x".into(), json!(0), json!(3))])
            .is_err());
        store.compare_and_save("one", &change).unwrap();
        assert_eq!(store.get_json("one", "x"), Some(json!(3)));
        assert_eq!(store.get_json("two", "x"), Some(json!(2)));
        assert_eq!(
            WasmConfigStore::load_from_path(&file).get_json("one", "x"),
            Some(json!(3))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn validation() {
        assert!(validate(&entry("app-pairing-key", "string"), &json!("secret")).is_err());
        assert!(validate(&entry("app-config-edit-enabled", "boolean"), &json!(true)).is_err());
        assert!(validate(&entry("x", "boolean"), &json!("true")).is_err());
        assert!(validate(&entry("x", "integer"), &json!(1.5)).is_err());
        assert!(validate(&entry("x", "integer"), &json!(3)).is_ok());
        assert!(validate(&entry("x", "select"), &json!("c")).is_err());
        for s in ["", "a", "a,b"] {
            assert!(validate(&entry("x", "multi-select"), &json!(s)).is_ok());
        }
        for s in ["a,a", "a,", "c", ","] {
            assert!(validate(&entry("x", "multi-select"), &json!(s)).is_err());
        }
        assert!(validate(&entry("x", "string"), &json!("x".repeat(MAX_STRING + 1))).is_err());
    }
}
