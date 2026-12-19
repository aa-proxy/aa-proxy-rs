use crate::config::{AppConfig, ConfigJson, ConfigValue, ConfigValues, SharedConfig};
use crate::mitm::ModifyContext;
use crate::mitm::Packet;
use crate::vendor_ext::rest_call_blocking;
use crate::wasm_config::{
    json_value_to_string, parse_config_value, parse_wasm_config_key, script_id_from_path,
    wasm_config_key, WasmConfigStore,
};
use crate::web::ServerEvent;
use anyhow::{Context, Result};
use indexmap::IndexMap;
use notify::{recommended_watcher, EventKind, RecursiveMode, Watcher};
use serde_json::Value;
use simplelog::*;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::{broadcast::Sender as BroadcastSender, mpsc, Mutex};
use wasmtime::component::{Component, HasSelf, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

/// Default host-side WASM hooks root. The active value comes from AppConfig::wasm_hooks_dir.
pub const WASM_HOOKS_DIR: &str = crate::config::DEFAULT_WASM_HOOKS_DIR;

/// Stable guest-visible mount path. Each script sees only its own private host folder here.
const GUEST_WASM_HOOKS_DIR: &str = ".";

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "packet-hook"
    });
}

use self::bindings::aa::packet::types::{
    ConfigView, CustomConfigEntry, CustomConfigSection, Decision,
    ModifyContext as WasmModifyContext, Packet as WasmPacket, ProxyType,
};
use self::bindings::aa::packet::{app_services, host};
use self::bindings::PacketHook;
use crate::app_services::Registration;

pub fn start_wasm_engine(
    runtime: &mut Runtime,
    hook_dir: String,
    script_parameters: ScriptParameters,
) -> Result<Arc<ScriptRegistry>> {
    let mut telemetry_rx = script_parameters.ws_event_tx.subscribe();
    let hook_dir = PathBuf::from(hook_dir);
    fs::create_dir_all(&hook_dir)
        .with_context(|| format!("[wasm] failed to create hooks dir {}", hook_dir.display()))?;

    let script_registry = Arc::new(ScriptRegistry {
        hook_dir: hook_dir.clone(),
        ..ScriptRegistry::new(script_parameters)
    });

    let old_scripts = script_registry.reload_dir(&hook_dir);
    runtime.block_on(destroy_loaded_scripts(old_scripts));

    let errs: Vec<(std::path::PathBuf, String)> = script_registry.list_errors();
    for (path, err) in errs {
        error!(
            "[wasm] initial wasm script load error [{}]: {}",
            path.display(),
            err
        );
    }

    info!(
        "[wasm] initial loaded wasm script count={}",
        script_registry.list_scripts().len()
    );

    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel();

    let mut wasm_watcher = recommended_watcher(move |res: notify::Result<notify::Event>| {
        let _ = watch_tx.send(res);
    })?;

    wasm_watcher
        .watch(&hook_dir, RecursiveMode::NonRecursive)
        .map_err(|e| anyhow::anyhow!("[wasm] failed to watch {}: {}", hook_dir.display(), e))?;

    let script_registry_for_watch = script_registry.clone();
    let hook_dir_for_watch = hook_dir.clone();
    runtime.spawn(async move {
        let _wasm_watcher = wasm_watcher;
        while let Some(res) = watch_rx.recv().await {
            if !hook_changed(res) {
                continue;
            }

            // Only hook changes extend the debounce window. Directory reads
            // from the status API must not postpone a pending reload.
            let delay = Duration::from_millis(WASM_RELOAD_DEBOUNCE_MS);
            let mut deadline = tokio::time::Instant::now() + delay;
            while let Ok(Some(event)) = tokio::time::timeout_at(deadline, watch_rx.recv()).await {
                if hook_changed(event) {
                    deadline = tokio::time::Instant::now() + delay;
                }
            }

            let old_scripts = script_registry_for_watch.reload_dir(&hook_dir_for_watch);
            destroy_loaded_scripts(old_scripts).await;

            let errs: Vec<(std::path::PathBuf, String)> = script_registry_for_watch.list_errors();
            for (path, err) in errs {
                error!("[wasm] script load error [{}]: {}", path.display(), err);
            }

            info!(
                "[wasm] loaded wasm script count={}",
                script_registry_for_watch.list_scripts().len()
            );
        }
    });

    // Epoch ticks must not depend on a Tokio worker running guest code.
    let tick_registry = Arc::downgrade(&script_registry);
    std::thread::Builder::new()
        .name("wasm-epoch".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_millis(WASM_EPOCH_TICK_INTERVAL_MS));
            let Some(registry) = tick_registry.upgrade() else {
                break;
            };
            registry.tick_all();
        })?;

    // One consumer for all WASM subscriptions, independent of web sockets.
    let telemetry_registry = script_registry.clone();
    runtime.spawn(async move {
        loop {
            let ev = match telemetry_rx.recv().await {
                Ok(ev) => ev,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    log::warn!("[wasm] telemetry stream lagged; skipped {n} events");
                    continue;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            };
            if !is_telemetry_topic(&ev.topic) || ev.payload.len() > 65536 {
                continue;
            }
            for script in telemetry_registry.list_scripts() {
                if let Err(err) = script.engine.dispatch_telemetry(&ev).await {
                    log::warn!(
                        "[wasm] telemetry hook failed [{}]: {err:#}",
                        script.path.display()
                    );
                }
            }
        }
    });
    Ok(script_registry)
}

fn hook_changed(result: notify::Result<notify::Event>) -> bool {
    match result {
        Ok(event) => {
            matches!(
                event.kind,
                EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
            ) && (event.paths.is_empty()
                || event
                    .paths
                    .iter()
                    .any(|path| path.extension().is_some_and(|ext| ext == "wasm")))
        }
        Err(error) => {
            error!("[wasm] watcher error: {}", error);
            false
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScriptEffects {
    pub replacement: Option<host::Packet>,
    pub packets: Vec<host::Packet>,
    pub script_parameters: ScriptParameters,
}

impl ScriptEffects {
    pub fn new(script_parameters: ScriptParameters) -> Self {
        Self {
            replacement: None,
            packets: Vec::new(),
            script_parameters,
        }
    }
}

const WASM_EPOCH_TICK_INTERVAL_MS: u64 = 10;
const WASM_RELOAD_DEBOUNCE_MS: u64 = 500;

#[derive(Clone, Copy, Debug)]
struct EffectiveScriptLimits {
    memory_limit_mb: u32,
    instance_limit: u32,
    memory_count_limit: u32,
    table_limit: u32,
    table_elements_limit: u32,
    packet_epoch_deadline: u64,
    lifecycle_epoch_deadline: u64,
    quarantine_on_error: bool,
}

impl EffectiveScriptLimits {
    fn from_config(cfg: &AppConfig) -> Self {
        Self {
            memory_limit_mb: cfg.wasm_script_memory_limit_mb.max(1),
            instance_limit: cfg.wasm_script_instance_limit.max(1),
            memory_count_limit: cfg.wasm_script_memory_count_limit.max(1),
            table_limit: cfg.wasm_script_table_limit.max(1),
            table_elements_limit: cfg.wasm_script_table_elements_limit.max(1),
            packet_epoch_deadline: cfg.wasm_script_packet_epoch_deadline.max(1),
            lifecycle_epoch_deadline: cfg.wasm_script_lifecycle_epoch_deadline.max(1),
            quarantine_on_error: cfg.wasm_script_quarantine_on_error,
        }
    }

    async fn read(config: &SharedConfig) -> Self {
        let cfg = config.read().await;
        Self::from_config(&cfg)
    }

    fn to_store_limits(self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size((self.memory_limit_mb as usize).saturating_mul(1024 * 1024))
            .instances(self.instance_limit as usize)
            .memories(self.memory_count_limit as usize)
            .tables(self.table_limit as usize)
            .table_elements(self.table_elements_limit as usize)
            .build()
    }
}

pub struct ScriptState {
    pub effects: ScriptEffects,
    pub limits: StoreLimits,
    pub script_id: String,
    pub wasi_ctx: WasiCtx,
    pub resource_table: ResourceTable,
    app_registration: Arc<std::sync::Mutex<Option<Registration>>>,
    raw_hu_packet: bool,
    telemetry_topics: std::collections::HashSet<String>,
    in_telemetry_callback: bool,
}

impl ScriptState {
    fn new(
        script_parameters: ScriptParameters,
        script_id: String,
        limits: EffectiveScriptLimits,
        hooks_dir: &Path,
        app_registration: Arc<std::sync::Mutex<Option<Registration>>>,
    ) -> Self {
        let mut wasi_builder = WasiCtxBuilder::new();

        let real_script_hooks_dir = script_private_hooks_dir(hooks_dir, &script_id)
            .unwrap_or_else(|| hooks_dir.join("unknown"));

        match fs::create_dir_all(&real_script_hooks_dir) {
            Ok(_) => {
                if let Err(err) = wasi_builder.preopened_dir(
                    &real_script_hooks_dir,
                    GUEST_WASM_HOOKS_DIR,
                    DirPerms::READ | DirPerms::MUTATE,
                    FilePerms::READ | FilePerms::WRITE,
                ) {
                    log::warn!(
                        "[wasm] failed to preopen real dir {} as guest dir {} for script {}: {}",
                        real_script_hooks_dir.display(),
                        GUEST_WASM_HOOKS_DIR,
                        script_id,
                        err
                    );
                }
            }
            Err(err) => {
                log::warn!(
                    "[wasm] failed to create script hooks dir {}; hot reload file access disabled for script {}: {}",
                    real_script_hooks_dir.display(),
                    script_id,
                    err
                );
            }
        }

        Self {
            effects: ScriptEffects::new(script_parameters),
            limits: limits.to_store_limits(),
            script_id,
            wasi_ctx: wasi_builder.build(),
            resource_table: ResourceTable::new(),
            app_registration,
            raw_hu_packet: false,
            telemetry_topics: Default::default(),
            in_telemetry_callback: false,
        }
    }

    fn reset_effects(&mut self) {
        self.effects = ScriptEffects::new(self.effects.script_parameters.clone());
        self.raw_hu_packet = false;
    }
}

#[derive(Clone, Debug)]
pub struct ScriptParameters {
    pub ws_event_tx: BroadcastSender<ServerEvent>,
    pub wasm_config_store: Arc<WasmConfigStore>,
    pub config: SharedConfig,
}

impl WasiView for ScriptState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.resource_table,
        }
    }
}

impl host::Host for ScriptState {
    fn replace_current(&mut self, pkt: host::Packet) {
        self.effects.replacement = Some(pkt);
    }

    fn send(&mut self, pkt: host::Packet) {
        self.effects.packets.push(pkt);
    }

    fn info(&mut self, msg: String) {
        log::info!("[wasm] {}", msg);
    }

    fn error(&mut self, msg: String) {
        log::error!("[wasm] {}", msg);
    }

    fn send_ws_event(&mut self, topic: String, payload: String) -> bool {
        // No telemetry feedback loops, including cycles across two topics.
        if self.in_telemetry_callback && is_telemetry_topic(&topic) {
            return false;
        }
        match self
            .effects
            .script_parameters
            .ws_event_tx
            .send(ServerEvent { topic, payload })
        {
            Ok(_) => true,
            Err(err) => {
                log::warn!("[wasm] failed to send websocket event from wasm host: {err}");
                false
            }
        }
    }

    fn rest_call(&mut self, method: String, path: String, body: String) -> String {
        rest_call_blocking(method, path, body, true)
    }

    fn rest_call_async(&mut self, method: String, path: String, body: String) -> String {
        let request_id = uuid::Uuid::new_v4().to_string();

        let tx = self.effects.script_parameters.ws_event_tx.clone();
        let request_id_for_task = request_id.clone();

        std::thread::spawn(move || {
            let result_payload = rest_call_blocking(method.clone(), path.clone(), body, true);

            let payload = serde_json::json!({
                "requestId": request_id_for_task,
                "method": method,
                "path": path,
                "result": result_payload,
            })
            .to_string();

            let _ = tx.send(ServerEvent {
                topic: SCRIPT_REST_RESULT_TOPIC.to_string(),
                payload,
            });
        });

        request_id
    }

    fn rest_result_topic(&mut self) -> String {
        SCRIPT_REST_RESULT_TOPIC.to_string()
    }

    fn get_config(&mut self, name: String) -> Option<String> {
        if crate::app_services::reserved_config(&name) {
            return None;
        }
        self.effects
            .script_parameters
            .wasm_config_store
            .get_raw(&self.script_id, &name)
    }
}

impl app_services::Host for ScriptState {
    fn register_service(&mut self, port: u16, topic: String) -> bool {
        let Some(registration) = Registration::new(port, topic) else {
            return false;
        };
        let Ok(mut slot) = self.app_registration.lock() else {
            return false;
        };
        if let Some(existing) = slot.as_ref() {
            return existing == &registration;
        }
        *slot = Some(registration);
        true
    }
}

impl bindings::aa::packet::vehicle_data::Host for ScriptState {
    fn get_sdr(&mut self) -> Option<Vec<u8>> {
        crate::vehicle_data::get_sdr()
    }
    fn get_state(&mut self) -> String {
        crate::vehicle_data::get_state(self.raw_hu_packet)
    }
}

/// Existing event bus topics, not an authority for vehicle control (the bus also
/// accepts client events). Use vehicle-data/get-state for authoritative HU input.
pub(crate) fn is_telemetry_topic(topic: &str) -> bool {
    matches!(
        topic,
        "speed"
            | "location"
            | "odometer"
            | "tpms"
            | "battery"
            | "vehicle_energy_forecast"
            | "vehicle.raw"
            | "vehicle.input"
    )
}
impl bindings::aa::packet::ws_events::Host for ScriptState {
    fn subscribe(&mut self, topic: String) -> bool {
        if !is_telemetry_topic(&topic) {
            return false;
        }
        self.telemetry_topics.insert(topic);
        true
    }
    fn unsubscribe(&mut self, topic: String) -> bool {
        self.telemetry_topics.remove(&topic)
    }
}

struct LiveScript {
    store: Store<ScriptState>,
    bindings: PacketHook,
}

fn run_sync_wasm_call<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

fn script_private_hooks_dir(hooks_dir: &Path, script_id: &str) -> Option<PathBuf> {
    let stem = Path::new(script_id).file_stem().and_then(|s| s.to_str())?;

    let safe_stem: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect();

    if safe_stem.is_empty() {
        None
    } else {
        Some(hooks_dir.join(safe_stem))
    }
}

const RUNTIME_BUCKETS: [u64; 11] = [
    100,
    250,
    500,
    1000,
    2000,
    5000,
    10000,
    20000,
    50000,
    100000,
    u64::MAX,
];
#[derive(Default)]
struct HookRuntime {
    quarantined: AtomicBool,
    filtered: AtomicU64,
    busy: AtomicU64,
    errors: AtomicU64,
    calls: AtomicU64,
    max_us: AtomicU64,
    buckets: [AtomicU64; 11],
}
impl HookRuntime {
    fn record(&self, us: u64) {
        let idx = RUNTIME_BUCKETS.iter().position(|&b| us <= b).unwrap_or(10);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }
    fn snapshot(&self) -> Value {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|x| x.load(Ordering::Relaxed))
            .collect();
        let total: u64 = counts.iter().sum();
        let percentile = |p: u64| -> Option<u64> {
            if total == 0 {
                return None;
            }
            let target = total.saturating_mul(p).div_ceil(100);
            let mut n = 0;
            for (i, c) in counts.iter().enumerate() {
                n += *c;
                if n >= target {
                    return Some(if i == 10 {
                        self.max_us.load(Ordering::Relaxed)
                    } else {
                        RUNTIME_BUCKETS[i]
                    });
                }
            }
            None
        };
        serde_json::json!({"quarantined":self.quarantined.load(Ordering::Acquire),"filtered":self.filtered.load(Ordering::Relaxed),"busy_bypass":self.busy.load(Ordering::Relaxed),"errors":self.errors.load(Ordering::Relaxed),"calls":total,"p50_us_upper":percentile(50),"p95_us_upper":percentile(95),"p99_us_upper":percentile(99),"max_us":self.max_us.load(Ordering::Relaxed)})
    }
}

#[cfg(test)]
mod runtime_metric_tests {
    use super::*;
    #[test]
    fn histogram_bounds() {
        let m = HookRuntime::default();
        assert!(m.snapshot()["p99_us_upper"].is_null());
        for _ in 0..95 {
            m.record(150);
        }
        for _ in 0..4 {
            m.record(1500);
        }
        m.record(2400);
        let v = m.snapshot();
        assert_eq!(v["calls"], 100);
        assert_eq!(v["p95_us_upper"], 250);
        assert_eq!(v["p99_us_upper"], 2000);
        assert_eq!(v["max_us"], 2400);
    }
}

/// Where compiled hook components are kept between boots. Outside the hooks dir,
/// so writing a cache file never triggers the hooks watcher.
const WASM_CACHE_DIR: &str = "/data/aa-proxy-rs/wasm-cache";

/// Length of the key part in a cache file name (`<stem>-<key>.cwasm`).
const WASM_CACHE_KEY_LEN: usize = 16;

/// True if `name` is a compiled cache file of the hook `stem` and of no other
/// hook: `obd-<key>.cwasm` belongs to `obd`, `obd-extra-<key>.cwasm` doesn't.
/// Also matches `<stem>-<key>.tmp` left behind by an interrupted write.
fn is_wasm_cache_file_of(name: &str, stem: &str) -> bool {
    let Some(rest) = name
        .strip_prefix(stem)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    let Some(key) = rest
        .strip_suffix(".cwasm")
        .or_else(|| rest.strip_suffix(".tmp"))
    else {
        return false;
    };
    key.len() == WASM_CACHE_KEY_LEN && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Compiling a component with Cranelift takes several seconds on a single-core
/// board at every start. Keep the compiled artifact, keyed by the wasm bytes and
/// the engine's compatibility hash, and load that instead when it matches.
fn load_component_cached(engine: &Engine, path: &Path) -> Result<Component> {
    use sha2::{Digest, Sha256};
    use std::hash::{Hash, Hasher};

    let bytes = fs::read(path)?;
    let mut compat = std::collections::hash_map::DefaultHasher::new();
    engine.precompile_compatibility_hash().hash(&mut compat);
    let mut digest = Sha256::new();
    digest.update(&bytes);
    digest.update(compat.finish().to_le_bytes());
    let key = hex::encode(digest.finalize());

    let stem = script_id_from_path(path);
    let cache_dir = Path::new(WASM_CACHE_DIR);
    let cache_file = cache_dir.join(format!("{}-{}.cwasm", stem, &key[..WASM_CACHE_KEY_LEN]));

    if cache_file.is_file() {
        // SAFETY: the file was written by this binary's own serialize() below and
        // its name carries the engine compatibility hash; a bad file errors out.
        match unsafe { Component::deserialize_file(engine, &cache_file) } {
            Ok(component) => {
                info!("[wasm] using compiled cache {}", cache_file.display());
                return Ok(component);
            }
            Err(e) => {
                warn!(
                    "[wasm] compiled cache {} unusable, recompiling: {:#}",
                    cache_file.display(),
                    e
                );
                let _ = fs::remove_file(&cache_file);
            }
        }
    }

    let started = std::time::Instant::now();
    let component = Component::from_binary(engine, &bytes)?;
    info!(
        "[wasm] compiled {} in {} ms",
        path.display(),
        started.elapsed().as_millis()
    );

    match component.serialize() {
        Ok(serialized) => {
            let write = || -> std::io::Result<()> {
                fs::create_dir_all(cache_dir)?;
                // Drop older caches of the same hook so /data doesn't fill up.
                for entry in fs::read_dir(cache_dir)?.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if is_wasm_cache_file_of(&name, &stem) {
                        let _ = fs::remove_file(entry.path());
                    }
                }
                let tmp = cache_file.with_extension("tmp");
                fs::write(&tmp, &serialized)?;
                fs::rename(&tmp, &cache_file)
            };
            match write() {
                Ok(()) => info!(
                    "[wasm] saved compiled cache {} ({} kB)",
                    cache_file.display(),
                    serialized.len() / 1024
                ),
                Err(e) => warn!("[wasm] could not save compiled cache: {}", e),
            }
        }
        Err(e) => warn!("[wasm] could not serialize compiled component: {:#}", e),
    }

    Ok(component)
}

#[cfg(test)]
mod wasm_cache_tests {
    use super::*;

    #[test]
    fn cache_file_belongs_only_to_its_hook() {
        let key = "0123456789abcdef";
        assert!(is_wasm_cache_file_of(&format!("obd-{key}.cwasm"), "obd"));
        assert!(is_wasm_cache_file_of(
            &format!("obd-extra-{key}.cwasm"),
            "obd-extra"
        ));

        assert!(!is_wasm_cache_file_of(
            &format!("obd-extra-{key}.cwasm"),
            "obd"
        ));
        assert!(!is_wasm_cache_file_of(&format!("obdx-{key}.cwasm"), "obd"));
        assert!(!is_wasm_cache_file_of("obd-0123.cwasm", "obd"));
        assert!(!is_wasm_cache_file_of("obd-0123456789abcdeg.cwasm", "obd"));
        assert!(!is_wasm_cache_file_of(&format!("obd-{key}.wasm"), "obd"));
        assert!(is_wasm_cache_file_of(&format!("obd-{key}.tmp"), "obd"));
        assert!(!is_wasm_cache_file_of(
            &format!("obd-extra-{key}.tmp"),
            "obd"
        ));
    }
}

pub struct WasmScriptEngine {
    engine: Engine,
    component: Component,
    linker: Linker<ScriptState>,
    pub path: PathBuf,
    script_id: String,
    hooks_dir: PathBuf,
    script_parameters: ScriptParameters,
    live: Mutex<Option<LiveScript>>,
    closed: AtomicBool,
    runtime_metrics: HookRuntime,
    app_registration: Arc<std::sync::Mutex<Option<Registration>>>,
}

impl WasmScriptEngine {
    async fn ensure_live<'a>(
        &'a self,
        live: &'a mut Option<LiveScript>,
        limits: EffectiveScriptLimits,
    ) -> Result<&'a mut LiveScript> {
        if self.closed.load(Ordering::Acquire) {
            anyhow::bail!("[wasm] script is destroyed: {}", self.path.display());
        }

        if live.is_none() {
            let mut store = Store::new(
                &self.engine,
                ScriptState::new(
                    self.script_parameters.clone(),
                    self.script_id.clone(),
                    limits,
                    &self.hooks_dir,
                    self.app_registration.clone(),
                ),
            );

            store.limiter(|state| &mut state.limits);
            store.set_epoch_deadline(limits.lifecycle_epoch_deadline);

            let bindings = PacketHook::instantiate_async(&mut store, &self.component, &self.linker)
                .await
                .context("guest component instantiation")?;

            store.set_epoch_deadline(limits.lifecycle_epoch_deadline);
            run_sync_wasm_call(|| {
                bindings
                    .call_on_create(&mut store)
                    .with_context(|| format!("[wasm] running on-create {}", self.path.display()))
            })?;

            *live = Some(LiveScript { store, bindings });
        }

        Ok(live.as_mut().unwrap())
    }

    pub fn load(
        component_path: impl AsRef<Path>,
        script_parameters: ScriptParameters,
        hooks_dir: impl AsRef<Path>,
    ) -> Result<Self> {
        let mut cfg = Config::new();
        cfg.async_support(false);
        cfg.wasm_component_model(true);
        cfg.epoch_interruption(true);

        let engine = Engine::new(&cfg)?;
        let path = component_path.as_ref().to_path_buf();
        let script_id = script_id_from_path(&path);
        let hooks_dir = hooks_dir.as_ref().to_path_buf();

        let component = load_component_cached(&engine, &path)
            .with_context(|| format!("[wasm] loading wasm component {}", path.display()))?;

        let mut linker = Linker::<ScriptState>::new(&engine);
        wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?;
        bindings::aa::packet::host::add_to_linker::<ScriptState, HasSelf<ScriptState>>(
            &mut linker,
            |s| s,
        )?;

        bindings::aa::packet::app_services::add_to_linker::<ScriptState, HasSelf<ScriptState>>(
            &mut linker,
            |s| s,
        )?;

        bindings::aa::packet::vehicle_data::add_to_linker::<ScriptState, HasSelf<ScriptState>>(
            &mut linker,
            |s| s,
        )?;
        bindings::aa::packet::ws_events::add_to_linker::<ScriptState, HasSelf<ScriptState>>(
            &mut linker,
            |s| s,
        )?;

        Ok(Self {
            engine,
            component,
            linker,
            path,
            script_id,
            hooks_dir,
            script_parameters,
            live: Mutex::new(None),
            closed: AtomicBool::new(false),
            runtime_metrics: HookRuntime::default(),
            app_registration: Arc::new(std::sync::Mutex::new(None)),
        })
    }

    pub(crate) fn app_registration(&self) -> Option<Registration> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.app_registration.lock().ok()?.clone()
    }

    pub(crate) fn runtime_filtered(&self) {
        self.runtime_metrics
            .filtered
            .fetch_add(1, Ordering::Relaxed);
    }
    pub(crate) fn runtime_quarantined(&self) -> bool {
        self.runtime_metrics.quarantined.load(Ordering::Acquire)
    }
    pub(crate) fn runtime_metrics(&self) -> Value {
        self.runtime_metrics.snapshot()
    }
    pub(crate) fn runtime_failure(&self, enabled: bool, reason: &str) {
        let prior = self.runtime_metrics.errors.fetch_add(1, Ordering::Relaxed);
        if enabled
            && !self
                .runtime_metrics
                .quarantined
                .swap(true, Ordering::AcqRel)
        {
            log::warn!(
                "[wasm] hook {} bypassed until reload: {}",
                self.script_id,
                reason
            );
        } else if !enabled && (prior == 0 || prior % 100 == 0) {
            log::warn!(
                "[wasm] hook {} failed (quarantine disabled): {}",
                self.script_id,
                reason
            );
        }
    }

    pub fn script_id(&self) -> &str {
        &self.script_id
    }

    async fn effective_limits(&self) -> EffectiveScriptLimits {
        EffectiveScriptLimits::read(&self.script_parameters.config).await
    }

    fn apply_store_limits(live: &mut LiveScript, limits: EffectiveScriptLimits) {
        live.store.data_mut().limits = limits.to_store_limits();
    }

    pub async fn custom_configs(&self) -> Result<Vec<CustomConfigSection>> {
        let limits = self.effective_limits().await;
        let mut live_guard = self.live.lock().await;
        let live = self.ensure_live(&mut live_guard, limits).await?;

        Self::apply_store_limits(live, limits);
        live.store.data_mut().reset_effects();
        live.store
            .set_epoch_deadline(limits.lifecycle_epoch_deadline);

        let mut sections = run_sync_wasm_call(|| {
            live.bindings
                .call_custom_configs(&mut live.store)
                .with_context(|| format!("[wasm] running custom-configs {}", self.path.display()))
        })?;

        // This name is reserved for host-managed provisioning, not a guest setting.
        for section in &mut sections {
            section
                .values
                .retain(|entry| !crate::app_services::reserved_config(&entry.name));
        }
        for section in &sections {
            for entry in &section.values {
                let default_value = parse_config_value(&entry.typ, &entry.default_value);
                if let Err(err) = self.script_parameters.wasm_config_store.ensure_default(
                    &self.script_id,
                    &entry.name,
                    default_value,
                ) {
                    log::warn!(
                        "[wasm] failed to persist default config {}.{}: {err:#}",
                        self.script_id,
                        entry.name
                    );
                }
            }
        }

        drop(live_guard);
        if self.app_registration().is_some() {
            let configured = crate::app_services::has_pairing_key(&self.script_id).await;
            sections.push(CustomConfigSection {
                title: format!("{} — App pairing", self.script_id),
                values: vec![CustomConfigEntry {
                    name: crate::app_services::PAIRING_FIELD.into(),
                    typ: "string".into(),
                    description: format!("{} Enter a custom pairing key or a 64-character hexadecimal key and use the normal configuration Save. Prefer a randomly generated long key; short passwords can be guessed. Maximum 1024 UTF-8 bytes. Use the same key in the Android controller. Leave blank to keep the existing key; enter revoke to remove it. Use a trusted local admin connection only.",
                        if configured { "Pairing key configured." } else { "Not paired." }),
                    default_value: String::new(),
                    values: None,
                }, CustomConfigEntry {
                    name: crate::app_services::CONFIG_EDIT_FIELD.into(),
                    typ: "boolean".into(),
                    description: "Allow paired configuration editing: the authenticated app can read and change this module's declared settings. Enable only for a trusted app; use while parked. Does not grant global proxy or pairing administration.".into(),
                    default_value: "false".into(),
                    values: None,
                }],
            });
        }
        Ok(sections)
    }

    pub(crate) fn paired_config_allowed(&self) -> bool {
        self.app_registration().is_some()
            && !self.runtime_quarantined()
            && self
                .script_parameters
                .wasm_config_store
                .get_json(&self.script_id, crate::app_services::CONFIG_EDIT_FIELD)
                .and_then(|v| v.as_bool())
                == Some(true)
    }

    pub(crate) async fn paired_config_schema(&self) -> Result<Vec<CustomConfigSection>> {
        anyhow::ensure!(
            self.paired_config_allowed(),
            "Paired config editing is disabled in the dashboard"
        );
        let mut sections = self.custom_configs().await?;
        for section in &mut sections {
            section
                .values
                .retain(|e| !crate::app_services::reserved_config(&e.name));
        }
        Ok(sections)
    }

    pub(crate) fn paired_config_value(&self, entry: &CustomConfigEntry) -> Value {
        self.script_parameters
            .wasm_config_store
            .get_json(&self.script_id, &entry.name)
            .unwrap_or_else(|| parse_config_value(&entry.typ, &entry.default_value))
    }

    pub(crate) async fn paired_config_commit(
        &self,
        changes: Vec<(String, Value, Value)>,
    ) -> Result<Value> {
        anyhow::ensure!(
            self.paired_config_allowed(),
            "Paired config editing is disabled"
        );
        let store = self.script_parameters.wasm_config_store.clone();
        let id = self.script_id.clone();
        let pending = changes.clone();
        // Disk work is off the async worker. The store lock serializes this with dashboard writes.
        tokio::task::spawn_blocking(move || store.compare_and_save(&id, &pending)).await??;
        let mut applied = 0;
        for (name, expected, value) in &changes {
            if expected == value {
                continue;
            }
            if !self.paired_config_allowed()
                || self
                    .on_config_changed(name.clone(), value.clone())
                    .await
                    .is_err()
            {
                return Ok(
                    serde_json::json!({"saved":true,"applied":applied,"warning":"Saved to disk; runtime application incomplete. Check dashboard and reload the hook while parked."}),
                );
            }
            applied += 1;
        }
        Ok(serde_json::json!({"saved":true,"applied":applied}))
    }

    pub async fn on_config_changed(&self, name: String, value: Value) -> Result<()> {
        let limits = self.effective_limits().await;
        let mut live_guard = self.live.lock().await;
        let live = self
            .ensure_live(&mut live_guard, limits)
            .await
            .map_err(|err| {
                log::warn!(
                    "[wasm] hook {} initialization error: {:#}",
                    self.script_id,
                    err
                );
                self.runtime_failure(limits.quarantine_on_error, "guest initialization failure");
                err
            })?;

        Self::apply_store_limits(live, limits);
        live.store.data_mut().reset_effects();
        live.store
            .set_epoch_deadline(limits.lifecycle_epoch_deadline);

        let value = json_value_to_string(&value);
        run_sync_wasm_call(|| {
            live.bindings
                .call_on_config_changed(&mut live.store, &name, &value)
                .with_context(|| {
                    format!("[wasm] running on-config-changed {}", self.path.display())
                })
        })
        .map_err(|err| {
            log::warn!(
                "[wasm] hook {} config callback error: {:#}",
                self.script_id,
                err
            );
            self.runtime_failure(limits.quarantine_on_error, "config callback");
            err
        })?;

        Ok(())
    }

    pub async fn modify_packet(
        &self,
        ctx: WasmModifyContext,
        pkt: WasmPacket,
        cfg: ConfigView,
        raw_hu_packet: bool,
        host_cfg: &AppConfig,
    ) -> Result<(Decision, ScriptEffects)> {
        let forward = || {
            (
                Decision::Forward,
                ScriptEffects::new(self.script_parameters.clone()),
            )
        };
        if self.runtime_quarantined() {
            return Ok(forward());
        }
        let limits = EffectiveScriptLimits::from_config(host_cfg);
        let mut guard = if host_cfg.wasm_script_lock_wait_ms == 0 {
            self.live.lock().await
        } else {
            match tokio::time::timeout(
                Duration::from_millis(host_cfg.wasm_script_lock_wait_ms),
                self.live.lock(),
            )
            .await
            {
                Ok(guard) => guard,
                Err(_) => {
                    self.runtime_metrics.busy.fetch_add(1, Ordering::Relaxed);
                    self.runtime_failure(
                        host_cfg.wasm_script_quarantine_on_error,
                        "packet Store lock timeout",
                    );
                    return Ok(forward());
                }
            }
        };
        if self.runtime_quarantined() {
            return Ok(forward());
        }
        let cold = guard.is_none();
        let init_start = std::time::Instant::now();
        let live = match self.ensure_live(&mut guard, limits).await {
            Ok(live) => live,
            Err(err) => {
                log::warn!("[wasm] hook {} initialization error after {} us: {:#}; memory_mb={} lifecycle_ticks={}", self.script_id, init_start.elapsed().as_micros(), err, limits.memory_limit_mb, limits.lifecycle_epoch_deadline);
                self.runtime_failure(
                    host_cfg.wasm_script_quarantine_on_error,
                    "guest initialization failure",
                );
                return Ok(forward());
            }
        };
        if cold {
            log::info!(
                "[wasm] hook {} initialized in {} us",
                self.script_id,
                init_start.elapsed().as_micros()
            );
        }
        Self::apply_store_limits(live, limits);
        live.store.data_mut().reset_effects();
        live.store.data_mut().raw_hu_packet = raw_hu_packet;
        live.store.set_epoch_deadline(limits.packet_epoch_deadline);
        let started = std::time::Instant::now();
        let result = run_sync_wasm_call(|| {
            live.bindings
                .call_modify_packet(&mut live.store, &ctx, &pkt, cfg)
        });
        let elapsed = started.elapsed();
        let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
        self.runtime_metrics.record(us);
        let decision = match result {
            Ok(decision) => decision,
            Err(err) => {
                live.store.data_mut().reset_effects();
                log::warn!("[wasm] hook {} packet error: channel={} id=0x{:04x} flags=0x{:02x} bytes={} elapsed_us={} memory_mb={} packet_ticks={} lifecycle_ticks={} error={:#}", self.script_id, pkt.channel, pkt.message_id, pkt.packet_flags, pkt.payload.len(), us, limits.memory_limit_mb, limits.packet_epoch_deadline, limits.lifecycle_epoch_deadline, err);
                self.runtime_failure(
                    host_cfg.wasm_script_quarantine_on_error,
                    "guest packet trap",
                );
                return Ok(forward());
            }
        };
        if host_cfg.wasm_script_packet_budget_ms > 0
            && elapsed > Duration::from_millis(host_cfg.wasm_script_packet_budget_ms)
        {
            live.store.data_mut().reset_effects();
            self.runtime_failure(
                host_cfg.wasm_script_quarantine_on_error,
                "packet elapsed budget exceeded",
            );
            return Ok(forward());
        }
        if self.runtime_quarantined() {
            return Ok(forward());
        }
        Ok((decision, live.store.data().effects.clone()))
    }

    pub async fn ws_script_handler(
        &self,
        topic: String,
        payload: String,
    ) -> Result<(String, ScriptEffects)> {
        if self.runtime_quarantined() {
            anyhow::bail!(
                "hook {} quarantined; reload while disconnected",
                self.script_id
            );
        }
        let limits = self.effective_limits().await;
        let mut live_guard = self.live.lock().await;
        let live = self
            .ensure_live(&mut live_guard, limits)
            .await
            .map_err(|err| {
                log::warn!(
                    "[wasm] hook {} initialization error: {:#}",
                    self.script_id,
                    err
                );
                self.runtime_failure(limits.quarantine_on_error, "guest initialization failure");
                err
            })?;

        Self::apply_store_limits(live, limits);
        live.store.data_mut().reset_effects();
        live.store
            .set_epoch_deadline(limits.lifecycle_epoch_deadline);

        let payload = run_sync_wasm_call(|| {
            live.bindings
                .call_ws_script_handler(&mut live.store, &topic, &payload)
                .with_context(|| format!("[wasm] running wasm script {}", self.path.display()))
        })
        .map_err(|err| {
            log::warn!(
                "[wasm] hook {} command callback error: {:#}",
                self.script_id,
                err
            );
            self.runtime_failure(limits.quarantine_on_error, "command callback");
            err
        })?;

        Ok((payload, live.store.data().effects.clone()))
    }

    async fn dispatch_telemetry(&self, ev: &ServerEvent) -> Result<()> {
        if self.closed.load(Ordering::Acquire) || self.runtime_quarantined() {
            return Ok(());
        }
        let limits = self.effective_limits().await;
        // A single bounded broadcast receiver; wait for the serialized Store
        // instead of losing every notification emitted during packet handling.
        // The broadcast receiver reports lag rather than growing an unbounded queue.
        let mut guard = self.live.lock().await;
        if self.closed.load(Ordering::Acquire) || self.runtime_quarantined() {
            return Ok(());
        }
        let live = self.ensure_live(&mut guard, limits).await.map_err(|err| {
            self.runtime_failure(
                limits.quarantine_on_error,
                "telemetry initialization failure",
            );
            err
        })?;
        if !live.store.data().telemetry_topics.contains(&ev.topic) {
            return Ok(());
        }
        Self::apply_store_limits(live, limits);
        live.store.data_mut().reset_effects();
        live.store.data_mut().in_telemetry_callback = true;
        live.store.set_epoch_deadline(limits.packet_epoch_deadline);
        let result = run_sync_wasm_call(|| {
            live.bindings
                .call_ws_script_handler(&mut live.store, &ev.topic, &ev.payload)
        });
        live.store.data_mut().in_telemetry_callback = false;
        // Never turn event return values into new bus events or packet actions.
        live.store.data_mut().reset_effects();
        result
            .map(|_| ())
            .context("telemetry callback")
            .map_err(|err| {
                self.runtime_failure(limits.quarantine_on_error, "telemetry callback trap");
                err
            })
    }

    pub async fn destroy(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);

        let limits = self.effective_limits().await;
        let mut live_guard = self.live.lock().await;

        if let Some(mut live) = live_guard.take() {
            Self::apply_store_limits(&mut live, limits);
            live.store.data_mut().reset_effects();
            live.store
                .set_epoch_deadline(limits.lifecycle_epoch_deadline);

            run_sync_wasm_call(|| {
                live.bindings
                    .call_on_destroy(&mut live.store)
                    .with_context(|| format!("[wasm] running on-destroy {}", self.path.display()))
            })?;
        }

        Ok(())
    }

    pub fn tick_epoch(&self) {
        self.engine.increment_epoch();
    }
}

async fn destroy_loaded_scripts(scripts: Vec<LoadedScript>) {
    for script in scripts {
        if let Err(err) = script.engine.destroy().await {
            error!(
                "[wasm] script destroy error [{}]: {err:#}",
                script.path.display()
            );
        } else {
            info!("[wasm] destroyed wasm script: {}", script.path.display());
        }
    }
}

#[derive(Clone)]
pub struct LoadedScript {
    pub path: PathBuf,
    pub engine: Arc<WasmScriptEngine>,
}

#[derive(Clone)]
pub struct ScriptRegistry {
    hook_dir: PathBuf,
    inner: Arc<RwLock<ScriptRegistryInner>>,
}

struct ScriptRegistryInner {
    scripts: Vec<LoadedScript>,
    retired: Vec<std::sync::Weak<WasmScriptEngine>>,
    errors: HashMap<PathBuf, String>,
    script_parameters: ScriptParameters,
}

impl ScriptRegistryInner {
    fn new(script_parameters: ScriptParameters) -> Self {
        Self {
            scripts: Vec::new(),
            retired: Vec::new(),
            errors: HashMap::new(),
            script_parameters,
        }
    }
}

impl ScriptRegistry {
    pub fn new(script_parameters: ScriptParameters) -> Self {
        Self {
            hook_dir: PathBuf::from(WASM_HOOKS_DIR),
            inner: Arc::new(RwLock::new(ScriptRegistryInner::new(script_parameters))),
        }
    }

    /// The active directory watched by this registry, until the next start.
    pub fn hook_dir(&self) -> &Path {
        &self.hook_dir
    }

    pub async fn destroy_all(&self) {
        let old_scripts = {
            let mut g = self.inner.write().unwrap();
            let old = std::mem::take(&mut g.scripts);
            g.retired
                .extend(old.iter().map(|s| Arc::downgrade(&s.engine)));
            old
        };

        destroy_loaded_scripts(old_scripts).await;
    }

    pub fn reload_dir(&self, dir: impl AsRef<Path>) -> Vec<LoadedScript> {
        let script_parameters = {
            let g = self.inner.read().unwrap();
            g.script_parameters.clone()
        };

        let dir = dir.as_ref();
        let mut scripts = Vec::<LoadedScript>::new();
        let mut errors = HashMap::<PathBuf, String>::new();

        let entries = match fs::read_dir(dir) {
            Ok(v) => v,
            Err(e) => {
                errors.insert(dir.to_path_buf(), format!("[wasm] read_dir failed: {e}"));

                let mut g = self.inner.write().unwrap();
                let old_scripts = std::mem::take(&mut g.scripts);
                g.retired
                    .extend(old_scripts.iter().map(|s| Arc::downgrade(&s.engine)));
                g.errors = errors;

                return old_scripts;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let is_wasm = path.extension().and_then(|s| s.to_str()) == Some("wasm");
            if !is_wasm {
                continue;
            }

            match WasmScriptEngine::load(&path, script_parameters.clone(), dir) {
                Ok(engine) => {
                    log::info!("[wasm] loaded wasm script: {}", path.display());
                    scripts.push(LoadedScript {
                        path: path.clone(),
                        engine: Arc::new(engine),
                    });
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    log::error!(
                        "[wasm] failed to load wasm script {}: {}",
                        path.display(),
                        msg
                    );
                    errors.insert(path.clone(), msg);
                }
            }
        }

        scripts.sort_by(|a, b| a.path.cmp(&b.path));

        let mut g = self.inner.write().unwrap();
        let old_scripts = std::mem::replace(&mut g.scripts, scripts);
        g.retired
            .extend(old_scripts.iter().map(|s| Arc::downgrade(&s.engine)));
        g.retired.retain(|s| s.strong_count() > 0);
        g.errors = errors;

        old_scripts
    }

    pub fn list_scripts(&self) -> Vec<LoadedScript> {
        self.inner.read().unwrap().scripts.clone()
    }

    pub fn list_errors(&self) -> Vec<(PathBuf, String)> {
        self.inner
            .read()
            .unwrap()
            .errors
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn tick_all(&self) {
        let engines = {
            let g = self.inner.read().unwrap();
            g.scripts
                .iter()
                .map(|s| s.engine.clone())
                .chain(g.retired.iter().filter_map(|s| s.upgrade()))
                .collect::<Vec<_>>()
        };
        for engine in engines {
            engine.tick_epoch();
        }
    }

    pub async fn append_custom_config_sections(&self, config_json: &mut ConfigJson) {
        for script in self.list_scripts() {
            let script_id = script.engine.script_id().to_string();
            let sections = match script.engine.custom_configs().await {
                Ok(sections) => sections,
                Err(err) => {
                    log::warn!(
                        "[wasm] custom-configs failed [{}]: {err:#}",
                        script.path.display()
                    );
                    continue;
                }
            };

            append_script_config_sections(config_json, &script_id, sections);
        }
    }

    pub async fn append_custom_config_values(&self, root: &mut Value) {
        let Some(obj) = root.as_object_mut() else {
            return;
        };

        for script in self.list_scripts() {
            let script_id = script.engine.script_id().to_string();
            let sections = match script.engine.custom_configs().await {
                Ok(sections) => sections,
                Err(err) => {
                    log::warn!(
                        "[wasm] custom-configs failed [{}]: {err:#}",
                        script.path.display()
                    );
                    continue;
                }
            };

            for section in sections {
                for entry in section.values {
                    let full_key = wasm_config_key(&script_id, &entry.name);
                    // Write-only field: never echo a pairing key, even if a stale
                    // value happens to exist in the ordinary config store.
                    if entry.name == crate::app_services::PAIRING_FIELD {
                        obj.insert(full_key, Value::String(String::new()));
                        continue;
                    }
                    let value = script
                        .engine
                        .script_parameters
                        .wasm_config_store
                        .get_json(&script_id, &entry.name)
                        .unwrap_or_else(|| parse_config_value(&entry.typ, &entry.default_value));

                    obj.insert(full_key, value);
                }
            }
        }
    }

    pub async fn update_custom_config_entry(&self, full_key: &str, value: Value) -> Result<()> {
        let (script_id, name) = parse_wasm_config_key(full_key)
            .with_context(|| format!("invalid wasm config key: {full_key}"))?;
        let script_id = script_id.to_string();
        let name = name.to_string();

        let script = self
            .list_scripts()
            .into_iter()
            .find(|script| script.engine.script_id() == script_id.as_str())
            .with_context(|| format!("unknown wasm script config namespace: {script_id}"))?;

        if name == crate::app_services::CONFIG_EDIT_FIELD {
            anyhow::ensure!(value.is_boolean(), "config edit permission must be boolean");
            if script.engine.app_registration().is_none() {
                script.engine.custom_configs().await?;
            }
            anyhow::ensure!(
                script.engine.app_registration().is_some(),
                "script has no registered app service"
            );
            return script
                .engine
                .script_parameters
                .wasm_config_store
                .set_json(&script_id, &name, value);
        }
        if name == crate::app_services::PAIRING_FIELD {
            let raw = value
                .as_str()
                .context("pairing value must be a string")?
                .trim_matches(|c: char| c <= '\u{20}');
            if raw.is_empty() {
                return Ok(());
            }
            if script.engine.app_registration().is_none() {
                script.engine.custom_configs().await?;
            }
            anyhow::ensure!(
                script.engine.app_registration().is_some(),
                "script has no registered app service"
            );
            return crate::app_services::update_pairing_key(script_id, raw.to_string()).await;
        }
        script.engine.script_parameters.wasm_config_store.set_json(
            &script_id,
            &name,
            value.clone(),
        )?;

        script.engine.on_config_changed(name, value).await
    }
}

/// A service-owning hook gets a single card with its guest settings and
/// host-managed pairing controls. Non-service hooks keep their existing layout.
/// Field keys stay identical for both config API versions and saved settings.
fn append_script_config_sections(
    config_json: &mut ConfigJson,
    script_id: &str,
    sections: Vec<CustomConfigSection>,
) {
    let pairing_key = wasm_config_key(script_id, crate::app_services::PAIRING_FIELD);
    let mut guest_sections = Vec::new();
    let mut pairing = None;

    for section in sections {
        let mut values = IndexMap::new();
        for entry in section.values {
            values.insert(
                wasm_config_key(script_id, &entry.name),
                ConfigValue {
                    typ: entry.typ,
                    description: entry.description,
                    values: entry.values,
                    ..Default::default()
                },
            );
        }
        // Only the reserved host-generated field can create the pairing pane.
        // Its type and key are unchanged; it is never an ordinary guest setting.
        if let Some(value) = values.shift_remove(&pairing_key) {
            let mut pairing_values = IndexMap::new();
            pairing_values.insert(pairing_key.clone(), value);
            pairing = Some(ConfigValues {
                title: "App Pairing".into(),
                values: pairing_values,
                ..Default::default()
            });
        }
        if !values.is_empty() {
            guest_sections.push(ConfigValues {
                title: section.title,
                values,
                ..Default::default()
            });
        }
    }

    if let Some(pairing) = pairing {
        // Keep all sections of the same hook together, including hooks with
        // no guest-defined config. Never add a separate global pairing card.
        guest_sections.push(pairing);
        config_json.titles.push(ConfigValues {
            title: format!("WASM: {script_id}"),
            subsections: guest_sections,
            ..Default::default()
        });
    } else {
        for mut section in guest_sections {
            section.title = format!("WASM: {}", section.title);
            config_json.titles.push(section);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ScriptProxyType {
    HeadUnit,
    MobileDevice,
}

const SCRIPT_REST_RESULT_TOPIC: &str = "script.rest.result";

pub fn to_wasm_modify_context(ctx: &ModifyContext) -> WasmModifyContext {
    WasmModifyContext {
        sensor_channel: ctx.sensor_channel,
        nav_channel: ctx.nav_channel,
        audio_channels: ctx.audio_channels.clone(),
    }
}

pub fn to_wasm_packet(proxy_type: ScriptProxyType, pkt: &Packet) -> Result<WasmPacket> {
    let message_id = if pkt.payload.len() >= 2 {
        u16::from_be_bytes([pkt.payload[0], pkt.payload[1]])
    } else {
        0
    };

    Ok(WasmPacket {
        proxy_type: match proxy_type {
            ScriptProxyType::HeadUnit => ProxyType::HeadUnit,
            ScriptProxyType::MobileDevice => ProxyType::MobileDevice,
        },
        channel: pkt.channel,
        packet_flags: pkt.flags,
        final_length: pkt.final_length,
        message_id,
        payload: pkt.payload.clone(),
    })
}

pub fn from_wasm_packet(pkt: WasmPacket) -> Packet {
    Packet {
        channel: pkt.channel,
        flags: pkt.packet_flags,
        final_length: pkt.final_length,
        payload: pkt.payload,
    }
}

pub fn apply_wasm_packet(dst: &mut Packet, src: WasmPacket) {
    dst.channel = src.channel;
    dst.flags = src.packet_flags;
    dst.final_length = src.final_length;
    dst.payload = src.payload;
}

pub fn to_wasm_cfg(cfg: &AppConfig) -> ConfigView {
    ConfigView {
        audio_max_unacked: cfg.audio_max_unacked as u32,
        remove_tap_restriction: cfg.remove_tap_restriction,
        video_in_motion: cfg.video_in_motion,
        developer_mode: cfg.developer_mode,
        ev: cfg.ev,
        waze_lht_workaround: cfg.waze_lht_workaround,
    }
}

#[cfg(test)]
mod watcher_tests {
    use super::hook_changed;
    use notify::event::{AccessKind, CreateKind, ModifyKind, RenameMode};
    use notify::{Event, EventKind};
    use std::path::PathBuf;

    #[test]
    fn status_reads_do_not_extend_hook_reload_debounce() {
        assert!(!hook_changed(Ok(Event::new(EventKind::Access(
            AccessKind::Read
        ))
        .add_path(PathBuf::from("hooks")))));
        assert!(!hook_changed(Ok(Event::new(EventKind::Create(
            CreateKind::File
        ))
        .add_path(PathBuf::from("hooks/pending.upload")))));
        assert!(hook_changed(Ok(Event::new(EventKind::Modify(
            ModifyKind::Name(RenameMode::Both)
        ))
        .add_path(PathBuf::from("hooks/pending.upload"))
        .add_path(PathBuf::from("hooks/exlap.wasm")))));
    }
}

#[cfg(test)]
mod pairing_config_layout_tests {
    use super::*;

    fn section(title: &str, name: &str, typ: &str) -> CustomConfigSection {
        CustomConfigSection {
            title: title.into(),
            values: vec![CustomConfigEntry {
                name: name.into(),
                typ: typ.into(),
                description: "Test setting".into(),
                default_value: String::new(),
                values: None,
            }],
        }
    }

    #[test]
    fn pairing_is_nested_under_its_own_hook() {
        let mut config = ConfigJson::default();
        for id in ["virtualdrive", "other_app"] {
            append_script_config_sections(
                &mut config,
                id,
                vec![
                    section("Engine", "volume", "integer"),
                    section("Connection", "enabled", "boolean"),
                    section(
                        "Old pairing title",
                        crate::app_services::PAIRING_FIELD,
                        "string",
                    ),
                ],
            );
        }
        assert_eq!(config.titles.len(), 2);
        for (card, id) in config.titles.iter().zip(["virtualdrive", "other_app"]) {
            assert_eq!(card.title, format!("WASM: {id}"));
            assert!(card.values.is_empty());
            assert_eq!(card.subsections.len(), 3);
            assert_eq!(card.subsections[2].title, "App Pairing");
            let key = wasm_config_key(id, crate::app_services::PAIRING_FIELD);
            assert_eq!(card.subsections[2].values[&key].typ, "string");
            assert!(card.subsections[0]
                .values
                .contains_key(&wasm_config_key(id, "volume")));
        }
        let ids = crate::web::render_config_ids(&config);
        let html = crate::web::render_config_values(&config);
        for id in ["virtualdrive", "other_app"] {
            let key = wasm_config_key(id, crate::app_services::PAIRING_FIELD);
            assert_eq!(ids.matches(key.as_str()).count(), 1);
            assert_eq!(html.matches(format!("id=\"{key}\"").as_str()).count(), 1);
            assert!(html.contains(format!(r#"<input type="text" id="{key}""#).as_str()));
            assert!(!html.contains("Save pairing"));
            assert!(config
                .to_flat_config_data()
                .titles
                .iter()
                .any(|s| s.values.contains_key(&key)));
        }
    }

    #[test]
    fn pairing_only_hook_has_own_card_and_other_hooks_are_unchanged() {
        let mut config = ConfigJson::default();
        append_script_config_sections(
            &mut config,
            "service_only",
            vec![section(
                "Old pairing title",
                crate::app_services::PAIRING_FIELD,
                "string",
            )],
        );
        append_script_config_sections(
            &mut config,
            "plain_hook",
            vec![section("Original title", "enabled", "boolean")],
        );
        append_script_config_sections(&mut config, "empty_hook", vec![]);
        assert_eq!(config.titles.len(), 2);
        assert_eq!(config.titles[0].title, "WASM: service_only");
        assert_eq!(config.titles[0].subsections.len(), 1);
        assert_eq!(config.titles[0].subsections[0].title, "App Pairing");
        assert_eq!(config.titles[1].title, "WASM: Original title");
        assert!(config.titles[1].subsections.is_empty());
    }
}
