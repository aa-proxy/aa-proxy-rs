//! Session-scoped, opt-in reverse command channels. No web/REST forwarding.
use crate::script_wasm::{ScriptRegistry, WasmScriptEngine};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;

const KEY_DIR: &str = "/etc/aa-proxy-rs/app-keys";
pub(crate) const PAIRING_FIELD: &str = "app-pairing-key";
pub(crate) const CONFIG_EDIT_FIELD: &str = "app-config-edit-enabled";
pub(crate) fn reserved_config(name: &str) -> bool {
    name == PAIRING_FIELD || name == CONFIG_EDIT_FIELD
}
#[path = "app_config_edit.rs"]
mod app_config_edit;
use app_config_edit::ConfigSession;
const MAX_CONFIG_COMMAND: usize = 8192;
pub(crate) fn is_pairing_config(full_key: &str) -> bool {
    crate::wasm_config::parse_wasm_config_key(full_key)
        .is_some_and(|(_, name)| name == PAIRING_FIELD)
}
const MAX_LINE: usize = 32768;
const MAX_COMMAND: usize = 256;
const MAX_REPLY: usize = 12000;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Registration {
    port: u16,
    topic: String,
}
impl Registration {
    pub(crate) fn new(port: u16, topic: String) -> Option<Self> {
        if !(24120..=24151).contains(&port)
            || topic.is_empty()
            || topic.len() > 96
            || !topic
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return None;
        }
        Some(Self { port, topic })
    }
}
fn key_path(id: &str) -> Option<PathBuf> {
    if id.is_empty()
        || id.len() > 96
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return None;
    }
    Some(PathBuf::from(KEY_DIR).join(format!("{id}.key")))
}
async fn key_for(id: &str) -> Option<Vec<u8>> {
    let path = key_path(id)?;
    let meta = tokio::fs::symlink_metadata(&path).await.ok()?;
    if !meta.is_file() || meta.len() > 128 {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
    }
    let text = tokio::fs::read_to_string(path).await.ok()?;
    let key = hex::decode(text.trim()).ok()?;
    if key.len() != 32 {
        return None;
    }
    Some(key)
}
// Legacy 64-hex keys remain raw 32-byte keys. Text keys are mapped to
// 32 bytes identically on the host and controller. This is not a password KDF.
const MAX_PAIRING_BYTES: usize = 1024;
fn pairing_secret(value: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        !value.is_empty() && value != "revoke" && value.len() <= MAX_PAIRING_BYTES
            && !value.chars().any(|c| c.is_control()),
        "pairing key must be non-empty text (max 1024 UTF-8 bytes, no control characters); revoke is reserved"
    );
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(hex::decode(value)?);
    }
    let mut h = Sha256::new();
    h.update(b"AAP-APP-1 passphrase\0");
    h.update(value.as_bytes());
    Ok(h.finalize().to_vec())
}
// The dashboard is a write-only provisioning UI. Keys remain outside the
// ordinary WASM config store and are never returned via get-config.
pub(crate) async fn has_pairing_key(id: &str) -> bool {
    key_for(id).await.is_some()
}

pub(crate) async fn update_pairing_key(id: String, value: String) -> anyhow::Result<()> {
    // Ordinary global config saves submit empty fields: never rotate/revoke on blank.
    if value.is_empty() {
        return Ok(());
    }
    anyhow::ensure!(key_path(&id).is_some(), "invalid script identity");
    if value != "revoke" {
        pairing_secret(&value)?;
    }
    tokio::task::spawn_blocking(move || {
        write_pairing_key(std::path::Path::new(KEY_DIR), &id, &value)
    })
    .await??;
    Ok(())
}

fn write_pairing_key(dir: &std::path::Path, id: &str, value: &str) -> anyhow::Result<()> {
    use std::fs::{self, DirBuilder, OpenOptions};
    use std::io::Write;
    anyhow::ensure!(key_path(id).is_some(), "invalid script identity");
    let path = dir.join(format!("{id}.key"));
    if value.is_empty() {
        return Ok(());
    }
    if value == "revoke" {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                anyhow::ensure!(
                    meta.is_dir() && !meta.file_type().is_symlink(),
                    "invalid pairing directory"
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        match fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    let secret = pairing_secret(value)?;
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    anyhow::ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "invalid pairing directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        anyhow::ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "pairing directory must be private (0700)"
        );
    }
    let temp = dir.join(format!(".pairing-{}", uuid::Uuid::new_v4().simple()));
    let result = (|| -> anyhow::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(hex::encode(secret).as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temp, &path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
// RFC 2104 HMAC-SHA256, fixed 32-byte keys, no extra dependency.
fn mac(key: &[u8], text: &str) -> String {
    let mut i = [0x36u8; 64];
    let mut o = [0x5cu8; 64];
    for (n, b) in key.iter().enumerate() {
        i[n] ^= b;
        o[n] ^= b;
    }
    let mut h = Sha256::new();
    h.update(i);
    h.update(text.as_bytes());
    let inner = h.finalize();
    let mut h = Sha256::new();
    h.update(o);
    h.update(inner);
    hex::encode(h.finalize())
}
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |x, (a, b)| x | (a ^ b)) == 0
}
fn valid_nonce(v: &str) -> bool {
    v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit())
}
async fn line(s: &mut BufReader<TcpStream>) -> anyhow::Result<String> {
    let mut bytes = Vec::new();
    loop {
        let b = s.read_u8().await?;
        if b == b'\n' {
            break;
        }
        anyhow::ensure!(
            bytes.len() < MAX_LINE && (32..=126).contains(&b),
            "invalid frame"
        );
        bytes.push(b);
    }
    Ok(String::from_utf8(bytes)?)
}
async fn write(s: &mut BufReader<TcpStream>, v: &str) -> anyhow::Result<()> {
    timeout(Duration::from_secs(4), async {
        s.get_mut().write_all(v.as_bytes()).await?;
        s.get_mut().write_all(b"\n").await
    })
    .await??;
    Ok(())
}
async fn connect_once(
    engine: &WasmScriptEngine,
    r: &Registration,
    ip: IpAddr,
    key: &[u8],
) -> anyhow::Result<()> {
    let tcp = timeout(
        Duration::from_secs(3),
        TcpStream::connect(SocketAddr::new(ip, r.port)),
    )
    .await??;
    tcp.set_nodelay(true)?;
    let mut s = BufReader::new(tcp);
    let hello = timeout(Duration::from_secs(4), line(&mut s)).await??;
    let phone = hello
        .strip_prefix("HELLO ")
        .filter(|v| valid_nonce(v))
        .ok_or_else(|| anyhow::anyhow!("invalid hello"))?;
    let host = uuid::Uuid::new_v4().simple().to_string();
    let ctx = format!("AAP-APP-1 {} {} {} {}", r.port, r.topic, phone, host);
    write(
        &mut s,
        &format!("AUTH {host} {}", mac(key, &format!("server {ctx}"))),
    )
    .await?;
    let ok = timeout(Duration::from_secs(4), line(&mut s)).await??;
    anyhow::ensure!(
        same(&ok, &format!("OK {}", mac(key, &format!("client {ctx}")))),
        "authentication rejected"
    );
    log::info!(
        "[app-services] authenticated {} port {}",
        engine.script_id(),
        r.port
    );
    let mut seq = 1u64;
    let mut config_session = ConfigSession::default();
    loop {
        let req = timeout(Duration::from_secs(15), line(&mut s)).await??;
        let fields: Vec<&str> = req.split(' ').collect();
        anyhow::ensure!(
            fields.len() == 4
                && fields[0] == "REQ"
                && fields[1].parse::<u64>().ok() == Some(seq)
                && fields[2].len() <= MAX_CONFIG_COMMAND * 2,
            "invalid request"
        );
        let body = format!("REQ {} {}", fields[1], fields[2]);
        anyhow::ensure!(
            same(fields[3], &mac(key, &format!("{ctx} {body}"))),
            "invalid request authentication"
        );
        let command = String::from_utf8(hex::decode(fields[2])?)?;
        anyhow::ensure!(!command.is_empty(), "empty command");
        anyhow::ensure!(
            key_for(engine.script_id()).await.as_deref() == Some(key),
            "pairing changed"
        );
        anyhow::ensure!(
            engine.app_registration().as_ref() == Some(r),
            "service unavailable"
        );
        // Route only to the declaring script, not the global WS broadcast.
        // Deliberately discard packet effects from this command transport.
        let reply = if command.starts_with("@cfg/") {
            config_session.handle(engine, &command).await
        } else {
            anyhow::ensure!(command.len() <= MAX_COMMAND, "invalid command length");
            match engine.ws_script_handler(r.topic.clone(), command).await {
                Ok((reply, _)) if !reply.is_empty() && reply.len() <= MAX_REPLY => reply,
                _ => "{\"error\":\"app command failed\"}".into(),
            }
        };
        let body = format!("RES {seq} {}", hex::encode(reply));
        write(
            &mut s,
            &format!("{body} {}", mac(key, &format!("{ctx} {body}"))),
        )
        .await?;
        seq = seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("sequence exhausted"))?;
        sleep(Duration::from_millis(80)).await;
    }
}
async fn worker(
    engine: Arc<WasmScriptEngine>,
    r: Registration,
    ip: IpAddr,
    cancel: CancellationToken,
) {
    loop {
        if engine.app_registration().as_ref() != Some(&r) {
            break;
        }
        tokio::select! {_ = cancel.cancelled()=>break, _ = async {
            if let Some(key)=key_for(engine.script_id()).await {let _=connect_once(&engine,&r,ip,&key).await;}
            sleep(Duration::from_secs(2)).await;
        }=>{}}
    }
}
struct Job {
    engine: Arc<WasmScriptEngine>,
    registration: Registration,
    task: JoinHandle<()>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// Start only for an active MITM inbound phone session. Never discovers LAN hosts.
pub(crate) async fn run(registry: Arc<ScriptRegistry>, ip: IpAddr, cancel: CancellationToken) {
    let mut jobs: HashMap<u16, Job> = HashMap::new();
    loop {
        let mut desired: HashMap<u16, (Arc<WasmScriptEngine>, Registration)> = HashMap::new();
        let mut collisions = std::collections::HashSet::new();
        for script in registry.list_scripts() {
            if let Some(r) = script.engine.app_registration() {
                if desired.insert(r.port, (script.engine, r.clone())).is_some() {
                    collisions.insert(r.port);
                }
            }
        }
        for p in collisions {
            desired.remove(&p);
        }
        jobs.retain(|port, j| {
            desired.get(port).is_some_and(|(e, r)| {
                Arc::ptr_eq(e, &j.engine) && r == &j.registration && !j.task.is_finished()
            })
        });
        for (port, (engine, r)) in desired {
            if jobs.len() >= 8 {
                break;
            }
            jobs.entry(port).or_insert_with(|| Job {
                engine: engine.clone(),
                registration: r.clone(),
                task: tokio::spawn(worker(engine, r, ip, cancel.clone())),
            });
        }
        tokio::select! {_ = cancel.cancelled()=>break,_ = sleep(Duration::from_secs(2))=>{}}
    }
}
// Direct app transport: same module-scoped authority as reverse TCP, but
// independent of Android Auto's network path (including DHU and emulator).
// A distinct transcript domain prevents cross-transport replay.
static DIRECT_CLIENTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

pub(crate) async fn direct_ws(
    ws: axum::extract::ws::WebSocketUpgrade,
    axum::extract::State(state): axum::extract::State<Arc<crate::web::AppState>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(registry) = state.script_registry.clone() else {
        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(permit) = DIRECT_CLIENTS.try_acquire() else {
        return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    ws.max_message_size(MAX_LINE)
        .max_frame_size(MAX_LINE)
        .on_upgrade(move |mut socket| async move {
            let _permit = permit;
            // Never log frames, passwords, or authentication proofs.
            let _ = direct_session(&mut socket, registry).await;
            let _ = timeout(Duration::from_secs(1), socket.close()).await;
        })
}

async fn direct_read(s: &mut axum::extract::ws::WebSocket, seconds: u64) -> anyhow::Result<String> {
    use axum::extract::ws::Message;
    timeout(Duration::from_secs(seconds), async {
        loop {
            match s.recv().await {
                Some(Ok(Message::Text(v))) => {
                    anyhow::ensure!(
                        v.len() <= MAX_LINE && v.bytes().all(|b| (32..=126).contains(&b)),
                        "invalid frame"
                    );
                    return Ok(v);
                }
                Some(Ok(Message::Ping(_))) | Some(Ok(Message::Pong(_))) => continue,
                _ => anyhow::bail!("closed or invalid frame"),
            }
        }
    })
    .await?
}

async fn direct_write(s: &mut axum::extract::ws::WebSocket, v: String) -> anyhow::Result<()> {
    timeout(
        Duration::from_secs(4),
        s.send(axum::extract::ws::Message::Text(v)),
    )
    .await??;
    Ok(())
}

async fn direct_session(
    s: &mut axum::extract::ws::WebSocket,
    registry: Arc<ScriptRegistry>,
) -> anyhow::Result<()> {
    let hello = direct_read(s, 4).await?;
    let fields: Vec<&str> = hello.split(' ').collect();
    anyhow::ensure!(
        fields.len() == 4 && fields[0] == "HELLO" && valid_nonce(fields[3]),
        "invalid hello"
    );
    let registration = Registration::new(fields[1].parse()?, fields[2].into())
        .ok_or_else(|| anyhow::anyhow!("invalid registration"))?;
    // Reject ambiguous service declarations (including port collisions).
    let mut matches = registry.list_scripts().into_iter().filter(|v| {
        v.engine
            .app_registration()
            .is_some_and(|r| r.port == registration.port)
    });
    let engine = matches
        .next()
        .ok_or_else(|| anyhow::anyhow!("service unavailable"))?
        .engine;
    anyhow::ensure!(
        matches.next().is_none()
            && engine.app_registration().as_ref() == Some(&registration)
            && !engine.runtime_quarantined(),
        "service unavailable"
    );
    let key = key_for(engine.script_id())
        .await
        .ok_or_else(|| anyhow::anyhow!("not paired"))?;
    let host = uuid::Uuid::new_v4().simple().to_string();
    let ctx = format!(
        "AAP-APP-WS-1 {} {} {} {}",
        registration.port, registration.topic, fields[3], host
    );
    direct_write(
        s,
        format!("AUTH {host} {}", mac(&key, &format!("server {ctx}"))),
    )
    .await?;
    let ok = direct_read(s, 4).await?;
    anyhow::ensure!(
        same(&ok, &format!("OK {}", mac(&key, &format!("client {ctx}")))),
        "authentication rejected"
    );
    direct_write(s, format!("READY {}", mac(&key, &format!("ready {ctx}")))).await?;
    let mut seq = 1u64;
    let mut config_session = ConfigSession::default();
    loop {
        let req = direct_read(s, 15).await?;
        let fields: Vec<&str> = req.split(' ').collect();
        anyhow::ensure!(
            fields.len() == 4
                && fields[0] == "REQ"
                && fields[1].parse::<u64>().ok() == Some(seq)
                && fields[2].len() <= MAX_CONFIG_COMMAND * 2,
            "invalid request"
        );
        let body = format!("REQ {} {}", fields[1], fields[2]);
        anyhow::ensure!(
            same(fields[3], &mac(&key, &format!("{ctx} {body}"))),
            "invalid request authentication"
        );
        let command = String::from_utf8(hex::decode(fields[2])?)?;
        anyhow::ensure!(!command.is_empty(), "empty command");
        anyhow::ensure!(
            key_for(engine.script_id()).await.as_deref() == Some(key.as_slice()),
            "pairing changed"
        );
        // Recheck exact instance and service on every request; no global WS broadcast.
        let mut current = registry.list_scripts().into_iter().filter(|v| {
            v.engine
                .app_registration()
                .is_some_and(|r| r.port == registration.port)
        });
        anyhow::ensure!(
            current
                .next()
                .is_some_and(|v| Arc::ptr_eq(&v.engine, &engine))
                && current.next().is_none()
                && engine.app_registration().as_ref() == Some(&registration)
                && !engine.runtime_quarantined(),
            "service unavailable"
        );
        let reply = if command.starts_with("@cfg/") {
            config_session.handle(&engine, &command).await
        } else {
            anyhow::ensure!(command.len() <= MAX_COMMAND, "invalid command length");
            match engine
                .ws_script_handler(registration.topic.clone(), command)
                .await
            {
                Ok((reply, _)) if !reply.is_empty() && reply.len() <= MAX_REPLY => reply,
                _ => "{\"error\":\"app command failed\"}".into(),
            }
        };
        let body = format!("RES {seq} {}", hex::encode(reply));
        direct_write(s, format!("{body} {}", mac(&key, &format!("{ctx} {body}")))).await?;
        seq = seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("sequence exhausted"))?;
        sleep(Duration::from_millis(80)).await;
    }
}

#[path = "app_services_rest.rs"]
mod app_services_rest;
pub(crate) use app_services_rest::{rest_frame, ui_registrations};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy() {
        assert!(Registration::new(24120, "virtualdrive.control".into()).is_some());
        assert!(Registration::new(9998, "a".into()).is_none());
        assert!(Registration::new(24120, "/rest".into()).is_none());
        assert!(key_path("../foo").is_none());
    }
    #[test]
    fn provisioning() {
        let dir = std::env::temp_dir().join(format!("aap-pairing-{}", uuid::Uuid::new_v4()));
        let key = "ab".repeat(32);
        assert!(write_pairing_key(&dir, "../unsafe", &key).is_err());
        assert!(write_pairing_key(&dir, "virtualdrive", &"x".repeat(1025)).is_err());
        write_pairing_key(&dir, "virtualdrive", "short").unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("virtualdrive.key"))
                .unwrap()
                .trim(),
            hex::encode(pairing_secret("short").unwrap())
        );
        write_pairing_key(&dir, "virtualdrive", &key).unwrap();
        let file = dir.join("virtualdrive.key");
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), key);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        write_pairing_key(&dir, "virtualdrive", "").unwrap();
        assert!(file.exists());
        let next = "cd".repeat(32);
        write_pairing_key(&dir, "virtualdrive", &next).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), next);
        write_pairing_key(&dir, "virtualdrive", "revoke").unwrap();
        assert!(!file.exists());
        write_pairing_key(&dir, "virtualdrive", "revoke").unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn text_key() {
        assert_eq!(
            hex::encode(pairing_secret("Motor-Çığ 2026!").unwrap()),
            "25d33553cf7137073dbba7f674278b21ebc2c600777a2da6441532ed19739cab"
        );
        assert_eq!(pairing_secret(&"AB".repeat(32)).unwrap(), vec![0xab; 32]);
        assert!(pairing_secret("revoke").is_err());
        assert!(pairing_secret("").is_err());
        assert!(pairing_secret("a\nb").is_err());
    }
    #[test]
    fn auth() {
        assert_eq!(
            mac(&[0x0b; 32], "Hi There"),
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
        assert!(!same("abc", "abd"));
    }
}
