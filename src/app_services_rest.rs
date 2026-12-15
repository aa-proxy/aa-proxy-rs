//! Bounded request/response transport for VEC, HTTP and Bluetooth REST.
//! A distinct HMAC domain prevents replay from the TCP and WebSocket transports.
use super::*;
use axum::{extract::State, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use std::time::Instant;

const MAX_SESSIONS: usize = 4;
const IDLE: Duration = Duration::from_secs(60);
const HANDSHAKE: Duration = Duration::from_secs(10);
static SESSIONS: tokio::sync::Mutex<Option<HashMap<String, Session>>> =
    tokio::sync::Mutex::const_new(None);

struct Session {
    engine: std::sync::Weak<WasmScriptEngine>,
    registration: Registration,
    key: Vec<u8>,
    context: String,
    authenticated: bool,
    seq: u64,
    expires: Instant,
    config: ConfigSession,
}
#[derive(Deserialize)]
pub(crate) struct FrameRequest {
    #[serde(default)]
    session: Option<String>,
    frame: String,
}
#[derive(Serialize)]
pub(crate) struct FrameReply {
    session: String,
    frame: String,
}
fn current_engine(
    registry: &ScriptRegistry,
    r: &Registration,
) -> anyhow::Result<Arc<WasmScriptEngine>> {
    let mut matches = registry.list_scripts().into_iter().filter(|v| {
        v.engine
            .app_registration()
            .is_some_and(|x| x.port == r.port)
    });
    let engine = matches
        .next()
        .ok_or_else(|| anyhow::anyhow!("service unavailable"))?
        .engine;
    anyhow::ensure!(
        matches.next().is_none()
            && engine.app_registration().as_ref() == Some(r)
            && !engine.runtime_quarantined(),
        "service unavailable"
    );
    Ok(engine)
}
pub(crate) async fn rest_frame(
    State(state): State<Arc<crate::web::AppState>>,
    Json(request): Json<FrameRequest>,
) -> Result<Json<FrameReply>, (StatusCode, &'static str)> {
    let registry = state
        .script_registry
        .as_deref()
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "WASM unavailable"))?;
    let mut guard = SESSIONS
        .try_lock()
        .map_err(|_| (StatusCode::TOO_MANY_REQUESTS, "App services busy"))?;
    let sessions = guard.get_or_insert_with(HashMap::new);
    sessions.retain(|_, s| s.expires > Instant::now());
    if request.session.is_none() && sessions.len() >= MAX_SESSIONS {
        return Err((StatusCode::TOO_MANY_REQUESTS, "App services session limit"));
    }
    process(registry, sessions, request)
        .await
        .map(Json)
        .map_err(|_| {
            (
                StatusCode::UNAUTHORIZED,
                "App services frame rejected; reconnect",
            )
        })
}
async fn process(
    registry: &ScriptRegistry,
    sessions: &mut HashMap<String, Session>,
    request: FrameRequest,
) -> anyhow::Result<FrameReply> {
    anyhow::ensure!(
        request.frame.len() <= MAX_LINE && request.frame.bytes().all(|b| (32..=126).contains(&b)),
        "invalid frame"
    );
    let frame = request.frame;
    let fields: Vec<&str> = frame.split(' ').collect();
    let Some(id) = request.session else {
        anyhow::ensure!(
            fields.len() == 4 && fields[0] == "HELLO" && valid_nonce(fields[3]),
            "invalid hello"
        );
        let r = Registration::new(fields[1].parse()?, fields[2].into())
            .ok_or_else(|| anyhow::anyhow!("invalid registration"))?;
        let engine = current_engine(registry, &r)?;
        let key = key_for(engine.script_id())
            .await
            .ok_or_else(|| anyhow::anyhow!("not paired"))?;
        let host = uuid::Uuid::new_v4().simple().to_string();
        let context = format!(
            "AAP-APP-REST-1 {} {} {} {}",
            r.port, r.topic, fields[3], host
        );
        let response = format!("AUTH {host} {}", mac(&key, &format!("server {context}")));
        // The host nonce is also the opaque session identifier. HMAC binds it.
        sessions.insert(
            host.clone(),
            Session {
                engine: Arc::downgrade(&engine),
                registration: r,
                key,
                context,
                authenticated: false,
                seq: 1,
                expires: Instant::now() + HANDSHAKE,
                config: ConfigSession::default(),
            },
        );
        return Ok(FrameReply {
            session: host,
            frame: response,
        });
    };
    anyhow::ensure!(valid_nonce(&id), "invalid session");
    // Fail closed: malformed/replayed requests consume the session. No automatic retry of mutations.
    let mut s = sessions
        .remove(&id)
        .ok_or_else(|| anyhow::anyhow!("unknown session"))?;
    let engine = s
        .engine
        .upgrade()
        .ok_or_else(|| anyhow::anyhow!("service unloaded"))?;
    anyhow::ensure!(
        Arc::ptr_eq(&current_engine(registry, &s.registration)?, &engine)
            && key_for(engine.script_id()).await.as_deref() == Some(s.key.as_slice()),
        "pairing changed"
    );
    let mut close = false;
    let response = if !s.authenticated {
        anyhow::ensure!(
            same(
                &frame,
                &format!("OK {}", mac(&s.key, &format!("client {}", s.context)))
            ),
            "authentication rejected"
        );
        s.authenticated = true;
        format!("READY {}", mac(&s.key, &format!("ready {}", s.context)))
    } else {
        anyhow::ensure!(
            fields.len() == 4
                && fields[0] == "REQ"
                && fields[1].parse::<u64>().ok() == Some(s.seq)
                && fields[2].len() <= MAX_CONFIG_COMMAND * 2,
            "invalid request"
        );
        let body = format!("REQ {} {}", fields[1], fields[2]);
        anyhow::ensure!(
            same(fields[3], &mac(&s.key, &format!("{} {body}", s.context))),
            "invalid HMAC"
        );
        let command = String::from_utf8(hex::decode(fields[2])?)?;
        anyhow::ensure!(!command.is_empty(), "empty command");
        let reply = if command == "@ui/close" {
            close = true;
            "{\"ok\":true}".to_owned()
        } else if command.starts_with("@cfg/") {
            s.config.handle(&engine, &command).await
        } else {
            anyhow::ensure!(command.len() <= MAX_COMMAND, "invalid command length");
            match engine
                .ws_script_handler(s.registration.topic.clone(), command)
                .await
            {
                Ok((reply, _)) if !reply.is_empty() && reply.len() <= MAX_REPLY => reply,
                _ => "{\"error\":\"app command failed\"}".into(),
            }
        };
        let body = format!("RES {} {}", s.seq, hex::encode(reply));
        sleep(Duration::from_millis(80)).await;
        s.seq = s
            .seq
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("sequence exhausted"))?;
        format!("{body} {}", mac(&s.key, &format!("{} {body}", s.context)))
    };
    s.expires = Instant::now() + IDLE;
    if !close {
        sessions.insert(id.clone(), s);
    }
    Ok(FrameReply {
        session: id,
        frame: response,
    })
}

/// Discovery exposes registration metadata only. A key is required for UI descriptions/actions.
pub(crate) async fn ui_registrations(
    State(state): State<Arc<crate::web::AppState>>,
) -> Json<serde_json::Value> {
    let mut services = Vec::new();
    if let Some(registry) = state.script_registry.as_deref() {
        let scripts = registry.list_scripts();
        let mut counts = HashMap::new();
        for script in &scripts {
            if let Some(r) = script.engine.app_registration() {
                *counts.entry(r.port).or_insert(0usize) += 1;
            }
        }
        for script in scripts {
            if let Some(r) = script.engine.app_registration() {
                if counts.get(&r.port) != Some(&1)
                    || script.engine.runtime_quarantined()
                    || key_for(script.engine.script_id()).await.is_none()
                {
                    continue;
                }
                services.push(serde_json::json!({"id":script.engine.script_id(),"port":r.port,"topic":r.topic}));
                if services.len() >= 32 {
                    break;
                }
            }
        }
    }
    Json(serde_json::json!({"ui_version":1,"services":services}))
}
