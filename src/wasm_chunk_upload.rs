//! Bounded disk-backed upload for transports with small request frames.
//! Same trusted-local authority as the existing PUT /wasm-hooks/:name route.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use std::time::{Duration, Instant};

const CHUNK: usize = 8 * 1024;
const IDLE: Duration = Duration::from_secs(90);
static UPLOAD: tokio::sync::Mutex<Option<Upload>> = tokio::sync::Mutex::const_new(None);

struct Upload {
    id: String,
    name: String,
    directory: PathBuf,
    pending: PendingUpload,
    file: fs::File,
    expected: usize,
    sha256: String,
    digest: Sha256,
    received: usize,
    header: Vec<u8>,
    expires: Instant,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Request {
    Begin {
        name: String,
        size: usize,
        sha256: String,
    },
    Chunk {
        id: String,
        offset: usize,
        data: String,
    },
    Finish {
        id: String,
    },
    Abort {
        id: String,
    },
}
fn bad(message: &str) -> ApiError {
    (StatusCode::BAD_REQUEST, message.into())
}
fn conflict(message: &str) -> ApiError {
    (StatusCode::CONFLICT, message.into())
}
fn checked<'a>(
    slot: &'a mut Option<Upload>,
    id: &str,
    directory: &std::path::Path,
) -> Result<&'a mut Upload, ApiError> {
    slot.as_mut()
        .filter(|u| u.id == id && u.directory.as_path() == directory)
        .ok_or_else(|| conflict("Upload expired or unknown"))
}
pub(crate) async fn handle(
    State(state): State<Arc<AppState>>,
    Json(req): Json<Request>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let dir = registry(&state)?.hook_dir().to_path_buf();
    let mut slot = UPLOAD
        .try_lock()
        .map_err(|_| (StatusCode::TOO_MANY_REQUESTS, "Upload busy".into()))?;
    if slot.as_ref().is_some_and(|u| u.expires <= Instant::now()) {
        *slot = None;
    }
    match req {
        Request::Begin { name, size, sha256 } => {
            validate_name(&name)?;
            if !(8..=MAX_WASM_BYTES).contains(&size)
                || sha256.len() != 64
                || !sha256.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(bad("Invalid upload size or SHA-256"));
            }
            if slot.is_some() {
                return Err(conflict("Another upload is active"));
            }
            let id = Uuid::new_v4().simple().to_string();
            let path = dir.join(format!(".{id}.upload"));
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await
                .map_err(io_error)?;
            *slot = Some(Upload {
                id: id.clone(),
                name,
                directory: dir,
                pending: PendingUpload(path),
                file,
                expected: size,
                sha256: sha256.to_ascii_lowercase(),
                digest: Sha256::new(),
                received: 0,
                header: Vec::with_capacity(8),
                expires: Instant::now() + IDLE,
            });
            // At most one cleanup task per upload; remove an abandoned temp file even if no further requests arrive.
            let cleanup_id = id.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(IDLE).await;
                    let mut slot = UPLOAD.lock().await;
                    match slot.as_ref() {
                        Some(u) if u.id == cleanup_id && u.expires <= Instant::now() => {
                            *slot = None;
                            break;
                        }
                        Some(u) if u.id == cleanup_id => {}
                        _ => break,
                    }
                }
            });
            Ok(Json(
                serde_json::json!({"id":id,"chunk_bytes":CHUNK,"received":0}),
            ))
        }
        Request::Chunk { id, offset, data } => {
            if data.is_empty() || data.len() > ((CHUNK + 2) / 3) * 4 {
                return Err(bad("Invalid chunk size"));
            }
            let bytes = STANDARD.decode(data).map_err(|_| bad("Invalid base64"))?;
            let u = checked(&mut slot, &id, &dir)?;
            if bytes.is_empty()
                || bytes.len() > CHUNK
                || offset != u.received
                || bytes.len() > u.expected - u.received
            {
                return Err(conflict("Unexpected offset or chunk size"));
            }
            // If a write fails, discard the partial file: a retry cannot corrupt the byte offsets.
            if let Err(e) = u.file.write_all(&bytes).await {
                *slot = None;
                return Err(io_error(e));
            }
            let needed = 8 - u.header.len();
            u.header
                .extend_from_slice(&bytes[..needed.min(bytes.len())]);
            u.digest.update(&bytes);
            u.received += bytes.len();
            u.expires = Instant::now() + IDLE;
            Ok(Json(serde_json::json!({"received":u.received})))
        }
        Request::Finish { id } => {
            checked(&mut slot, &id, &dir)?;
            let mut u = slot.take().ok_or_else(|| conflict("Upload expired"))?;
            if u.received != u.expected || hex::encode(u.digest.clone().finalize()) != u.sha256 {
                return Err(bad("Size or SHA-256 mismatch"));
            }
            validate_magic(&u.header)?;
            u.file.flush().await.map_err(io_error)?;
            u.file.sync_all().await.map_err(io_error)?;
            drop(u.file);
            fs::rename(&u.pending.0, u.directory.join(&u.name))
                .await
                .map_err(io_error)?;
            Ok(Json(
                serde_json::json!({"name":u.name,"size":u.received,"status":"pending","sha256":u.sha256}),
            ))
        }
        Request::Abort { id } => {
            checked(&mut slot, &id, &dir)?;
            *slot = None;
            Ok(Json(serde_json::json!({"aborted":true})))
        }
    }
}
