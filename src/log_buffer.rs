//! Bounded process-local log history. No files, no unbounded broadcast queues.
use serde::Serialize;
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
};

const MAX_LINE: usize = 4096;
const MAX_PAGE: usize = 256;
static BUFFER: OnceLock<Mutex<Ring>> = OnceLock::new();
static MISSED: AtomicU64 = AtomicU64::new(0);
static RAM_ONLY: OnceLock<bool> = OnceLock::new();
static CONSOLE_ENABLED: OnceLock<bool> = OnceLock::new();

#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub seq: u64,
    pub uptime_ms: u64,
    pub text: String,
}
#[derive(Debug, Serialize)]
pub struct Page {
    pub run_id: String,
    pub oldest_seq: u64,
    pub latest_seq: u64,
    pub next_after: u64,
    pub reset: bool,
    pub gap: bool,
    pub dropped: u64,
    pub ram_only: bool,
    pub entries: Vec<Entry>,
}
struct Ring {
    id: String,
    started: std::time::Instant,
    entries: VecDeque<Entry>,
    max_bytes: usize,
    max_entries: usize,
    bytes: usize,
    seq: u64,
    evicted: u64,
}
impl Ring {
    fn new(max_bytes: usize, max_entries: usize) -> Self {
        Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            started: std::time::Instant::now(),
            entries: VecDeque::new(),
            max_bytes,
            max_entries,
            bytes: 0,
            seq: 0,
            evicted: 0,
        }
    }
    fn push(&mut self, text: &str) {
        let mut end = text.len().min(MAX_LINE);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = text[..end].to_owned();
        let size = text.len();
        while self.entries.len() >= self.max_entries
            || self.bytes.saturating_add(size) > self.max_bytes
        {
            let Some(old) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= old.text.len();
            self.evicted = self.evicted.saturating_add(1);
        }
        self.seq = self.seq.saturating_add(1);
        self.bytes += size;
        self.entries.push_back(Entry {
            seq: self.seq,
            uptime_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            text,
        });
    }
    fn page(&self, after: Option<u64>, run_id: Option<&str>, limit: usize) -> Page {
        let oldest = self
            .entries
            .front()
            .map(|e| e.seq)
            .unwrap_or(self.seq.saturating_add(1));
        let reset = run_id.is_some_and(|id| id != self.id) || after.is_some_and(|n| n > self.seq);
        let limit = limit.clamp(1, MAX_PAGE);
        // Initial snapshot returns newest page. Resume after eviction starts at oldest retained entry.
        let cursor = if reset || after.is_none() {
            self.seq.saturating_sub(limit as u64)
        } else {
            after.unwrap_or(0)
        };
        let gap = !reset && after.is_some_and(|n| n.saturating_add(1) < oldest);
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|e| e.seq > cursor)
            .take(limit)
            .cloned()
            .collect();
        let next_after = entries
            .last()
            .map(|e| e.seq)
            .unwrap_or(cursor.min(self.seq));
        Page {
            run_id: self.id.clone(),
            oldest_seq: oldest,
            latest_seq: self.seq,
            next_after,
            reset,
            gap,
            dropped: self.evicted.saturating_add(MISSED.load(Ordering::Relaxed)),
            ram_only: ram_only(),
            entries,
        }
    }
}
fn buffer() -> &'static Mutex<Ring> {
    BUFFER.get_or_init(|| Mutex::new(Ring::new(1024 * 1024, 2000)))
}
pub fn init(kib: u32, entries: u32, ram_only: bool, console_enabled: bool) {
    let _ = CONSOLE_ENABLED.set(console_enabled);
    let _ = RAM_ONLY.set(ram_only);
    let _ = BUFFER.set(Mutex::new(Ring::new(
        kib.clamp(256, 8192) as usize * 1024,
        entries.clamp(200, 10000) as usize,
    )));
}
pub fn ram_only() -> bool {
    *RAM_ONLY.get().unwrap_or(&true)
}
pub fn console_enabled() -> bool {
    *CONSOLE_ENABLED.get().unwrap_or(&true)
}
pub fn record_line(text: &str) {
    // Logging is best-effort under contention, including panic path. Never block on a reader.
    match buffer().try_lock() {
        Ok(mut ring) => ring.push(text),
        Err(_) => {
            MISSED.fetch_add(1, Ordering::Relaxed);
        }
    }
}
pub fn snapshot(after: Option<u64>, run_id: Option<&str>, limit: usize) -> Page {
    buffer()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .page(after, run_id, limit)
}

pub fn export_text() -> String {
    let ring = buffer().lock().unwrap_or_else(|e| e.into_inner());
    let mut text = String::with_capacity(ring.bytes.saturating_add(ring.entries.len() * 40));
    use std::fmt::Write as _;
    for e in &ring.entries {
        let _ = writeln!(text, "[{} +{}ms] {}", e.seq, e.uptime_ms, e.text);
    }
    text
}

/// simplelog WriteLogger serializes writes; assemble fragmented writes into bounded lines.
#[derive(Default)]
pub struct RingWriter {
    pending: Vec<u8>,
    truncated: bool,
}
impl RingWriter {
    fn finish_line(&mut self) {
        if !self.pending.is_empty() || self.truncated {
            let line = String::from_utf8_lossy(&self.pending);
            record_line(line.trim_end_matches('\r'));
        }
        self.pending.clear();
        self.truncated = false;
    }
}
impl Write for RingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for &b in bytes {
            if b == b'\n' {
                self.finish_line();
            } else if self.pending.len() < MAX_LINE {
                self.pending.push(b);
            } else {
                self.truncated = true;
            }
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.finish_line();
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eviction_and_cursor() {
        let mut r = Ring::new(100, 3);
        for i in 0..5 {
            r.push(&format!("line {i}"));
        }
        let p = r.page(Some(1), Some(&r.id), 2);
        assert!(p.gap);
        assert_eq!(p.oldest_seq, 3);
        assert_eq!(p.next_after, 4);
        assert_eq!(p.entries.len(), 2);
        let p = r.page(Some(4), Some(&r.id), 2);
        assert_eq!(p.entries[0].seq, 5);
        assert!(!p.gap);
        let p = r.page(Some(100), Some("old"), 2);
        assert!(p.reset);
        assert_eq!(p.entries[0].seq, 4);
    }
    #[test]
    fn byte_budget_and_unicode() {
        let mut r = Ring::new(8192, 100);
        r.push(&"é".repeat(5000));
        r.push(&"z".repeat(4096));
        r.push("x");
        assert!(r.bytes <= 8192);
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries.back().unwrap().text, "x");
    }
}
