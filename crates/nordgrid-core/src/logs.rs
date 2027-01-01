use crate::models::LogEntry;
use chrono::Utc;
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::broadcast;

const MAX_RING_ENTRIES: usize = 2500;

#[derive(Clone)]
pub struct LogHub {
    seq: Arc<AtomicU64>,
    ring: Arc<RwLock<VecDeque<LogEntry>>>,
    tx: broadcast::Sender<LogEntry>,
    log_dir: PathBuf,
}

impl LogHub {
    pub fn new(log_dir: PathBuf) -> anyhow::Result<Self> {
        fs::create_dir_all(&log_dir)?;
        let (tx, _) = broadcast::channel(512);
        Ok(Self {
            seq: Arc::new(AtomicU64::new(1)),
            ring: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_RING_ENTRIES))),
            tx,
            log_dir,
        })
    }

    pub fn emit(
        &self,
        level: &str,
        protocol: &str,
        target: &str,
        message_id: Option<&str>,
        message: impl Into<String>,
    ) {
        let entry = LogEntry {
            id: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now(),
            level: level.to_uppercase(),
            protocol: protocol.to_uppercase(),
            target: target.to_string(),
            message_id: message_id.map(|s| s.to_string()),
            message: message.into(),
        };

        // Also forward to stdout tracing
        match entry.level.as_str() {
            "ERROR" => tracing::error!(protocol = %entry.protocol, target = %entry.target, msg_id = ?entry.message_id, "{}", entry.message),
            "WARN" => tracing::warn!(protocol = %entry.protocol, target = %entry.target, msg_id = ?entry.message_id, "{}", entry.message),
            "DEBUG" => tracing::debug!(protocol = %entry.protocol, target = %entry.target, msg_id = ?entry.message_id, "{}", entry.message),
            _ => tracing::info!(protocol = %entry.protocol, target = %entry.target, msg_id = ?entry.message_id, "{}", entry.message),
        }

        // Daily rotated JSONL log file (fixing OpenAS2's startup-once FileAppender disk-fill bug!)
        let day = entry.timestamp.format("%Y-%m-%d").to_string();
        let file_path = self.log_dir.join(format!("nordgrid-{}.jsonl", day));
        if let Ok(line) = serde_json::to_string(&entry) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&file_path) {
                let _ = writeln!(f, "{}", line);
            }
        }

        if let Ok(mut ring) = self.ring.write() {
            if ring.len() >= MAX_RING_ENTRIES {
                ring.pop_front();
            }
            ring.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn info(&self, protocol: &str, target: &str, msg_id: Option<&str>, msg: impl Into<String>) {
        self.emit("INFO", protocol, target, msg_id, msg);
    }

    pub fn warn(&self, protocol: &str, target: &str, msg_id: Option<&str>, msg: impl Into<String>) {
        self.emit("WARN", protocol, target, msg_id, msg);
    }

    pub fn error(&self, protocol: &str, target: &str, msg_id: Option<&str>, msg: impl Into<String>) {
        self.emit("ERROR", protocol, target, msg_id, msg);
    }

    pub fn debug(&self, protocol: &str, target: &str, msg_id: Option<&str>, msg: impl Into<String>) {
        self.emit("DEBUG", protocol, target, msg_id, msg);
    }

    pub fn recent(&self, level: Option<&str>, protocol: Option<&str>, query: Option<&str>, limit: usize) -> Vec<LogEntry> {
        let ring = self.ring.read().unwrap();
        let q = query.map(|s| s.to_lowercase());
        ring.iter()
            .rev()
            .filter(|e| level.map_or(true, |l| l.is_empty() || e.level.eq_ignore_ascii_case(l)))
            .filter(|e| protocol.map_or(true, |p| p.is_empty() || e.protocol.eq_ignore_ascii_case(p)))
            .filter(|e| {
                if let Some(ref q) = q {
                    if q.is_empty() {
                        return true;
                    }
                    e.message.to_lowercase().contains(q)
                        || e.target.to_lowercase().contains(q)
                        || e.message_id.as_deref().unwrap_or("").to_lowercase().contains(q)
                } else {
                    true
                }
            })
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}
