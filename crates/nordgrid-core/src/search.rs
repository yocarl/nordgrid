//! Finds messages by text without reading all of them.
//!
//! The index holds every three characters in a row of the searched columns, in any case. It only says which messages
//! can match, and `Database::list_messages` compares those as it always did.
//!
//! It is a file of its own that can be deleted at any time. Receiving a message never touches it: a background task
//! reads new messages from the database and adds them. Whatever is wrong with the index, searches read the messages
//! themselves instead. The name ends in `.tmp`, so backups leave it out, and after a restore it is made again.

use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Less free space than this is left to the messages.
const FREE_SPACE_TO_LEAVE: u64 = 1 << 30;

pub struct SearchIndex {
    path: PathBuf,
    /// Open from when the background task has checked the index until something is wrong with it. Before
    /// `writer`, so that it closes first: only a connection that can write removes the write-ahead log.
    reader: Mutex<Option<Connection>>,
    /// Only for the background task.
    writer: Mutex<Option<Connection>>,
}

/// The last message in the index. All messages with lower row numbers are in it too.
///
/// SQLite gives a new message a higher row number than all others, and only deleting the last ones or restoring a
/// backup lets a number stand for another message. Then the id differs here as well, and the index is not used.
/// The searched columns of a stored message never change. Code that changes them must delete the index.
#[derive(Default)]
pub struct Bookmark {
    pub row: i64,
    id: String,
}

impl Bookmark {
    pub fn fits(&self, messages: &Connection) -> rusqlite::Result<bool> {
        let id: Option<String> =
            messages.query_row("SELECT id FROM messages WHERE rowid = ?1", params![self.row], |r| r.get(0)).optional()?;
        Ok(id.unwrap_or_default() == self.id)
    }

    fn read(index: &Connection) -> Result<Self> {
        let last = index
            .query_row("SELECT message_row, id FROM last_message", [], |r| Ok(Self { row: r.get(0)?, id: r.get(1)? }))
            .optional()?
            .unwrap_or_default();
        ensure!(last.row >= 0 && (last.row == 0) == last.id.is_empty(), "invalid search bookmark");
        Ok(last)
    }
}

/// Row number, id and the searched columns.
pub type Indexed = (i64, String, [String; 6]);

/// Row numbers of all messages up to `last` that can match.
pub struct Candidates {
    pub last: Bookmark,
    pub rows: Vec<i64>,
    /// With more candidates than this, reading the messages newest first is faster.
    pub most: usize,
}

impl SearchIndex {
    pub fn beside(database: &Path) -> Self {
        Self { path: database.with_extension("search.tmp"), writer: Mutex::default(), reader: Mutex::default() }
    }

    /// Where to go on. Opens the index first if needed, and makes a new one if there is none.
    pub fn last(&self) -> Result<Bookmark> {
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(index) = &*writer {
            ensure!(self.reader.lock().unwrap_or_else(|e| e.into_inner()).is_some(), "a search could not read the index");
            return Bookmark::read(index);
        }
        let index = Connection::open(&self.path)?;
        index.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        if index.query_row("SELECT COUNT(*) = 0 FROM sqlite_schema", [], |r| r.get(0))? {
            index.execute_batch(
                "BEGIN;
                 CREATE TABLE last_message (one INTEGER PRIMARY KEY, message_row INTEGER NOT NULL, id TEXT NOT NULL);
                 CREATE VIRTUAL TABLE message_text USING fts5(
                     message_id, partner_name, doc_number, filename, sender_id, receiver_id,
                     tokenize = 'trigram', content = '', columnsize = 0, detail = none
                 );
                 COMMIT;",
            )?;
        }
        let check: String = index.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
        ensure!(check == "ok", "the index is damaged: {check}");
        let last = Bookmark::read(&index)?;

        let mut reader = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        // SQLite opens all files at the first query. After this one, no search needs another file handle.
        find(&mut reader, "\"abc\"", 1)?;
        *self.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader);
        *writer = Some(index);
        Ok(last)
    }

    /// Adds the messages that follow `last()`. Returns false if the disk is too full for it.
    pub fn add(&self, messages: &[Indexed]) -> Result<bool> {
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let (Some(index), Some((row, id, _))) = (writer.as_mut(), messages.last()) else { bail!("nothing to add, or not open") };
        #[cfg(unix)]
        {
            let disk = rustix::fs::statvfs(&self.path)?;
            if (disk.f_bavail as u64).saturating_mul(disk.f_frsize as u64) <= FREE_SPACE_TO_LEAVE {
                return Ok(false);
            }
        }
        let tx = index.transaction()?;
        {
            let mut add = tx.prepare(
                "INSERT INTO message_text (rowid, message_id, partner_name, doc_number, filename, sender_id, receiver_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for (row, _, [message_id, partner_name, doc_number, filename, sender_id, receiver_id]) in messages {
                add.execute(params![row, message_id, partner_name, doc_number, filename, sender_id, receiver_id])?;
            }
        }
        tx.execute("INSERT OR REPLACE INTO last_message (one, message_row, id) VALUES (1, ?1, ?2)", params![row, id])?;
        tx.commit()?;
        Ok(true)
    }

    /// The next `last()` makes a new index.
    pub fn delete(&self) {
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        *self.reader.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *writer = None;
        for end in ["", "-wal", "-shm"] {
            let mut file = self.path.clone().into_os_string();
            file.push(end);
            let _ = std::fs::remove_file(file);
        }
    }

    /// None if the messages themselves must be read, or if that is faster.
    pub fn find(&self, q: &str, limit: i64) -> Option<Candidates> {
        let terms = search_terms(q)?;
        let mut reader = self.reader.lock().unwrap_or_else(|e| e.into_inner());
        match find(reader.as_mut()?, &terms, limit) {
            Ok(c) => Some(c).filter(|c| c.rows.len() <= c.most),
            Err(e) => {
                tracing::warn!("The search index cannot be read: {e:#}");
                *reader = None; // The background task makes a new one.
                None
            }
        }
    }
}

fn find(index: &mut Connection, terms: &str, limit: i64) -> Result<Candidates> {
    let index = index.transaction()?;
    let last = Bookmark::read(&index)?;
    // Reading newest first finds `limit` matches after about `limit * all / found` messages. With more candidates than
    // this, that is less work than looking up every candidate.
    let most = limit.max(0).saturating_mul(last.row).isqrt();
    let rows = index
        .prepare("SELECT rowid FROM message_text WHERE message_text MATCH ?1 LIMIT ?2")?
        .query_map(params![terms, most + 1], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Candidates { last, rows, most: most as usize })
}

/// What the index must contain for `LIKE '%q%'` to match, or None if the index cannot help. `%` and `_` in the search
/// stand for any text, so only what is between them counts, and only from three characters.
fn search_terms(q: &str) -> Option<String> {
    // LIKE stops reading at a NUL. A very long search needs too many terms.
    if q.contains('\0') || q.len() > 200 {
        return None;
    }
    let mut terms = BTreeSet::new();
    for part in q.split(['%', '_']) {
        let chars: Vec<char> = part.chars().collect();
        terms.extend(chars.windows(3).map(|w| format!("\"{}\"", w.iter().collect::<String>().replace('"', "\"\""))));
    }
    (!terms.is_empty()).then(|| terms.into_iter().collect::<Vec<_>>().join(" "))
}
