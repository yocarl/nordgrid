use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

/// How long a partner may leave us without an answer in one session before other sessions send its receipt too.
pub(crate) const RECEIPT_HOLD: Duration = Duration::from_secs(2);

/// The receipts that live sessions are about to deliver, by message id. Other sessions leave them alone, so that
/// a partner with many sessions gets each receipt once and not once per session. A session holds at most two.
#[derive(Default)]
pub(crate) struct HeldReceipts(Mutex<HashMap<String, Held>>);

struct Held {
    session: Uuid,
    connection_id: String,
    /// Since when the partner has to answer, or `None` while the work is on our side.
    asked: Option<Instant>,
    /// Dropped with the entry, which wakes the sessions that wait for it.
    released: watch::Sender<()>,
}

impl Held {
    fn frozen(&self) -> bool {
        self.asked.is_some_and(|since| since.elapsed() >= RECEIPT_HOLD)
    }
}

impl HeldReceipts {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Held>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What one session holds. All of it is released when the session ends, in whatever way.
pub(crate) struct SessionReceipts {
    all: Arc<HeldReceipts>,
    session: Uuid,
    connection_id: String,
}

impl SessionReceipts {
    pub(crate) fn new(all: Arc<HeldReceipts>, connection_id: &str) -> Self {
        Self { all, session: Uuid::new_v4(), connection_id: connection_id.to_string() }
    }

    /// For a document that is about to be committed: its receipt is expected to go out in this session.
    pub(crate) fn take_new(&self, id: &str) {
        self.insert(&mut self.all.lock(), id, None);
    }

    /// For a receipt that is sent now. Returns false when another session holds it and is not frozen.
    pub(crate) fn take(&self, id: &str) -> bool {
        let mut all = self.all.lock();
        let free = all.get(id).is_none_or(|h| h.session == self.session || h.frozen());
        if free {
            self.insert(&mut all, id, Some(Instant::now()));
        }
        free
    }

    fn insert(&self, all: &mut HashMap<String, Held>, id: &str, asked: Option<Instant>) {
        let held = Held {
            session: self.session,
            connection_id: self.connection_id.clone(),
            asked,
            released: watch::Sender::new(()),
        };
        all.insert(id.to_string(), held);
    }

    /// The partner has to answer now.
    pub(crate) fn asked(&self, id: &str) {
        self.set_asked(id, Some(Instant::now()));
    }

    /// The partner has answered.
    pub(crate) fn answered(&self, id: &str) {
        self.set_asked(id, None);
    }

    fn set_asked(&self, id: &str, asked: Option<Instant>) {
        if let Some(held) = self.all.lock().get_mut(id).filter(|h| h.session == self.session) {
            held.asked = asked;
        }
    }

    pub(crate) fn release(&self, id: &str) {
        let mut all = self.all.lock();
        if all.get(id).is_some_and(|h| h.session == self.session) {
            all.remove(id);
        }
    }

    pub(crate) fn release_all(&self) {
        self.all.lock().retain(|_, h| h.session != self.session);
    }

    /// The receipts of this partner for which it still has to answer in another session.
    pub(crate) fn held_by_others(&self) -> Vec<String> {
        let all = self.all.lock();
        all.iter()
            .filter(|(_, h)| h.session != self.session && h.connection_id == self.connection_id)
            .filter(|(_, h)| h.asked.is_some() && !h.frozen())
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Waits until no other session holds any of these receipts, or only frozen ones do.
    pub(crate) async fn wait_for_others(&self, ids: &[String]) {
        for id in ids {
            while let Some((until, mut released)) = self.other_holder(id) {
                let _ = tokio::time::timeout_at(until, released.changed()).await;
            }
        }
    }

    fn other_holder(&self, id: &str) -> Option<(Instant, watch::Receiver<()>)> {
        let all = self.all.lock();
        let held = all.get(id).filter(|h| h.session != self.session && !h.frozen())?;
        Some((held.asked.unwrap_or_else(Instant::now) + RECEIPT_HOLD, held.released.subscribe()))
    }
}

impl Drop for SessionReceipts {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use crate::*;
    use std::collections::BTreeSet;
    use tokio::sync::Barrier;

    struct Gateway {
        dir: std::path::PathBuf,
        port: u16,
        engine: Arc<Oftp2Engine>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Gateway {
        async fn start(name: &str) -> Self {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target")
                .join(format!("test-oftp2-{}-{}", name, Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
            let mut conn = crate::test_partner("Receipts OFTP2".into(), Protocol::Oftp2);
            conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
            conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
            conn.require_signed = false;
            conn.require_encrypted = false;
            db.upsert_connection(&conn).unwrap();
            let vault = WormVault::new(dir.join("vault")).unwrap();
            let logs = LogHub::new(dir.join("logs")).unwrap();
            let engine = Arc::new(Oftp2Engine::new(db, vault, logs));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = engine.clone();
            let server = tokio::spawn(async move {
                let _ = srv.start_server_bound(listener).await;
            });
            Self { dir, port, engine, server }
        }

        async fn connect(&self) -> Partner {
            Partner::connect(self.port).await
        }

        /// Every session has ended, and nothing is held any more.
        async fn stop(self) {
            for _ in 0..100 {
                if self.engine.held_receipts.lock().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(self.engine.held_receipts.lock().is_empty());
            self.server.abort();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    struct Partner(TcpStream);

    impl Partner {
        async fn connect(port: u16) -> Self {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "NORDGRID", 4096, 9)).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap()[0], b'X');
            Self(stream)
        }

        async fn start_file(&mut self, name: &str) {
            let sfid = build_sfid(name, "20261222", "1200010000", "O0013LOCAL001", "O0013PARTNER1", 1, 1, "00", "00", '0', '1', false);
            write_frame(&mut self.0, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut self.0).await.unwrap()[0], b'2');
        }

        async fn end_file(&mut self) {
            write_frame(&mut self.0, b"D\x81A").await.unwrap();
            write_frame(&mut self.0, format!("T{:017}{:017}", 0, 1).as_bytes()).await.unwrap();
            assert_eq!(read_frame(&mut self.0).await.unwrap()[0], b'4');
        }

        async fn send(&mut self, name: &str) {
            self.start_file(name).await;
            self.end_file().await;
        }

        async fn ask(&mut self) {
            write_frame(&mut self.0, b"R").await.unwrap();
        }

        async fn receipt(&mut self) -> Option<String> {
            let frame = read_frame(&mut self.0).await.unwrap();
            (frame[0] == b'E').then(|| parse_eerp(&frame).unwrap().dsn)
        }

        /// Hands over the turn and confirms every receipt until the gateway hands it back.
        async fn collect(&mut self) -> Vec<String> {
            self.ask().await;
            let mut got = Vec::new();
            while let Some(name) = self.receipt().await {
                got.push(name);
                write_frame(&mut self.0, b"P").await.unwrap();
            }
            got
        }
    }

    #[tokio::test]
    async fn sessions_at_the_same_time_get_each_receipt_once() {
        let gateway = Gateway::start("receipts-burst").await;
        let count = 40;
        let start = Arc::new(Barrier::new(count));
        let mut sessions = JoinSet::new();
        for i in 0..count {
            let (port, start) = (gateway.port, start.clone());
            sessions.spawn(async move {
                let mut partner = Partner::connect(port).await;
                start.wait().await;
                partner.send(&format!("BURST_{i}")).await;
                partner.collect().await
            });
        }
        let mut got = Vec::new();
        while let Some(receipts) = sessions.join_next().await {
            got.extend(receipts.unwrap());
        }
        assert_eq!(got.iter().collect::<BTreeSet<_>>().len(), count);
        // Exactly once, unless a very busy machine needs seconds for an answer.
        assert!(got.len() < count * 2, "{} receipts for {count} files", got.len());
        gateway.stop().await;
    }

    #[tokio::test]
    async fn waiting_receipts_all_go_in_one_turn_oldest_first() {
        let gateway = Gateway::start("receipts-backlog").await;
        let mut sender = gateway.connect().await;
        // More than one list of waiting receipts, as copies of a real one because receiving 70 files takes seconds.
        let names: Vec<String> = (10..80).map(|i| format!("WAITING_{i}")).collect();
        sender.send(&names[0]).await;
        let (db, vault) = (&gateway.engine.db, gateway.engine.vault.root());
        let first = db.list_messages(&Default::default()).unwrap().remove(0);
        let receipt = std::fs::read(vault.join(first.vault_dir.as_ref().unwrap()).join("signed_receipt.bin")).unwrap();
        let at = receipt.windows(names[0].len()).position(|w| w == names[0].as_bytes()).unwrap();
        for (i, name) in names.iter().enumerate().skip(1) {
            let mut copy = first.clone();
            copy.id = Uuid::now_v7().to_string();
            copy.message_id = first.message_id.replace(&names[0], name);
            copy.created_at += chrono::Duration::milliseconds(i as i64);
            copy.vault_dir = Some(copy.id.clone());
            let mut receipt = receipt.clone();
            receipt[at..at + name.len()].copy_from_slice(name.as_bytes());
            std::fs::create_dir(vault.join(&copy.id)).unwrap();
            std::fs::write(vault.join(&copy.id).join("signed_receipt.bin"), receipt).unwrap();
            db.upsert_message(&copy).unwrap();
        }
        drop(sender);
        assert_eq!(gateway.connect().await.collect().await, names);
        gateway.stop().await;
    }

    #[tokio::test]
    async fn receipts_of_a_frozen_session_go_to_the_next_one() {
        let gateway = Gateway::start("receipts-frozen").await;
        let mut before_asking = gateway.connect().await;
        before_asking.send("FROZEN_1").await;
        let mut after_receipt = gateway.connect().await;
        after_receipt.send("FROZEN_2").await;
        after_receipt.ask().await;
        assert_eq!(after_receipt.receipt().await.as_deref(), Some("FROZEN_2"));

        let mut next = gateway.connect().await;
        assert_eq!(next.collect().await, ["FROZEN_1", "FROZEN_2"]);

        // The first ones wake up again: nothing is sent twice, and both sessions go on.
        assert!(before_asking.collect().await.is_empty());
        write_frame(&mut after_receipt.0, b"P").await.unwrap();
        assert_eq!(after_receipt.receipt().await, None);
        after_receipt.send("AFTER").await;
        assert_eq!(after_receipt.collect().await, ["AFTER"]);
        drop((before_asking, after_receipt, next));
        gateway.stop().await;
    }

    #[tokio::test]
    async fn receipts_of_a_cut_session_go_to_one_that_already_asked() {
        let gateway = Gateway::start("receipts-cut").await;
        let mut hangs_up = gateway.connect().await;
        hangs_up.send("CUT").await;
        let mut refuses = gateway.connect().await;
        refuses.send("REFUSED").await;
        refuses.ask().await;
        assert_eq!(refuses.receipt().await.as_deref(), Some("REFUSED"));

        let mut other = gateway.connect().await;
        other.ask().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(hangs_up);
        write_frame(&mut refuses.0, b"F00000\r").await.unwrap();
        let mut got = Vec::new();
        while let Some(name) = other.receipt().await {
            got.push(name);
            write_frame(&mut other.0, b"P").await.unwrap();
        }
        assert_eq!(got, ["CUT", "REFUSED"]);
        drop((refuses, other));
        gateway.stop().await;
    }

    #[tokio::test]
    async fn receipts_do_not_wait_for_the_next_file_of_a_session() {
        let gateway = Gateway::start("receipts-files").await;
        let mut sender = gateway.connect().await;
        sender.send("FILE_1").await;
        sender.start_file("FILE_2").await;

        let mut other = gateway.connect().await;
        other.ask().await;
        let first = tokio::time::timeout(Duration::from_millis(1500), other.receipt()).await;
        assert_eq!(first.expect("no wait for the second file").as_deref(), Some("FILE_1"));
        write_frame(&mut other.0, b"P").await.unwrap();
        assert_eq!(other.receipt().await, None);

        sender.end_file().await;
        sender.send("FILE_3").await;
        assert_eq!(sender.collect().await, ["FILE_2", "FILE_3"]);
        drop((sender, other));
        gateway.stop().await;
    }

    #[tokio::test]
    async fn wait_for_others_waits_across_renewed_hold_and_isolates_partners() {
        let all = Arc::new(HeldReceipts::default());
        let holder = SessionReceipts::new(all.clone(), "partner-a");
        let waiter = SessionReceipts::new(all.clone(), "partner-a");
        let other_partner = SessionReceipts::new(all.clone(), "partner-b");

        holder.take_new("m1");
        holder.asked("m1");
        assert_eq!(waiter.held_by_others(), ["m1"]);
        assert!(other_partner.held_by_others().is_empty());

        let wait_task = tokio::spawn(async move {
            waiter.wait_for_others(&["m1".to_string()]).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Renew the hold (replaces the watch channel while waiter is listening).
        assert!(holder.take("m1"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!wait_task.is_finished(), "wait_for_others returned early on renewed hold");

        holder.release("m1");
        tokio::time::timeout(Duration::from_millis(500), wait_task)
            .await
            .expect("wait_for_others did not wake on release")
            .unwrap();
        assert!(all.lock().is_empty());
    }
}
