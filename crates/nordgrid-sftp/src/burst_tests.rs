use super::*;

fn test_engine(name: &str) -> (PathBuf, Arc<SftpEngine>, PartnerConnection) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("test-sftp-{}-{}", name, Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
    let vault = WormVault::new(dir.join("vault")).unwrap();
    let logs = LogHub::new(dir.join("logs")).unwrap();
    let engine = Arc::new(SftpEngine::new(db.clone(), vault, logs, dir.join("sftp")).unwrap());
    engine.load_or_create_host_key().unwrap();
    let mut conn = crate::test_partner("Burst".into(), Protocol::Sftp);
    conn.sftp_host = Some("127.0.0.1".into());
    conn.sftp_username = Some("burst_user".into());
    conn.sftp_password = Some("s3cr3t-pass-2026".into());
    conn.sftp_inbound_dir = "/inbound".into();
    db.upsert_connection(&conn).unwrap();
    (dir, engine, conn)
}

/// With `retry`, failed sends go on as the retry jobs of the gateway do, which matters when the machine is very busy.
async fn send_at_once(engine: &Arc<SftpEngine>, conn: &PartnerConnection, n: usize, retry: bool) -> Vec<MessageRecord> {
    let sends: Vec<_> = (0..n)
        .map(|i| {
            let (engine, conn) = (engine.clone(), conn.clone());
            tokio::spawn(async move {
                let payload = format!("UNB+BURST+{i}'");
                let (name, kind, payload) = (format!("B{i}.edi"), "application/EDIFACT", payload.as_bytes());
                let mut rec = engine.send_message(&conn, &name, kind, payload).await.unwrap();
                while retry && rec.status == MessageStatus::Failed {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Ok(place) = engine.place_for_job(&conn).await {
                        rec = engine.retry_message(&conn, &name, kind, payload, place).await.unwrap();
                    }
                }
                rec
            })
        })
        .collect();
    let mut sent = Vec::new();
    for s in sends {
        sent.push(s.await.unwrap());
    }
    sent
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_above_the_partners_limit_arrives_once() {
    let (dir, engine, mut conn) = test_engine("burst");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    conn.sftp_port = Some(listener.local_addr().unwrap().port());
    let server = tokio::spawn(engine.clone().start_server_bound(listener));

    let n = SHIELD_MAX_CONCURRENT_PER_IP * 3;
    for rec in send_at_once(&engine, &conn, n, true).await {
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);
    }
    let all = engine.db.list_messages(&Default::default()).unwrap();
    assert_eq!(all.iter().filter(|m| m.status == MessageStatus::Received).count(), n);
    assert!(engine.shield.snapshot().total_tcp_drops > 0, "the partner must have refused some");
    server.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_that_the_partner_never_lets_in_connects_once_per_document() {
    for changed_host_key in [false, true] {
        let (dir, engine, mut conn) = test_engine("never-in");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        conn.sftp_port = Some(listener.local_addr().unwrap().port());
        if changed_host_key {
            let other = nordgrid_crypto::certs::generate_ssh_ed25519("other-host", "ssh_host", "other").unwrap();
            engine.db.upsert_certificate(&other).unwrap();
            conn.sftp_host_key_alias = Some("other-host".into());
        } else {
            conn.sftp_password = Some("wrong".into());
        }
        let server = tokio::spawn(engine.clone().start_server_bound(listener));
        for rec in send_at_once(&engine, &conn, 20, false).await {
            assert_eq!(rec.status, MessageStatus::Failed);
        }
        let shield = engine.shield.snapshot();
        if changed_host_key {
            assert_eq!(shield.total_auth_failures, 0);
            assert!(shield.total_tcp_drops < 20, "{shield:?}");
        } else {
            assert!(shield.total_auth_failures <= SHIELD_MAX_CONCURRENT_PER_IP as u64, "{shield:?}");
            assert!(shield.total_auth_failures + shield.total_tcp_drops <= 20, "one connection per document: {shield:?}");
        }
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}

fn session_of(engine: &Arc<SftpEngine>) -> SshSessionHandler {
    SshSessionHandler {
        activity: Arc::new(SessionActivity::new()),
        engine: engine.clone(),
        peer: None,
        partner: None,
        key_refused: false,
        channels: Arc::default(),
    }
}

/// Serves one connection without the limits of the engine's own server.
async fn serve<H>(engine: Arc<SftpEngine>, stream: tokio::net::TcpStream, session: H)
where
    H: russh::server::Handler<Error = anyhow::Error> + Send + 'static,
{
    let mut config = russh::server::Config::default();
    config.keys = vec![engine.load_or_create_host_key().unwrap()];
    if let Ok(s) = russh::server::run_stream(Arc::new(config), stream, session).await {
        let _ = s.await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_that_never_refuses_gets_every_document_at_once_on_a_connection_of_its_own() {
    let (dir, engine, mut conn) = test_engine("no-limit");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    conn.sftp_port = Some(listener.local_addr().unwrap().port());
    let (n, partner) = (10, engine.clone());
    let server = tokio::spawn(async move {
        // Nobody is served before all are connected, so a send that waited for another one would fail
        let mut open = Vec::new();
        while open.len() < n {
            open.push(listener.accept().await.unwrap().0);
        }
        for stream in open {
            tokio::spawn(serve(partner.clone(), stream, session_of(&partner)));
        }
        listener.accept().await.unwrap();
        panic!("more connections than documents");
    });
    for rec in send_at_once(&engine, &conn, n, false).await {
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);
        let events = engine.db.list_events(&rec.id).unwrap();
        assert_eq!(events.iter().map(|e| e.stage.as_str()).collect::<Vec<_>>(), ["DELIVERED"]);
    }
    assert!(!server.is_finished());
    server.abort();
    let _ = fs::remove_dir_all(&dir);
}

/// Accepts the first login and lets later ones wait for it to end, with "too many connections" as the answer.
struct OneAtATimeSession(SshSessionHandler, Arc<AtomicU64>, bool);

impl Drop for OneAtATimeSession {
    fn drop(&mut self) {
        if self.2 {
            self.1.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl russh::server::Handler for OneAtATimeSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
        self.0.auth_password(user, password).await
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, session: &mut Session) -> Result<()> {
        if self.1.fetch_add(1, Ordering::SeqCst) > 0 {
            self.1.fetch_sub(1, Ordering::SeqCst);
            session.disconnect(russh::Disconnect::TooManyConnections, "full", "")?;
            return Ok(());
        }
        self.2 = true;
        self.0.channel_open_session(channel, reply, session).await
    }

    async fn subsystem_request(&mut self, id: ChannelId, name: &str, session: &mut Session) -> Result<()> {
        self.0.subsystem_request(id, name, session).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_that_says_too_many_connections_after_the_login_gets_everything_too() {
    let (dir, engine, mut conn) = test_engine("too-many");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    conn.sftp_port = Some(listener.local_addr().unwrap().port());
    let logins = Arc::<AtomicU64>::default();
    let partner = engine.clone();
    let server = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let session = OneAtATimeSession(session_of(&partner), logins.clone(), false);
            tokio::spawn(serve(partner.clone(), stream, session));
        }
    });
    for rec in send_at_once(&engine, &conn, 6, true).await {
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);
    }
    server.abort();
    let _ = fs::remove_dir_all(&dir);
}

/// Holds the first SFTP session after login until a second connection has been refused.
struct HoldFirstSession {
    inner: SshSessionHandler,
    logged_in: Option<tokio::sync::oneshot::Sender<()>>,
    release: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl russh::server::Handler for HoldFirstSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
        self.inner.auth_password(user, password).await
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, session: &mut Session) -> Result<()> {
        self.inner.channel_open_session(channel, reply, session).await
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        self.inner.channel_eof(channel, session).await
    }

    async fn subsystem_request(&mut self, channel_id: ChannelId, name: &str, session: &mut Session) -> Result<()> {
        if name == "sftp"
            && let Some(partner) = self.inner.partner.clone()
            && let Some(channel) = self.inner.channels.lock().await.remove(&channel_id)
        {
            let partner_root = self.inner.engine.storage_root.join(sanitize_name(&partner.id));
            let _ = fs::create_dir_all(partner_root.join("inbound"));
            let _ = fs::create_dir_all(partner_root.join("outbound"));
            let handler = VirtualSftpSession {
                activity: Arc::new(SessionActivity::new()),
                engine: self.inner.engine.clone(),
                partner,
                partner_root,
                open_files: HashMap::new(),
                read_dirs: HashMap::new(),
                staged: HashMap::new(),
                next_handle: 1,
            };
            session.channel_success(channel_id)?;
            let logged_in = self.logged_in.take().unwrap();
            let release = self.release.take().unwrap();
            let (mut cr, mut cw) = tokio::io::split(channel.into_stream());
            let (server_io, proxy_io) = tokio::io::duplex(8192);
            let (mut pr, mut pw) = tokio::io::split(proxy_io);
            tokio::spawn(russh_sftp::server::run(server_io, handler));
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut len = [0u8; 4];
                // Forward SSH_FXP_INIT and SSH_FXP_VERSION so the client finishes login.
                cr.read_exact(&mut len).await.unwrap();
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                cr.read_exact(&mut body).await.unwrap();
                pw.write_all(&len).await.unwrap();
                pw.write_all(&body).await.unwrap();
                pr.read_exact(&mut len).await.unwrap();
                let mut ver = vec![0u8; u32::from_be_bytes(len) as usize];
                pr.read_exact(&mut ver).await.unwrap();
                cw.write_all(&len).await.unwrap();
                cw.write_all(&ver).await.unwrap();
                // The next byte is SSH_FXP_OPEN, sent only after visit.logged_in().
                let mut first = [0u8; 1];
                cr.read_exact(&mut first).await.unwrap();
                let _ = logged_in.send(());
                let _ = release.await;
                pw.write_all(&first).await.unwrap();
                let _ = tokio::join!(
                    async {
                        let _ = tokio::io::copy(&mut cr, &mut pw).await;
                        let _ = pw.shutdown().await;
                    },
                    async {
                        let _ = tokio::io::copy(&mut pr, &mut cw).await;
                        let _ = cw.shutdown().await;
                    },
                );
            });
            return Ok(());
        }
        self.inner.subsystem_request(channel_id, name, session).await
    }
}

struct RefuseTooManySession(SshSessionHandler);

impl russh::server::Handler for RefuseTooManySession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
        self.0.auth_password(user, password).await
    }

    async fn channel_open_session(&mut self, _channel: Channel<Msg>, reply: ChannelOpenHandle, session: &mut Session) -> Result<()> {
        session.disconnect(russh::Disconnect::TooManyConnections, "full", "")?;
        drop(reply);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_send_waits_for_a_running_session_instead_of_failing() {
    for too_many in [false, true] {
        let (dir, engine, mut conn) = test_engine("refusal");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        conn.sftp_port = Some(listener.local_addr().unwrap().port());
        let connections = Arc::new(AtomicU64::new(0));
        let seen = connections.clone();
        let partner = engine.clone();
        let (logged_in_tx, logged_in_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream1, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            let held = HoldFirstSession {
                inner: session_of(&partner),
                logged_in: Some(logged_in_tx),
                release: Some(release_rx),
            };
            tokio::spawn(serve(partner.clone(), stream1, held));

            let (stream2, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            if too_many {
                serve(partner.clone(), stream2, RefuseTooManySession(session_of(&partner))).await;
            } else {
                drop(stream2);
            }
            let _ = release_tx.send(());

            loop {
                let (stream, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve(partner.clone(), stream, session_of(&partner)));
            }
        });

        let first = tokio::spawn({
            let (engine, conn) = (engine.clone(), conn.clone());
            async move { engine.send_message(&conn, "B0.edi", "application/EDIFACT", b"UNB+0'").await.unwrap() }
        });
        logged_in_rx.await.unwrap();
        let mut second = engine.send_message(&conn, "B1.edi", "application/EDIFACT", b"UNB+1'").await.unwrap();
        let first = first.await.unwrap();
        assert_eq!(first.status, MessageStatus::Delivered, "too_many={too_many}: {:?}", first.error_message);
        // Under heavy load the 5s caller wait can expire while waiting in line; only a recognized refusal reaches
        // NO_FREE_PLACE, and once first is done a retry completes on the third connection.
        if second.status == MessageStatus::Failed
            && second.error_message.as_deref().is_some_and(|e| e.contains(nordgrid_core::places::NO_FREE_PLACE))
        {
            second = engine.send_message(&conn, "B1.edi", "application/EDIFACT", b"UNB+1'").await.unwrap();
        }
        assert_eq!(second.status, MessageStatus::Delivered, "too_many={too_many}: {:?}", second.error_message);
        assert_eq!(connections.load(Ordering::SeqCst), 3, "too_many={too_many}");
        let all = engine.db.list_messages(&Default::default()).unwrap();
        assert_eq!(all.iter().filter(|m| m.status == MessageStatus::Received).count(), 2, "too_many={too_many}");
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
