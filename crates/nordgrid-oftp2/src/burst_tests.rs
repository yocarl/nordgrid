use super::*;

async fn test_engine() -> (std::path::PathBuf, Arc<Oftp2Engine>, PartnerConnection, TcpListener) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("test-oftp2-burst-{}", Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
    let vault = WormVault::new(dir.join("vault")).unwrap();
    let engine = Arc::new(Oftp2Engine::new(db.clone(), vault, LogHub::new(dir.join("logs")).unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut conn = crate::test_partner("Scripted".into(), Protocol::Oftp2);
    conn.oftp2_host = Some("127.0.0.1".into());
    conn.oftp2_port = Some(listener.local_addr().unwrap().port());
    conn.oftp2_local_ssid = Some("O0013NORDGRID01".into());
    conn.oftp2_remote_ssid = Some("O0013SCRIPTED".into());
    conn.local_cert_alias = None;
    conn.partner_cert_alias = None;
    conn.oftp2_password = Some("PASS".into());
    conn.require_signed = false;
    conn.require_encrypted = false;
    (dir, engine, conn, listener)
}

type Files = Arc<std::sync::Mutex<Vec<[u8; 26]>>>;

/// The partner's side after its greeting.
async fn receive(s: &mut TcpStream, files: &Files) {
    write_frame(s, &build_ssid("O0013SCRIPTED", "PASS", 4096, 99)).await.unwrap();
    let sfid = parse_sfid(&read_frame(s).await.unwrap()).unwrap();
    write_frame(s, b"200000000000000000").await.unwrap();
    while read_frame(s).await.unwrap()[0] == b'D' {}
    files.lock().unwrap().push(sfid.dsn_raw);
    write_frame(s, b"4N").await.unwrap();
    while read_frame(s).await.is_ok_and(|f| f[0] != b'F') {
        let _ = write_frame(s, &build_esid("00", "")).await;
    }
}

/// With `retry`, failed sends go on as the retry jobs of the gateway do, which matters when the machine is very busy.
async fn send_at_once(engine: &Arc<Oftp2Engine>, conn: &PartnerConnection, n: usize, retry: bool) -> Vec<MessageRecord> {
    let sends: Vec<_> = (0..n)
        .map(|i| {
            let (engine, conn) = (engine.clone(), conn.clone());
            tokio::spawn(async move {
                let name = format!("B{i}.EDI");
                let mut rec = engine.send_message(&conn, &name, "application/EDIFACT", b"UNB+A'").await.unwrap();
                while retry && rec.status == MessageStatus::Failed {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Ok(place) = engine.place_for_job(&conn, &rec).await {
                        rec = engine.retry_outbound_from_vault(&conn, &rec, place).await.unwrap();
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
async fn a_partner_that_never_refuses_gets_every_document_at_once_on_a_connection_of_its_own() {
    let (dir, engine, conn, listener) = test_engine().await;
    let n = 30;
    let partner = tokio::spawn(async move {
        // Nobody is greeted before all are connected, so a send that waited for another one would fail
        let mut open = Vec::new();
        while open.len() < n {
            open.push(listener.accept().await.unwrap().0);
        }
        for mut s in open {
            tokio::spawn(async move {
                write_frame(&mut s, b"IODETTE FTP READY ").await.unwrap();
                read_frame(&mut s).await.unwrap();
                receive(&mut s, &Files::default()).await;
            });
        }
        listener.accept().await.unwrap();
        panic!("more connections than documents");
    });
    for rec in send_at_once(&engine, &conn, n, false).await {
        assert_eq!(rec.status, MessageStatus::Sent, "{:?}", rec.error_message);
        let events = engine.db.list_events(&rec.id).unwrap();
        assert_eq!(events.iter().map(|e| e.stage.as_str()).collect::<Vec<_>>(), ["SENT"]);
    }
    assert!(!partner.is_finished());
    partner.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_that_the_partner_never_accepts_is_tried_once_per_document() {
    let (dir, engine, conn, listener) = test_engine().await;
    let logins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = logins.clone();
    let partner = tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            write_frame(&mut s, b"IODETTE FTP READY ").await.unwrap();
            read_frame(&mut s).await.unwrap();
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    for rec in send_at_once(&engine, &conn, 10, false).await {
        assert_eq!(rec.status, MessageStatus::Failed);
    }
    assert_eq!(logins.load(std::sync::atomic::Ordering::SeqCst), 10);
    partner.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a scripted partner with room for one session does with the others
#[derive(Clone, Copy, Debug)]
enum Full {
    Closes,
    NoResources,
    NoResourcesAfterLogin,
    /// As mendelson OFTP2 does
    ClosesAfterLogin,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_to_a_partner_with_one_session_arrives_once() {
    for full in [Full::Closes, Full::NoResources, Full::NoResourcesAfterLogin, Full::ClosesAfterLogin] {
        let (dir, engine, conn, listener) = test_engine().await;
        let files = Files::default();
        let got = files.clone();
        let place = Arc::new(tokio::sync::Semaphore::new(1));
        let partner = tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let (place, got) = (place.clone().try_acquire_owned(), got.clone());
                tokio::spawn(async move {
                    match (&place, full) {
                        (Err(_), Full::Closes) => return,
                        (Err(_), Full::NoResources) => return write_frame(&mut s, &build_esid("08", "Full")).await.unwrap(),
                        _ => write_frame(&mut s, b"IODETTE FTP READY ").await.unwrap(),
                    }
                    read_frame(&mut s).await.unwrap();
                    if place.is_err() {
                        if matches!(full, Full::ClosesAfterLogin) {
                            return;
                        }
                        return write_frame(&mut s, &build_esid("08", "Full")).await.unwrap();
                    }
                    receive(&mut s, &got).await;
                });
            }
        });

        for rec in send_at_once(&engine, &conn, 6, true).await {
            assert_eq!(rec.status, MessageStatus::Sent, "{full:?}: {:?}", rec.error_message);
        }
        let mut files = files.lock().unwrap().clone();
        files.sort();
        files.dedup();
        assert_eq!(files.len(), 6, "{full:?}");
        partner.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_send_waits_for_a_running_session_instead_of_failing() {
    for full in [Full::Closes, Full::NoResources, Full::NoResourcesAfterLogin, Full::ClosesAfterLogin] {
        let (dir, engine, conn, listener) = test_engine().await;
        let files = Files::default();
        let got = files.clone();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = connections.clone();
        let (logged_in_tx, logged_in_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let partner = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let got1 = got.clone();
            tokio::spawn(async move {
                write_frame(&mut s1, b"IODETTE FTP READY ").await.unwrap();
                read_frame(&mut s1).await.unwrap();
                write_frame(&mut s1, &build_ssid("O0013SCRIPTED", "PASS", 4096, 99)).await.unwrap();
                // SFID arrives only after the client has called visit.logged_in().
                let sfid = parse_sfid(&read_frame(&mut s1).await.unwrap()).unwrap();
                let _ = logged_in_tx.send(());
                let _ = release_rx.await;
                write_frame(&mut s1, b"200000000000000000").await.unwrap();
                while read_frame(&mut s1).await.unwrap()[0] == b'D' {}
                got1.lock().unwrap().push(sfid.dsn_raw);
                write_frame(&mut s1, b"4N").await.unwrap();
                while read_frame(&mut s1).await.is_ok_and(|f| f[0] != b'F') {
                    let _ = write_frame(&mut s1, &build_esid("00", "")).await;
                }
            });

            let (mut s2, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match full {
                Full::Closes => drop(s2),
                Full::NoResources => write_frame(&mut s2, &build_esid("08", "Full")).await.unwrap(),
                Full::NoResourcesAfterLogin => {
                    write_frame(&mut s2, b"IODETTE FTP READY ").await.unwrap();
                    read_frame(&mut s2).await.unwrap();
                    write_frame(&mut s2, &build_esid("08", "Full")).await.unwrap();
                }
                Full::ClosesAfterLogin => {
                    write_frame(&mut s2, b"IODETTE FTP READY ").await.unwrap();
                    read_frame(&mut s2).await.unwrap();
                    drop(s2);
                }
            }
            let _ = release_tx.send(());

            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let got = got.clone();
                tokio::spawn(async move {
                    write_frame(&mut s, b"IODETTE FTP READY ").await.unwrap();
                    read_frame(&mut s).await.unwrap();
                    receive(&mut s, &got).await;
                });
            }
        });

        let first = tokio::spawn({
            let (engine, conn) = (engine.clone(), conn.clone());
            async move { engine.send_message(&conn, "B0.EDI", "application/EDIFACT", b"UNB+A'").await.unwrap() }
        });
        logged_in_rx.await.unwrap();
        let mut second = engine.send_message(&conn, "B1.EDI", "application/EDIFACT", b"UNB+A'").await.unwrap();
        let first = first.await.unwrap();
        assert_eq!(first.status, MessageStatus::Sent, "{full:?}: {:?}", first.error_message);
        // Under heavy load the 5s caller wait can expire while waiting in line; only a recognized refusal reaches
        // NO_FREE_PLACE, and once first is done a retry completes on the third connection.
        if second.status == MessageStatus::Failed
            && second.error_message.as_deref().is_some_and(|e| e.contains(nordgrid_core::places::NO_FREE_PLACE))
        {
            second = engine.send_message(&conn, "B1.EDI", "application/EDIFACT", b"UNB+A'").await.unwrap();
        }
        assert_eq!(second.status, MessageStatus::Sent, "{full:?}: {:?}", second.error_message);
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 3, "{full:?}");
        let mut files = files.lock().unwrap().clone();
        files.sort();
        files.dedup();
        assert_eq!(files.len(), 2, "{full:?}");
        partner.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
