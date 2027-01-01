//! Keeps blocking work (SQLite, crypto, parsing, files) from holding up everyone else.
//!
//! A tokio worker that is busy with one request does not watch the network for the others, even when other
//! workers are idle. These hand the worker's duties to another thread first, and only while there is work to do:
//! a task that waits for a partner holds no thread. Nothing changes in the order of the work or in when a task
//! is cancelled.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::OnceLock;
use std::task::ready;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Tasks that work at the same time. Tokio has 512 threads for this, and when they run out nobody watches the
/// network. The others wait their turn without a thread.
const MAX_BUSY: usize = 128;
static BUSY: Semaphore = Semaphore::const_new(MAX_BUSY);
thread_local!(static HAS_PLACE: Cell<bool> = const { Cell::new(false) });

/// One of the MAX_BUSY places, for as long as this thread works.
struct Place(#[allow(dead_code)] SemaphorePermit<'static>);

impl Place {
    fn new(permit: SemaphorePermit<'static>) -> Self {
        HAS_PLACE.set(true);
        Self(permit)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        HAS_PLACE.set(false);
    }
}

/// Documents above this size take turns, since signing and encrypting one needs up to 17 times its size in memory.
/// For smaller ones, turns cost speed and save little.
const LARGE_DOCUMENT: usize = 1024 * 1024;

/// Runs `f` without holding up other tasks.
fn blocking<T>(f: impl FnOnce() -> T) -> T {
    // A runtime with a single thread, as in some tests, has no other thread to hand over to.
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => tokio::task::block_in_place(f),
        _ => f(),
    }
}

/// Runs a future that blocks between its awaits without holding up other tasks. Inside another one it uses the
/// place that one has: if it waited for a second, all places could end up with work that waits for one.
pub async fn off_workers<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut turn = None;
    poll_fn(|cx| {
        if HAS_PLACE.get() {
            return fut.as_mut().poll(cx);
        }
        let _place = Place::new(match BUSY.try_acquire() {
            Ok(p) if turn.is_none() => p,
            _ => {
                let p = ready!(turn.get_or_insert_with(|| Box::pin(BUSY.acquire())).as_mut().poll(cx));
                turn = None;
                p.expect("never closed")
            }
        });
        blocking(|| fut.as_mut().poll(cx))
    })
    .await
}

/// Waits for a turn to work on a large document: as many at once as the runtime has workers. Keep what it returns
/// while working on the document, and never while waiting for a partner.
pub async fn large_document(bytes: usize) -> Option<SemaphorePermit<'static>> {
    static LARGE: OnceLock<Semaphore> = OnceLock::new();
    if bytes <= LARGE_DOCUMENT {
        return None;
    }
    let turns = LARGE.get_or_init(|| Semaphore::new(Handle::current().metrics().num_workers()));
    Some(turns.acquire().await.expect("never closed"))
}

/// Keeps the memory that glibc holds on to as low as when only the workers did the work. Call it before anything
/// starts a thread, because glibc reads the limit only once.
///
/// glibc gives threads their own pool ("arena") to allocate from, up to 8 for each CPU, and a pool keeps much of
/// what is freed in it. Receiving or sending one message of 10 MB takes over 100 MB, and here the next one is handled
/// on another thread: without a limit, twice as much memory stays in use. `MALLOC_ARENA_MAX` still works as usual.
pub fn limit_arenas() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        // SAFETY: only sets a number, before other threads exist.
        unsafe { libc::mallopt(libc::M_ARENA_MAX, cpus as libc::c_int) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use tokio::sync::Notify;

    /// Serializes tests that saturate the process-global `BUSY` semaphore.
    static BUSY_TEST: Mutex<()> = Mutex::new(());

    #[test]
    fn a_blocked_task_does_not_hold_up_the_only_worker() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        rt.block_on(async {
            let slow = tokio::spawn(off_workers(async {
                tokio::time::sleep(Duration::from_millis(1)).await;
                std::thread::sleep(Duration::from_millis(600));
                "slow"
            }));
            tokio::time::sleep(Duration::from_millis(50)).await;
            let begun = Instant::now();
            let quick = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(1)).await;
                "quick"
            });
            assert_eq!(quick.await.unwrap(), "quick");
            assert!(begun.elapsed() < Duration::from_millis(300), "waited {:?}", begun.elapsed());
            assert!(!slow.is_finished());
            assert_eq!(slow.await.unwrap(), "slow");
        });
    }

    #[test]
    fn waiting_tasks_hold_no_threads() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).max_blocking_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let partner_answers = std::sync::Arc::new(Notify::new());
            let waiting: Vec<_> = (0..200)
                .map(|_| {
                    let n = partner_answers.clone();
                    tokio::spawn(off_workers(async move { n.notified().await }))
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let work = tokio::spawn(off_workers(async { blocking(|| 1) + 1 }));
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), work).await.unwrap().unwrap(), 2);
            partner_answers.notify_waiters();
            for w in waiting {
                w.await.unwrap();
            }
        });
    }

    #[test]
    fn more_work_than_threads_waits_its_turn() {
        let _alone = BUSY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        static NOW: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        rt.block_on(async {
            let work: Vec<_> = (0..MAX_BUSY * 3)
                .map(|_| {
                    tokio::spawn(off_workers(async {
                        for _ in 0..2 {
                            MOST.fetch_max(NOW.fetch_add(1, SeqCst) + 1, SeqCst);
                            std::thread::sleep(Duration::from_millis(20));
                            NOW.fetch_sub(1, SeqCst);
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }))
                })
                .collect();
            for w in work {
                tokio::time::timeout(Duration::from_secs(20), w).await.unwrap().unwrap();
            }
        });
        assert!(MOST.load(SeqCst) <= MAX_BUSY, "{MOST:?} at once");
    }

    #[test]
    fn large_documents_take_turns() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let first = large_document(LARGE_DOCUMENT + 1).await;
            let _second = large_document(LARGE_DOCUMENT + 1).await;
            assert!(first.is_some());
            assert!(large_document(LARGE_DOCUMENT).await.is_none(), "small ones never wait");
            let mut third = std::pin::pin!(large_document(LARGE_DOCUMENT + 1));
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut third).await.is_err());
            drop(first);
            drop(tokio::time::timeout(Duration::from_secs(5), third).await.unwrap());

            // A panic gives the turn back, and so does a task that is stopped while it waits for one.
            let panics = tokio::spawn(async {
                let _turn = large_document(LARGE_DOCUMENT + 1).await;
                panic!("on purpose");
            });
            assert!(panics.await.unwrap_err().is_panic());
            let first = large_document(LARGE_DOCUMENT + 1).await;
            let waits = tokio::spawn(large_document(LARGE_DOCUMENT + 1));
            tokio::time::sleep(Duration::from_millis(50)).await;
            waits.abort();
            drop(first);
            for _ in 0..2 {
                assert!(tokio::time::timeout(Duration::from_secs(5), large_document(LARGE_DOCUMENT + 1)).await.is_ok(), "a turn is lost");
            }
        });
    }

    #[test]
    fn stopped_and_panicking_work_gives_its_place_back() {
        let _alone = BUSY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            // Three times as many as there are places, so that most of them are stopped while they wait for one.
            let work: Vec<_> = (0..MAX_BUSY * 3)
                .map(|i| {
                    tokio::spawn(off_workers(async move {
                        std::thread::sleep(Duration::from_millis(5));
                        assert!(i % 3 != 0, "on purpose");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        std::thread::sleep(Duration::from_millis(5));
                    }))
                })
                .collect();
            tokio::time::sleep(Duration::from_millis(12)).await;
            for (i, w) in work.iter().enumerate() {
                if i % 3 == 1 {
                    w.abort();
                }
            }
            let ends = futures_join(work).await;
            assert!(ends.iter().any(|e| e.as_ref().is_err_and(|e| e.is_panic())));
            assert!(ends.iter().any(|e| e.as_ref().is_err_and(|e| e.is_cancelled())));

            // Each works until all of them have a place at the same time.
            static WORKING: AtomicUsize = AtomicUsize::new(0);
            let full: Vec<_> = (0..MAX_BUSY)
                .map(|_| {
                    tokio::spawn(off_workers(async {
                        WORKING.fetch_add(1, SeqCst);
                        let begun = Instant::now();
                        while WORKING.load(SeqCst) < MAX_BUSY && begun.elapsed() < Duration::from_secs(5) {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        WORKING.load(SeqCst)
                    }))
                })
                .collect();
            let full = tokio::time::timeout(Duration::from_secs(20), futures_join(full)).await;
            assert!(full.is_ok_and(|all| all.into_iter().all(|n| n.unwrap() == MAX_BUSY)), "a place is lost");
        });
    }

    #[test]
    fn work_inside_other_work_needs_no_second_place() {
        let _alone = BUSY_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let work = rt.block_on(async {
            let work: Vec<_> = (0..MAX_BUSY * 3)
                .map(|_| {
                    tokio::spawn(off_workers(async {
                        for _ in 0..5 {
                            off_workers(async {
                                std::thread::sleep(Duration::from_millis(1));
                                tokio::task::yield_now().await;
                            })
                            .await;
                        }
                    }))
                })
                .collect();
            tokio::time::timeout(Duration::from_secs(10), futures_join(work)).await
        });
        rt.shutdown_background();
        assert!(work.expect("they wait for each other").iter().all(|w| w.is_ok()));
    }

    async fn futures_join<T>(tasks: Vec<tokio::task::JoinHandle<T>>) -> Vec<Result<T, tokio::task::JoinError>> {
        let mut ends = Vec::new();
        for t in tasks {
            ends.push(t.await);
        }
        ends
    }

    #[tokio::test]
    async fn works_on_a_runtime_with_one_thread() {
        assert_eq!(off_workers(async { blocking(|| 1) + 1 }).await, 2);
    }
}
