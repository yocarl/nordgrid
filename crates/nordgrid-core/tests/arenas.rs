//! A program of its own, because glibc reads the limit once and the test harness starts threads first.

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn main() {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    nordgrid_core::offload::limit_arenas();
    // All alive at the same time, as when many documents are worked on.
    let here = std::sync::Barrier::new(cpus * 8 + 9);
    let arenas = std::thread::scope(|s| {
        for _ in 0..cpus * 8 + 8 {
            s.spawn(|| {
                let used = std::hint::black_box(vec![1u8; 5000]);
                here.wait();
                here.wait();
                drop(used);
            });
        }
        here.wait();
        let n = arenas();
        here.wait();
        n
    });
    assert!(arenas <= cpus, "{arenas} arenas on {cpus} CPUs");
    println!("{arenas} arenas on {cpus} CPUs");
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn arenas() -> usize {
    let (mut text, mut len) = (std::ptr::null_mut(), 0);
    // SAFETY: the stream is closed before its text is read, and the text is freed once.
    unsafe {
        let f = libc::open_memstream(&mut text, &mut len);
        assert!(!f.is_null() && libc::malloc_info(0, f) == 0);
        libc::fclose(f);
        let n = std::ffi::CStr::from_ptr(text).to_string_lossy().matches("<heap nr=").count();
        libc::free(text.cast());
        n
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn main() {}
