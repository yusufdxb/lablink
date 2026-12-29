//! Activity counters and process resource usage, so the low-idle-cost
//! requirement can be measured rather than asserted.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// Monotonic activity counters.
        #[derive(Debug, Default)]
        pub struct Metrics { $(pub $name: AtomicU64,)* }
        impl Metrics {
            pub fn to_map(&self) -> BTreeMap<String, u64> {
                let mut m = BTreeMap::new();
                $(m.insert(stringify!($name).to_string(), self.$name.load(Ordering::Relaxed));)*
                m
            }
        }
    };
}

counters!(
    device_checks,
    via_checks,
    tcp_probes,
    icmp_probes,
    keyscans,
    key_proofs,
    known_hosts_lookups,
    auth_checks,
    resolves,
    discoveries,
    scan_hosts_probed,
    netlink_events,
    netlink_overruns,
    mdns_sightings,
    ipc_requests,
    ipc_rejected,
    persist_writes,
    history_events,
);

pub fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

pub fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

/// Process statistics, from /proc/self on Linux and `proc_pidinfo` and
/// `getrusage` on macOS. A field is `None` where it is not available.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProcStats {
    pub rss_kib: Option<u64>,
    pub threads: Option<u64>,
    pub open_fds: Option<u64>,
    pub cpu_user_ms: Option<u64>,
    pub cpu_system_ms: Option<u64>,
}

/// glibc heap numbers (bytes): (in_use, arena, free). None off linux-gnu,
/// and on glibc older than 2.33, which has no `mallinfo2`. The symbol is
/// looked up at run time so that the binary itself runs on glibc 2.31
/// (Ubuntu 20.04); linking it directly would raise the minimum glibc.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn heap_stats() -> Option<(u64, u64, u64)> {
    type Mallinfo2 = unsafe extern "C" fn() -> libc::mallinfo2;
    // SAFETY: dlsym with RTLD_DEFAULT and a NUL-terminated name only reads.
    let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"mallinfo2".as_ptr()) };
    if sym.is_null() {
        return None;
    }
    // SAFETY: glibc's mallinfo2 has exactly this signature, takes no
    // arguments and returns a plain struct.
    let m = unsafe { std::mem::transmute::<*mut libc::c_void, Mallinfo2>(sym)() };
    Some((
        (m.uordblks + m.hblkhd) as u64,
        m.arena as u64,
        m.fordblks as u64,
    ))
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn heap_stats() -> Option<(u64, u64, u64)> {
    None
}

#[cfg(target_os = "macos")]
pub fn proc_stats() -> ProcStats {
    let mut s = ProcStats::default();
    // SAFETY: both are plain data, for which all-zero is a valid value.
    let (mut task, mut usage): (libc::proc_taskinfo, libc::rusage) = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `task` is valid for `size` bytes and only this process is asked.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&mut task as *mut libc::proc_taskinfo).cast(),
            size,
        )
    };
    if n == size {
        s.rss_kib = Some(task.pti_resident_size / 1024);
        s.threads = u64::try_from(task.pti_threadnum).ok();
    }
    s.open_fds = std::fs::read_dir("/dev/fd").ok().map(|d| d.count() as u64);
    // SAFETY: `usage` is a valid out pointer.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
        let ms = |t: libc::timeval| (t.tv_sec as u64) * 1000 + (t.tv_usec as u64) / 1000;
        s.cpu_user_ms = Some(ms(usage.ru_utime));
        s.cpu_system_ms = Some(ms(usage.ru_stime));
    }
    s
}

#[cfg(not(target_os = "macos"))]
pub fn proc_stats() -> ProcStats {
    let mut s = ProcStats::default();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let val = || {
                line.split_whitespace()
                    .nth(1)
                    .and_then(|v| v.parse::<u64>().ok())
            };
            if line.starts_with("VmRSS:") {
                s.rss_kib = val();
            } else if line.starts_with("Threads:") {
                s.threads = val();
            }
        }
    }
    s.open_fds = std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|d| d.count() as u64);
    if let Ok(stat) = std::fs::read_to_string("/proc/self/stat") {
        // Fields after the parenthesised comm: utime is field 14, stime 15 (1-based).
        if let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) {
            let f: Vec<&str> = rest.split_whitespace().collect();
            // SAFETY: sysconf has no preconditions.
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
            let ticks = |i: usize| {
                f.get(i)
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|t| t * 1000 / hz)
            };
            s.cpu_user_ms = ticks(11);
            s.cpu_system_ms = ticks(12);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn proc_stats_readable() {
        let s = super::proc_stats();
        if !cfg!(any(target_os = "linux", target_os = "macos")) {
            // Issue #71: no /proc. Unavailable, never a made-up zero.
            assert_eq!(s, super::ProcStats::default());
            assert!(super::heap_stats().is_none());
            return;
        }
        assert!(s.rss_kib.unwrap() > 0);
        assert!(s.threads.unwrap() >= 1);
        assert!(s.open_fds.unwrap() >= 3);
        assert!(s.cpu_user_ms.is_some());
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        if glibc_minor() >= 33 {
            assert!(super::heap_stats().unwrap().1 > 0);
        } else {
            // mallinfo2 arrived in glibc 2.33 (Ubuntu 20.04 has 2.31).
            assert!(super::heap_stats().is_none());
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn glibc_minor() -> u32 {
        // SAFETY: returns a pointer to a static NUL-terminated string.
        let v = unsafe { std::ffi::CStr::from_ptr(libc::gnu_get_libc_version()) };
        let v = v.to_str().unwrap();
        v.split('.').nth(1).unwrap().parse().unwrap()
    }
}
