use crate::warp::registrar::{RegisterError, Registrar};
use crate::warp::tunnel::{start_exit, StartedExit};
use crate::warp::{egress_block, parse_warp_address, prefix_48, Registration, Stack};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;
use tracing::{info, warn};

const EGRESS_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const PREFIX48_COOLDOWN: Duration = Duration::from_secs(10 * 60);
const PREFIX48_429_THRESHOLD: u32 = 4;
const DRAIN_HARD_CAP: Duration = Duration::from_secs(120);
const UDP_FAIL_COOLDOWN: Duration = Duration::from_secs(10 * 60);
const UDP_DUP_COOLDOWN: Duration = Duration::from_secs(3 * 60);
const UDP_429_COOLDOWN: Duration = Duration::from_secs(3 * 60);
const REFILL_DUP_BACKOFF_THRESHOLD: usize = 12;
const REFILL_BACKOFF_BASE: Duration = Duration::from_secs(30);
const REFILL_BACKOFF_MAX: Duration = Duration::from_secs(120);

/// RAII lease for one in-flight HTTP/SSE request against a WARP exit.
/// Guarantees `active_reqs` decrements even on early client disconnect or panic.
pub struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// RAII lease for one UDP proxy endpoint so concurrent refill workers never
/// fight over the same relay node, and entries release cleanly on drop/panic.
struct UdpLease {
    addr: String,
    state: Arc<Mutex<UdpProxyState>>,
}

impl UdpLease {
    fn addr(&self) -> &str {
        &self.addr
    }

    fn cool(&self, dur: Duration) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let until = Instant::now() + dur;
        st.cooling
            .entry(self.addr.clone())
            .and_modify(|prev| {
                if until > *prev {
                    *prev = until;
                }
            })
            .or_insert(until);
    }
}

impl Drop for UdpLease {
    fn drop(&mut self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).in_use.remove(&self.addr);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub stack: String,
    pub size: usize,
    pub preload: usize,
    pub max_refill_workers: usize,
    pub active: usize,
    pub cooling: usize,
    pub udp_proxies_loaded: usize,
    pub duplicates_discarded: u64,
    pub register_errors: u64,
    pub transport_mode: &'static str,
    pub egress: Vec<String>,
}

struct ExitEntry {
    reg: Registration,
    block: String,
    egress_block: Option<String>,
    proxy_url: Option<String>,
    in_flight: Arc<AtomicUsize>,
    _udp_lease: Option<UdpLease>,
    started: Option<StartedExit>,
}

struct DrainingExit {
    until: Instant,
    in_flight: Arc<AtomicUsize>,
    _udp_lease: Option<UdpLease>,
    exit: StartedExit,
}

struct PoolInner {
    active: Vec<ExitEntry>,
    draining: Vec<DrainingExit>,
    reserved: HashSet<String>,
    cooling: HashMap<String, Instant>,
    prefix48_streaks: HashMap<String, u32>,
    next_idx: usize,
    refilling: usize,
    refill_failures: usize,
    refill_paused_until: Option<Instant>,
    wakeup_scheduled: bool,
    duplicates_discarded: u64,
    register_errors: u64,
    closed: bool,
}

pub struct WarpPool {
    size: usize,
    preload: usize,
    max_refill_workers: usize,
    stack: Stack,
    registrar: Arc<Registrar>,
    udp_proxy_file: Option<PathBuf>,
    cache_file: Option<PathBuf>,
    udp_state: Arc<Mutex<UdpProxyState>>,
    cached_regs: Mutex<VecDeque<Registration>>,
    inner: Mutex<PoolInner>,
    notify: Notify,
}

#[derive(Default)]
struct UdpProxyState {
    loaded: bool,
    mtime: Option<SystemTime>,
    list: Vec<String>,
    in_use: HashSet<String>,
    cooling: HashMap<String, Instant>,
    idx: usize,
}

fn load_registration_cache(path: &std::path::Path, max_entries: usize) -> VecDeque<Registration> {
    let Ok(bytes) = fs::read(path) else {
        return VecDeque::new();
    };
    let Ok(mut regs) = serde_json::from_slice::<Vec<Registration>>(&bytes) else {
        return VecDeque::new();
    };
    regs.truncate(max_entries);
    regs.into_iter().collect()
}

fn save_registration_cache(path: &std::path::Path, regs: &[Registration]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let tmp = path.with_extension("tmp");
    let data = serde_json::to_vec(regs)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, &data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl WarpPool {
    pub fn new(
        size: usize,
        preload_cap: usize,
        max_refill_workers: usize,
        stack: Stack,
        proxy_file: &str,
        udp_proxy_file: &str,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_cache(size, preload_cap, max_refill_workers, stack, proxy_file, udp_proxy_file, "")
    }

    pub fn new_with_cache(
        size: usize,
        preload_cap: usize,
        max_refill_workers: usize,
        stack: Stack,
        proxy_file: &str,
        udp_proxy_file: &str,
        cache_file: &str,
    ) -> Result<Arc<Self>, String> {
        let size = size.max(1).min(512);
        let preload = size.min(preload_cap.max(1)).max(1);
        let max_refill_workers = max_refill_workers.max(1).min(32);
        let registrar = Arc::new(Registrar::new(proxy_file)?);
        let udp_pf = {
            let t = udp_proxy_file.trim();
            if t.is_empty() {
                None
            } else {
                Some(PathBuf::from(t))
            }
        };
        let cache_pf = {
            let t = cache_file.trim();
            if t.is_empty() {
                None
            } else {
                Some(PathBuf::from(t))
            }
        };
        let cached_regs = cache_pf
            .as_deref()
            .map(|p| load_registration_cache(p, size))
            .unwrap_or_default();
        if !cached_regs.is_empty() {
            info!(count = cached_regs.len(), "loaded cached WARP registrations from disk");
        }

        let pool = Arc::new(Self {
            size,
            preload,
            max_refill_workers,
            stack,
            registrar,
            udp_proxy_file: udp_pf,
            cache_file: cache_pf,
            udp_state: Arc::new(Mutex::new(UdpProxyState::default())),
            cached_regs: Mutex::new(cached_regs),
            inner: Mutex::new(PoolInner {
                active: Vec::new(),
                draining: Vec::new(),
                reserved: HashSet::new(),
                cooling: HashMap::new(),
                prefix48_streaks: HashMap::new(),
                next_idx: 0,
                refilling: 0,
                refill_failures: 0,
                refill_paused_until: None,
                wakeup_scheduled: false,
                duplicates_discarded: 0,
                register_errors: 0,
                closed: false,
            }),
            notify: Notify::new(),
        });
        let _ = pool.load_udp_proxies();
        pool.spawn_watchdog();
        Ok(pool)
    }

    fn spawn_watchdog(self: &Arc<Self>) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let (closed, pruned, need_refill) = {
                    let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if inner.closed {
                        (true, 0, false)
                    } else {
                        Self::prune_cooling_locked(&mut inner);
                        Self::prune_draining_locked(&mut inner);
                        let pruned = Self::prune_dead_locked(&mut inner);
                        let need = inner.active.len() + inner.refilling < pool.preload;
                        (false, pruned, need)
                    }
                };
                if closed {
                    break;
                }
                if pruned > 0 {
                    warn!(pruned, "pruned dead WARP tunnel exits; refilling");
                }
                if need_refill {
                    pool.spawn_refill();
                }
            }
        });
    }

    pub fn load_udp_proxies(&self) -> Vec<String> {
        let Some(ref path) = self.udp_proxy_file else {
            return Vec::new();
        };
        let Ok(meta) = fs::metadata(path) else {
            return Vec::new();
        };
        let mtime = meta.modified().ok();
        let mut st = self.udp_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.loaded && st.mtime == mtime {
            return st.list.clone();
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return Vec::new();
        };
        let list: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                l.strip_prefix("socks5://")
                    .or_else(|| l.strip_prefix("socks://"))
                    .unwrap_or(l)
                    .trim_end_matches('/')
                    .to_string()
            })
            .filter(|l| !l.is_empty())
            .collect();
        st.loaded = true;
        st.mtime = mtime;
        st.list = list.clone();
        if !st.list.is_empty() {
            st.idx %= st.list.len();
        } else {
            st.idx = 0;
        }
        list
    }

    fn acquire_udp_proxy(&self) -> Result<Option<UdpLease>, Duration> {
        if self.udp_proxy_file.is_none() {
            return Ok(None);
        }
        let _ = self.load_udp_proxies();
        let mut st = self.udp_state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        st.cooling.retain(|_, until| *until > now);
        let len = st.list.len();
        if len == 0 {
            return Ok(None);
        }
        let start = st.idx % len;
        for offset in 0..len {
            let i = (start + offset) % len;
            let candidate = &st.list[i];
            if !st.in_use.contains(candidate) && !st.cooling.contains_key(candidate) {
                let addr = candidate.clone();
                st.in_use.insert(addr.clone());
                st.idx = (i + 1) % len;
                return Ok(Some(UdpLease {
                    addr,
                    state: Arc::clone(&self.udp_state),
                }));
            }
        }
        let wait = st
            .cooling
            .values()
            .filter_map(|until| until.checked_duration_since(now))
            .min()
            .unwrap_or(Duration::from_secs(15))
            .clamp(Duration::from_secs(5), Duration::from_secs(30));
        Err(wait)
    }

    /// Starts bounded background refill workers up to `preload` (never unbounded).
    /// Also schedules a single wakeup timer if refill is currently paused by backoff.
    pub fn spawn_refill(self: &Arc<Self>) {
        let (spawn_count, pause_wait) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_cooling_locked(&mut inner);
            Self::prune_dead_locked(&mut inner);
            if inner.closed {
                return;
            }
            if let Some(until) = inner.refill_paused_until {
                if let Some(wait) = until.checked_duration_since(Instant::now()) {
                    if inner.wakeup_scheduled {
                        (0, None)
                    } else {
                        inner.wakeup_scheduled = true;
                        (0, Some(wait))
                    }
                } else {
                    inner.refill_paused_until = None;
                    inner.wakeup_scheduled = false;
                    let need = self
                        .preload
                        .saturating_sub(inner.active.len() + inner.refilling);
                    let n = need.min(self.max_refill_workers);
                    inner.refilling += n;
                    (n, None)
                }
            } else {
                let need = self
                    .preload
                    .saturating_sub(inner.active.len() + inner.refilling);
                let n = need.min(self.max_refill_workers);
                inner.refilling += n;
                (n, None)
            }
        };

        if let Some(wait) = pause_wait {
            let pool = Arc::clone(self);
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                {
                    let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                    inner.wakeup_scheduled = false;
                }
                pool.spawn_refill();
            });
            return;
        }

        for _ in 0..spawn_count {
            let pool = Arc::clone(self);
            tokio::spawn(async move {
                pool.refill_one().await;
            });
        }
    }

    async fn refill_one(self: &Arc<Self>) {
        // Reserve an exclusive, non-cooling UDP relay BEFORE spending CF API calls.
        let udp_lease = match self.acquire_udp_proxy() {
            Ok(lease) => lease,
            Err(wait) => {
                let wake_wait = {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    inner.refilling = inner.refilling.saturating_sub(1);
                    let until = Instant::now() + wait;
                    inner.refill_paused_until = Some(match inner.refill_paused_until {
                        Some(prev) if prev > until => prev,
                        _ => until,
                    });
                    if inner.wakeup_scheduled || inner.closed {
                        None
                    } else {
                        inner.wakeup_scheduled = true;
                        Some(wait)
                    }
                };
                if let Some(d) = wake_wait {
                    let pool = Arc::clone(self);
                    tokio::spawn(async move {
                        tokio::time::sleep(d).await;
                        {
                            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                            inner.wakeup_scheduled = false;
                        }
                        pool.spawn_refill();
                    });
                }
                return;
            }
        };

        let cached_opt = {
            let mut cache = self.cached_regs.lock().unwrap_or_else(|e| e.into_inner());
            cache.pop_front()
        };
        let from_cache = cached_opt.is_some();
        let res = match cached_opt {
            Some(reg) => Ok(reg),
            None => self.registrar.register().await,
        };
        let should_continue: bool;
        let mut error_backoff_ms: u64 = 0;

        // Bring up the per-exit WARP tunnel outside the pool lock; it runs a
        // WireGuard handshake through either the leased SOCKS5 UDP proxy or a
        // direct UDP 2408 socket (when udp_proxy_file is unset) and probes via
        // /cdn-cgi/trace before we accept it.
        let direct_udp = udp_lease.is_none() && self.udp_proxy_file.is_none();
        let mut started: Option<std::result::Result<StartedExit, std::io::Error>> = None;
        if let Ok(ref reg) = res {
            if udp_lease.is_some() || direct_udp {
                let chosen = match self.stack {
                    Stack::Ipv6 => parse_warp_address(&reg.address_v6),
                    Stack::Ipv4 => parse_warp_address(&reg.address_v4),
                    Stack::Dual => parse_warp_address(&reg.address_v6)
                        .or_else(|| parse_warp_address(&reg.address_v4)),
                };
                if let Some(addr) = chosen {
                    let block = egress_block(addr);
                    let duplicate = {
                        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                        inner.reserved.contains(&block) || inner.cooling.contains_key(&block)
                    };
                    if !duplicate {
                        started = Some(
                            start_exit(
                                reg.clone(),
                                block,
                                udp_lease.as_ref().map(|l| l.addr()),
                                self.stack,
                                Duration::from_secs(8),
                            )
                            .await,
                        );
                    }
                }
            }
        }

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.refilling = inner.refilling.saturating_sub(1);
            Self::prune_cooling_locked(&mut inner);

            match res {
                Ok(reg) => {
                    let chosen = match self.stack {
                        Stack::Ipv6 => parse_warp_address(&reg.address_v6),
                        Stack::Ipv4 => parse_warp_address(&reg.address_v4),
                        Stack::Dual => parse_warp_address(&reg.address_v6)
                            .or_else(|| parse_warp_address(&reg.address_v4)),
                    };
                    if let Some(addr) = chosen {
                        let block = egress_block(addr);
                        if inner.reserved.contains(&block) || inner.cooling.contains_key(&block) {
                            inner.duplicates_discarded += 1;
                            inner.refill_failures += 1;
                            if let Some(ref lease) = udp_lease {
                                lease.cool(UDP_DUP_COOLDOWN);
                            }
                            warn!(block = %block, id = %reg.id, "discarding duplicate WARP exit");
                            Self::maybe_backoff_locked(&mut inner);
                        } else if inner.active.len() < self.size {
                            let tunneled = match started {
                                None => Some((None, None, None)),
                                Some(Ok(exit)) => {
                                    let pub_block = parse_warp_address(&exit.egress_ip)
                                        .map(egress_block);
                                    if let Some(ref pb) = pub_block {
                                        let p48_cooling = prefix_48(pb)
                                            .is_some_and(|p| inner.cooling.contains_key(&p));
                                        if inner.reserved.contains(pb)
                                            || inner.cooling.contains_key(pb)
                                            || p48_cooling
                                        {
                                            inner.duplicates_discarded += 1;
                                            inner.refill_failures += 1;
                                            if let Some(ref lease) = udp_lease {
                                                lease.cool(UDP_DUP_COOLDOWN);
                                            }
                                            if p48_cooling {
                                                warn!(egress_block = %pb, id = %reg.id, "discarding WARP exit in cooled /48 prefix");
                                            } else {
                                                warn!(egress_block = %pb, id = %reg.id, "discarding duplicate WARP public egress /64");
                                            }
                                            None
                                        } else {
                                            Some((Some(exit.proxy_url.clone()), pub_block, Some(exit)))
                                        }
                                    } else {
                                        Some((Some(exit.proxy_url.clone()), None, Some(exit)))
                                    }
                                }
                                Some(Err(e)) => {
                                    // Dead/slow UDP relays cool briefly so workers skip them without spinning.
                                    if let Some(ref lease) = udp_lease {
                                        lease.cool(UDP_FAIL_COOLDOWN);
                                    }
                                    error_backoff_ms = 100;
                                    warn!(block = %block, error = %e, "WARP tunnel probe failed");
                                    None
                                }
                            };
                            if let Some((proxy_url, egress_blk, exit)) = tunneled {
                                inner.reserved.insert(block.clone());
                                if let Some(ref pb) = egress_blk {
                                    inner.reserved.insert(pb.clone());
                                }
                                inner.refill_failures = 0;
                                inner.refill_paused_until = None;
                                info!(block = %block, egress_block = ?egress_blk, id = %reg.id, active = inner.active.len() + 1, tunnel = proxy_url.is_some(), "registered WARP exit");
                                inner.active.push(ExitEntry {
                                    reg,
                                    block,
                                    egress_block: egress_blk,
                                    proxy_url,
                                    in_flight: Arc::new(AtomicUsize::new(0)),
                                    _udp_lease: udp_lease,
                                    started: exit,
                                });
                                if !from_cache {
                                    if let Some(ref cf) = self.cache_file {
                                        let regs: Vec<Registration> = inner
                                            .active
                                            .iter()
                                            .take(self.size)
                                            .map(|e| e.reg.clone())
                                            .collect();
                                        if let Err(e) = save_registration_cache(cf, &regs) {
                                            warn!(error = %e, "failed to save WARP registration cache");
                                        }
                                    }
                                }
                                self.notify.notify_waiters();
                            }
                        }
                    } else {
                        inner.register_errors += 1;
                        inner.refill_failures += 1;
                        Self::maybe_backoff_locked(&mut inner);
                    }
                }
                Err(RegisterError::Paused { retry_after, reason }) => {
                    inner.register_errors += 1;
                    let until = Instant::now() + retry_after;
                    inner.refill_paused_until = Some(match inner.refill_paused_until {
                        Some(prev) if prev > until => prev,
                        _ => until,
                    });
                    warn!(retry_secs = retry_after.as_secs(), reason = %reason, "WARP registration paused");
                }
                Err(RegisterError::Other(msg)) => {
                    inner.register_errors += 1;
                    inner.refill_failures += 1;
                    // Dead SOCKS5 registration proxies must not freeze the entire pool or busy-spin;
                    // exponential backoff only kicks in after REFILL_DUP_BACKOFF_THRESHOLD consecutive failures.
                    error_backoff_ms = 250;
                    Self::maybe_backoff_locked(&mut inner);
                    warn!(error = %msg, "WARP registration failed; continuing next proxy");
                }
            }

            should_continue = !inner.closed
                && inner.active.len() + inner.refilling < self.preload
                && !inner.wakeup_scheduled;
        }

        if should_continue {
            if error_backoff_ms > 0 {
                tokio::time::sleep(Duration::from_millis(error_backoff_ms)).await;
            }
            self.spawn_refill();
        }
    }

    fn maybe_backoff_locked(inner: &mut PoolInner) {
        if inner.refill_failures >= REFILL_DUP_BACKOFF_THRESHOLD {
            let exp = (inner.refill_failures - REFILL_DUP_BACKOFF_THRESHOLD).min(2) as u32;
            let delay = (REFILL_BACKOFF_BASE * (1 << exp)).min(REFILL_BACKOFF_MAX);
            inner.refill_paused_until = Some(Instant::now() + delay);
        }
    }

    fn prune_cooling_locked(inner: &mut PoolInner) {
        let now = Instant::now();
        inner.cooling.retain(|_, until| *until > now);
    }

    fn prune_draining_locked(inner: &mut PoolInner) {
        let now = Instant::now();
        inner.draining.retain(|d| {
            d.exit.is_alive()
                && d.in_flight.load(Ordering::Acquire) > 0
                && d.until > now
        });
    }

    fn prune_dead_locked(inner: &mut PoolInner) -> usize {
        let mut removed = 0usize;
        let mut i = 0;
        while i < inner.active.len() {
            let dead = inner.active[i]
                .started
                .as_ref()
                .is_some_and(|s| !s.is_alive());
            if dead {
                let entry = inner.active.remove(i);
                inner.reserved.remove(&entry.block);
                if let Some(ref pb) = entry.egress_block {
                    inner.reserved.remove(pb);
                }
                removed += 1;
            } else {
                i += 1;
            }
        }
        removed
    }

    pub fn ready_proxies(&self) -> Vec<String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_dead_locked(&mut inner);
        inner
            .active
            .iter()
            .filter_map(|e| e.proxy_url.clone())
            .collect()
    }

    pub fn checkout_by_proxy(&self, proxy_url: &str) -> Option<InFlightGuard> {
        self.checkout_by_proxy_max(proxy_url, usize::MAX)
    }

    pub fn checkout_by_proxy_max(
        &self,
        proxy_url: &str,
        max_in_flight: usize,
    ) -> Option<InFlightGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_dead_locked(&mut inner);
        let entry = inner
            .active
            .iter()
            .find(|e| e.proxy_url.as_deref() == Some(proxy_url))?;
        if entry.in_flight.load(Ordering::Acquire) >= max_in_flight {
            return None;
        }
        entry.in_flight.fetch_add(1, Ordering::AcqRel);
        Some(InFlightGuard(Arc::clone(&entry.in_flight)))
    }

    pub fn record_success_by_proxy(&self, proxy_url: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner
            .active
            .iter()
            .find(|e| e.proxy_url.as_deref() == Some(proxy_url))
        {
            if let Some(ref pb) = entry.egress_block {
                if let Some(p48) = prefix_48(pb) {
                    inner.prefix48_streaks.remove(&p48);
                }
            }
        }
    }

    pub fn cool_exit_by_proxy(self: &Arc<Self>, proxy_url: &str, is_429: bool) -> bool {
        let removed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_draining_locked(&mut inner);
            if let Some(pos) = inner
                .active
                .iter()
                .position(|e| e.proxy_url.as_deref() == Some(proxy_url))
            {
                let entry = inner.active.remove(pos);
                inner.reserved.remove(&entry.block);
                let cool_dur = if is_429 {
                    EGRESS_COOLDOWN
                } else {
                    Duration::from_secs(60)
                };
                if let Some(pb) = entry.egress_block {
                    inner.reserved.remove(&pb);
                    if is_429 {
                        if let Some(p48) = prefix_48(&pb) {
                            let streak = inner.prefix48_streaks.entry(p48.clone()).or_insert(0);
                            *streak = streak.saturating_add(1);
                            if *streak >= PREFIX48_429_THRESHOLD {
                                inner.prefix48_streaks.remove(&p48);
                                inner
                                    .cooling
                                    .insert(p48.clone(), Instant::now() + PREFIX48_COOLDOWN);
                                warn!(prefix = %p48, "cooling /48 prefix after consecutive 429s");
                            }
                        }
                    }
                    inner.cooling.insert(pb, Instant::now() + cool_dur);
                } else {
                    inner
                        .cooling
                        .insert(entry.block, Instant::now() + cool_dur);
                }
                if let Some(ref lease) = entry._udp_lease {
                    lease.cool(if is_429 {
                        UDP_429_COOLDOWN
                    } else {
                        UDP_FAIL_COOLDOWN
                    });
                }
                // Keep tunnel alive only while active requests are still streaming on it.
                if let Some(exit) = entry.started {
                    if exit.is_alive() && entry.in_flight.load(Ordering::Acquire) > 0 {
                        inner.draining.push(DrainingExit {
                            until: Instant::now() + DRAIN_HARD_CAP,
                            in_flight: entry.in_flight,
                            _udp_lease: entry._udp_lease,
                            exit,
                        });
                    }
                }
                true
            } else {
                false
            }
        };
        if removed {
            if is_429 {
                let jitter_ms = 150 + (rand::random::<u64>() % 350);
                let schedule = {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if inner.closed || inner.wakeup_scheduled {
                        false
                    } else {
                        inner.wakeup_scheduled = true;
                        true
                    }
                };
                if schedule {
                    let pool = Arc::clone(self);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                        {
                            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
                            inner.wakeup_scheduled = false;
                        }
                        pool.spawn_refill();
                    });
                }
            } else {
                self.spawn_refill();
            }
        }
        removed
    }

    #[allow(dead_code)]
    pub fn mark_cooldown(self: &Arc<Self>, block: &str) {
        let removed = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut had = false;
            if let Some(pos) = inner.active.iter().position(|e| e.block == block) {
                let entry = inner.active.remove(pos);
                if let Some(ref pb) = entry.egress_block {
                    inner.reserved.remove(pb);
                }
                had = true;
            }
            inner.reserved.remove(block);
            inner
                .cooling
                .insert(block.to_string(), Instant::now() + EGRESS_COOLDOWN);
            had
        };
        if removed {
            self.spawn_refill();
        }
    }

    #[allow(dead_code)]
    pub fn next_registration(&self) -> Option<(String, Registration)> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.active.is_empty() {
            return None;
        }
        let idx = inner.next_idx % inner.active.len();
        inner.next_idx = (idx + 1) % inner.active.len();
        let entry = &inner.active[idx];
        Some((entry.block.clone(), entry.reg.clone()))
    }

    pub fn snapshot(&self) -> Snapshot {
        let udp_proxies_loaded = self.load_udp_proxies().len();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_cooling_locked(&mut inner);
        Self::prune_dead_locked(&mut inner);
        Snapshot {
            stack: self.stack.as_str().to_string(),
            size: self.size,
            preload: self.preload,
            max_refill_workers: self.max_refill_workers,
            active: inner.active.len(),
            cooling: inner.cooling.len(),
            udp_proxies_loaded,
            duplicates_discarded: inner.duplicates_discarded,
            register_errors: inner.register_errors,
            transport_mode: if inner.active.iter().any(|e| e.proxy_url.is_some()) {
                if self.udp_proxy_file.is_none() {
                    "warp_direct_udp_egress"
                } else {
                    "warp_socks5_udp_egress"
                }
            } else if udp_proxies_loaded > 0 {
                "socks5_udp_ready_proxy_egress"
            } else if self.udp_proxy_file.is_none() {
                "direct_udp_ready_proxy_egress"
            } else {
                "registration_only_mvp_phase1"
            },
            egress: inner.active.iter().map(|e| e.block.clone()).collect(),
        }
    }

    pub fn close(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.closed = true;
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pool_respects_preload_cap_and_cooldown() {
        let pool = WarpPool::new(512, 64, 8, Stack::Ipv6, "", "").unwrap();
        let snap = pool.snapshot();
        assert_eq!(snap.size, 512);
        assert_eq!(snap.preload, 64);
        assert_eq!(snap.max_refill_workers, 8);
        assert_eq!(snap.active, 0);

        // Manually insert one exit to test cooldown eviction.
        {
            let mut inner = pool.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.reserved.insert("2a09:bac5:1:2::/64".to_string());
            inner.active.push(ExitEntry {
                block: "2a09:bac5:1:2::/64".to_string(),
                reg: Registration {
                    id: "test-1".to_string(),
                    token: "tok".to_string(),
                    private_key: String::new(),
                    public_key: String::new(),
                    address_v4: String::new(),
                    address_v6: "2a09:bac5:1:2::2/128".to_string(),
                    peer_public_key: String::new(),
                    endpoint: String::new(),
                    endpoints: vec![],
                },
                proxy_url: None,
                egress_block: None,
                in_flight: Arc::new(AtomicUsize::new(0)),
                _udp_lease: None,
                started: None,
            });
        }
        assert!(pool.next_registration().is_some());
        pool.mark_cooldown("2a09:bac5:1:2::/64");
        let snap2 = pool.snapshot();
        assert_eq!(snap2.active, 0);
        assert_eq!(snap2.cooling, 1);
    }

    #[test]
    fn registration_cache_roundtrips_and_truncates() {
        let dir = std::env::temp_dir().join(format!("opencode2api_warp_cache_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("regs.json");
        let mk = |id: &str| Registration {
            id: id.to_string(),
            token: "tok".to_string(),
            private_key: "priv".to_string(),
            public_key: "pub".to_string(),
            address_v4: "172.16.0.2/32".to_string(),
            address_v6: "2606:4700:110::2/128".to_string(),
            peer_public_key: "peer".to_string(),
            endpoint: "162.159.192.1:2408".to_string(),
            endpoints: vec!["162.159.192.1:2408".to_string()],
        };
        let regs = vec![mk("d1"), mk("d2"), mk("d3")];
        save_registration_cache(&path, &regs).unwrap();
        let loaded = load_registration_cache(&path, 2);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0], regs[0]);
        assert_eq!(loaded[1], regs[1]);
        let _ = fs::remove_dir_all(&dir);
    }
}
