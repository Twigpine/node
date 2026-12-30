//! DNS resolver for the node's outbound HTTP clients that refuses to hand the
//! connector any address a peer or webhook owner should not be able to reach.
//!
//! The resolver runs one lookup per new connection and keeps no cache, so a
//! name that answered public earlier and private now is refused now. An answer
//! is accepted only when it holds 1 to 32 distinct addresses and every one
//! passes `mirror_upstream_ip_permitted`; otherwise the whole answer is
//! refused, never filtered or truncated.
//! System lookups share a process-wide limit, except for a policy built with
//! `with_own_slots`. Timing out stops the caller
//! from waiting, but the lookup still counts until the system call returns.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::sync::Semaphore;
use tracing::warn;

use crate::api::peers::mirror_upstream_ip_permitted;

const LOOKUP_DEADLINE: Duration = Duration::from_secs(5);
const MAX_ANSWERS: usize = 32;
const MAX_CONCURRENT_LOOKUPS: usize = 32;
static LOOKUP_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)));

type LookupFuture = Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, Denial>> + Send>>;
type LookupFn = dyn Fn(String) -> LookupFuture + Send + Sync;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Denial {
    NonPublic,
    Empty,
    TooMany,
    LookupError,
    Deadline,
    Busy,
}

impl Denial {
    fn reason(self) -> &'static str {
        match self {
            Denial::NonPublic => "non-public answer",
            Denial::Empty => "empty answer",
            Denial::TooMany => "too many answers",
            Denial::LookupError => "lookup error",
            Denial::Deadline => "lookup deadline exceeded",
            Denial::Busy => "too many concurrent lookups",
        }
    }
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for Denial {}

fn check_answers(answers: &[IpAddr], max: usize) -> Result<Vec<IpAddr>, Denial> {
    let mut seen = HashSet::new();
    let distinct: Vec<IpAddr> = answers
        .iter()
        .copied()
        .filter(|a| seen.insert(*a))
        .collect();
    if distinct.is_empty() {
        return Err(Denial::Empty);
    }
    if distinct.len() > max {
        return Err(Denial::TooMany);
    }
    if !distinct.iter().all(|a| mirror_upstream_ip_permitted(*a)) {
        return Err(Denial::NonPublic);
    }
    Ok(distinct)
}

#[derive(Clone)]
pub(crate) struct ResolverPolicy {
    lookup: Arc<LookupFn>,
    deadline: Duration,
    max_answers: usize,
}

impl ResolverPolicy {
    pub(crate) fn new<F>(lookup: F, deadline: Duration, max_answers: usize) -> Self
    where
        F: Fn(String) -> LookupFuture + Send + Sync + 'static,
    {
        Self {
            lookup: Arc::new(lookup),
            deadline,
            max_answers,
        }
    }

    pub(crate) fn production() -> Self {
        Self::system(Arc::clone(&LOOKUP_SLOTS))
    }

    /// The production policy with `slots` lookups of its own. For a caller whose
    /// stalled lookups must not use up the limit other outbound requests share.
    pub(crate) fn with_own_slots(slots: usize) -> Self {
        Self::system(Arc::new(Semaphore::new(slots)))
    }

    fn system(slots: Arc<Semaphore>) -> Self {
        Self::with_system_lookup(
            slots,
            |host| {
                Ok((host.as_str(), 0)
                    .to_socket_addrs()?
                    .map(|a| a.ip())
                    .collect())
            },
            LOOKUP_DEADLINE,
        )
    }

    fn with_system_lookup<F>(slots: Arc<Semaphore>, lookup: F, deadline: Duration) -> Self
    where
        F: Fn(String) -> std::io::Result<Vec<IpAddr>> + Send + Sync + 'static,
    {
        let lookup = Arc::new(lookup);
        Self::new(
            move |host| {
                let lookup = Arc::clone(&lookup);
                let slots = Arc::clone(&slots);
                Box::pin(async move {
                    let permit = slots.try_acquire_owned().map_err(|_| Denial::Busy)?;
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        lookup(host).map_err(|_| Denial::LookupError)
                    })
                    .await
                    .map_err(|_| Denial::LookupError)?
                })
            },
            deadline,
            MAX_ANSWERS,
        )
    }

    pub(crate) async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, Denial> {
        let result =
            match tokio::time::timeout(self.deadline, (self.lookup)(host.to_string())).await {
                Err(_) => Err(Denial::Deadline),
                Ok(Err(denial)) => Err(denial),
                Ok(Ok(answers)) => check_answers(&answers, self.max_answers),
            };
        if let Err(denial) = result {
            warn!(host = %host, reason = denial.reason(), "resolver policy refused hostname");
        }
        result
    }
}

impl Resolve for ResolverPolicy {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        Box::pin(async move {
            let addrs = this.resolve_host(name.as_str()).await?;
            // reqwest replaces the port with the URL's port.
            let addrs: Addrs = Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::dns::{Name, Resolve};
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn fixed(answers: Vec<IpAddr>) -> (ResolverPolicy, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let policy = ResolverPolicy::new(
            move |_host| {
                c.fetch_add(1, Ordering::SeqCst);
                let a = answers.clone();
                Box::pin(async move { Ok(a) })
            },
            Duration::from_secs(5),
            32,
        );
        (policy, calls)
    }

    fn blocked_system_lookup(
        slots: Arc<Semaphore>,
        deadline: Duration,
    ) -> (
        ResolverPolicy,
        Arc<tokio::sync::Notify>,
        std::sync::mpsc::Sender<()>,
    ) {
        let started = Arc::new(tokio::sync::Notify::new());
        let (release, receiver) = std::sync::mpsc::channel::<()>();
        let receiver = std::sync::Mutex::new(receiver);
        let lookup = {
            let started = Arc::clone(&started);
            move |_| {
                started.notify_one();
                let _ = receiver.lock().unwrap().recv();
                Ok(vec![ip("93.184.216.34")])
            }
        };
        (
            ResolverPolicy::with_system_lookup(slots, lookup, deadline),
            started,
            release,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn system_lookup_keeps_capacity_until_timed_out_lookup_exits() {
        use futures::FutureExt;

        let slots = Arc::new(Semaphore::new(1));
        let deadline = Duration::from_secs(5);
        let (slow, started, release) = blocked_system_lookup(Arc::clone(&slots), deadline);
        let other = ResolverPolicy::with_system_lookup(
            Arc::clone(&slots),
            |_| Ok(vec![ip("93.184.216.34")]),
            deadline,
        );
        let timed_out = tokio::spawn(async move { slow.resolve_host("slow.invalid").await });
        tokio::time::timeout(deadline, started.notified())
            .await
            .expect("first lookup did not start");
        tokio::time::advance(deadline).await;
        assert_eq!(timed_out.await.unwrap(), Err(Denial::Deadline));
        assert_eq!(
            other.resolve_host("other.invalid").now_or_never(),
            Some(Err(Denial::Busy)),
        );
        drop(release);
        drop(
            tokio::time::timeout(deadline, slots.acquire())
                .await
                .expect("system lookup did not return its permit")
                .unwrap(),
        );
        assert_eq!(
            other.resolve_host("other.invalid").await,
            Ok(vec![ip("93.184.216.34")]),
        );
    }

    #[tokio::test]
    async fn own_slots_are_separate_from_the_shared_limit() {
        // An IP literal, so the system call answers without DNS.
        let host = "93.184.216.34";
        assert_eq!(
            ResolverPolicy::with_own_slots(0).resolve_host(host).await,
            Err(Denial::Busy),
        );
        assert_eq!(
            ResolverPolicy::production().resolve_host(host).await,
            Ok(vec![ip(host)]),
        );
    }

    #[test]
    fn system_lookup_saturation_leaves_a_blocking_worker_available() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(2)
            .build()
            .unwrap()
            .block_on(async {
                let (resolver, started, _release) =
                    blocked_system_lookup(Arc::new(Semaphore::new(1)), Duration::from_secs(5));
                let first = tokio::spawn({
                    let resolver = resolver.clone();
                    async move { resolver.resolve_host("first.invalid").await }
                });
                tokio::time::timeout(Duration::from_secs(2), started.notified())
                    .await
                    .expect("first lookup did not start");
                first.abort();
                assert!(first.await.unwrap_err().is_cancelled());

                let second = resolver.resolve_host("second.invalid");
                tokio::pin!(second);
                let result = futures::poll!(second.as_mut());
                tokio::time::timeout(Duration::from_secs(2), tokio::task::spawn_blocking(|| ()))
                    .await
                    .expect("saturated DNS lookups occupied the last blocking worker")
                    .unwrap();
                assert_eq!(result, std::task::Poll::Ready(Err(Denial::Busy)));
            });
    }

    #[test]
    fn denies_each_non_public_single_answer() {
        for s in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "64:ff9b:1::a00:1",
            "2002:7f00:1::",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "198.18.0.1",
            "ff02::1",
            "2001:db8::1",
        ] {
            assert_eq!(
                check_answers(&[ip(s)], 32),
                Err(Denial::NonPublic),
                "{s} must be denied"
            );
        }
    }

    #[test]
    fn permits_public_answers_and_returns_them() {
        for s in ["93.184.216.34", "2606:4700::1111", "64:ff9b::5db8:d822"] {
            assert_eq!(check_answers(&[ip(s)], 32), Ok(vec![ip(s)]), "{s}");
        }
    }

    #[test]
    fn mixed_answers_are_denied_in_both_orders() {
        assert_eq!(
            check_answers(&[ip("93.184.216.34"), ip("127.0.0.1")], 32),
            Err(Denial::NonPublic)
        );
        assert_eq!(
            check_answers(&[ip("10.0.0.1"), ip("93.184.216.34")], 32),
            Err(Denial::NonPublic)
        );
    }

    #[test]
    fn empty_answer_is_denied() {
        assert_eq!(check_answers(&[], 32), Err(Denial::Empty));
    }

    fn distinct(n: u32) -> Vec<IpAddr> {
        (0..n)
            .map(|i| IpAddr::from([93, 184, (i / 250) as u8, (i % 250) as u8 + 1]))
            .collect()
    }

    #[test]
    fn answer_count_cap_counts_distinct_addresses() {
        assert_eq!(check_answers(&distinct(33), 32), Err(Denial::TooMany));
        assert_eq!(check_answers(&distinct(32), 32).unwrap().len(), 32);
        let mut dup = distinct(32);
        dup.push(dup[0]);
        assert_eq!(dup.len(), 33);
        assert_eq!(check_answers(&dup, 32).unwrap(), distinct(32));
    }

    #[tokio::test]
    async fn lookup_error_is_denied() {
        let p = ResolverPolicy::with_system_lookup(
            Arc::new(Semaphore::new(1)),
            |_| Err(std::io::Error::other("boom")),
            Duration::from_secs(5),
        );
        assert_eq!(p.resolve_host("x.invalid").await, Err(Denial::LookupError));
    }

    #[tokio::test]
    async fn stalled_lookup_hits_the_deadline() {
        let release = Arc::new(tokio::sync::Notify::new());
        let r = release.clone();
        let p = ResolverPolicy::new(
            move |_| {
                let r = r.clone();
                Box::pin(async move {
                    r.notified().await;
                    Ok(vec![IpAddr::from([93, 184, 216, 34])])
                })
            },
            Duration::from_millis(100),
            32,
        );
        let out = tokio::time::timeout(Duration::from_secs(3), p.resolve_host("slow.invalid"))
            .await
            .expect("lookup deadline was not enforced");
        assert_eq!(out, Err(Denial::Deadline));
        release.notify_waiters();
    }

    #[tokio::test]
    async fn every_resolution_looks_up_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let p = ResolverPolicy::new(
            move |_| {
                let n = c.fetch_add(1, Ordering::SeqCst);
                let a = if n == 0 {
                    IpAddr::from([93, 184, 216, 34])
                } else {
                    IpAddr::from([127, 0, 0, 1])
                };
                Box::pin(async move { Ok(vec![a]) })
            },
            Duration::from_secs(5),
            32,
        );
        assert!(p.resolve_host("rebind.invalid").await.is_ok());
        assert_eq!(
            p.resolve_host("rebind.invalid").await,
            Err(Denial::NonPublic)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn resolve_trait_denies_loopback_and_permits_public() {
        let name = || "rebind.invalid".parse::<Name>().unwrap();

        let (denying, _) = fixed(vec![ip("127.0.0.1")]);
        assert!(denying.resolve(name()).await.is_err());

        let (permitting, calls) = fixed(vec![ip("93.184.216.34")]);
        let got: Vec<SocketAddr> = permitting.resolve(name()).await.unwrap().collect();
        assert_eq!(got, vec![SocketAddr::new(ip("93.184.216.34"), 0)]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
