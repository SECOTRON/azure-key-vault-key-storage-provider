//! Access token cache shared by the managed identity and service principal token sources.
//!
//! - **Single flight**: one thread refreshes a token while the others wait for it, instead
//!   of every signer hitting the token endpoint at once.
//! - **Bounded**: no lock is held across the network; waiters give up at their operation's
//!   deadline, so a hanging token endpoint cannot block the CA service indefinitely.
//! - **Graceful**: if a refresh fails while the cached token is still valid (it is refreshed
//!   ahead of expiry), the cached token is used.

use crate::backend::{BackendError, Deadline};
use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

#[derive(Default)]
struct State {
    tokens: HashMap<String, (String, SystemTime)>,
    fetching: HashSet<String>,
}

pub struct TokenCache {
    /// Refresh this long before expiry.
    margin: Duration,
    state: Mutex<State>,
    ready: Condvar,
}

/// Marks a resource as being fetched; clears the mark (and wakes waiters) even if the fetch
/// panics.
struct InFlight<'a> {
    cache: &'a TokenCache,
    resource: &'a str,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.cache.lock().fetching.remove(self.resource);
        self.cache.ready.notify_all();
    }
}

fn fresh(expiry: SystemTime, margin: Duration) -> bool {
    expiry
        .duration_since(SystemTime::now())
        .is_ok_and(|left| left > margin)
}

impl TokenCache {
    pub fn new(margin: Duration) -> Self {
        Self {
            margin,
            state: Mutex::new(State::default()),
            ready: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A token for `resource`: cached, fetched by this thread with `fetch(time left)`, or
    /// fetched by another thread that this one waits for (until `deadline`).
    pub fn get(
        &self,
        resource: &str,
        deadline: Deadline,
        fetch: impl FnOnce(Duration) -> Result<(String, SystemTime), BackendError>,
    ) -> Result<String, BackendError> {
        let mut st = self.lock();
        loop {
            if let Some((tok, exp)) = st.tokens.get(resource) {
                if fresh(*exp, self.margin) {
                    return Ok(tok.clone());
                }
            }
            if !st.fetching.contains(resource) {
                break;
            }
            let left = deadline.remaining();
            if left.is_zero() {
                return Err(BackendError::Unavailable(
                    "timed out waiting for an access token".into(),
                ));
            }
            st = self
                .ready
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        st.fetching.insert(resource.to_string());
        drop(st);

        let guard = InFlight {
            cache: self,
            resource,
        };
        let fetched = fetch(deadline.remaining());
        let mut st = self.lock();
        let result = match fetched {
            Ok((tok, exp)) => {
                st.tokens.insert(resource.to_string(), (tok.clone(), exp));
                Ok(tok)
            }
            // Still valid, just inside the refresh margin: better than failing the signature.
            Err(e) => match st.tokens.get(resource) {
                Some((tok, exp)) if fresh(*exp, Duration::ZERO) => Ok(tok.clone()),
                _ => Err(e),
            },
        };
        drop(st);
        drop(guard);
        result
    }

    /// Drops every cached token (after the service rejected one).
    pub fn clear(&self) {
        self.lock().tokens.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    fn in_secs(s: u64) -> SystemTime {
        SystemTime::now() + Duration::from_secs(s)
    }

    fn soon() -> Deadline {
        Deadline::after(Duration::from_secs(10))
    }

    #[test]
    fn caches_until_the_refresh_margin() {
        let c = TokenCache::new(Duration::from_secs(300));
        let n = AtomicU32::new(0);
        let fetch = |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(("t".to_string(), in_secs(3600)))
        };
        assert_eq!(c.get("r", soon(), fetch).unwrap(), "t");
        assert_eq!(c.get("r", soon(), fetch).unwrap(), "t");
        assert_eq!(n.load(Ordering::SeqCst), 1);
        // Another resource is another token; clear() forces a refetch.
        c.get("other", soon(), fetch).unwrap();
        c.clear();
        c.get("r", soon(), fetch).unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 3);
        // A token inside the margin is refreshed every time.
        let c = TokenCache::new(Duration::from_secs(300));
        let short = |_| {
            n.fetch_add(1, Ordering::SeqCst);
            Ok(("s".to_string(), in_secs(60)))
        };
        c.get("r", soon(), short).unwrap();
        c.get("r", soon(), short).unwrap();
        assert_eq!(n.load(Ordering::SeqCst), 5);
    }

    #[test]
    fn concurrent_callers_share_one_fetch() {
        let c = Arc::new(TokenCache::new(Duration::from_secs(300)));
        let n = Arc::new(AtomicU32::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (c, n) = (c.clone(), n.clone());
                std::thread::spawn(move || {
                    c.get("r", soon(), |_| {
                        n.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(200));
                        Ok(("t".to_string(), in_secs(3600)))
                    })
                })
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap().unwrap(), "t");
        }
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn waiters_give_up_at_their_deadline() {
        let c = Arc::new(TokenCache::new(Duration::from_secs(300)));
        let c2 = c.clone();
        let slow = std::thread::spawn(move || {
            c2.get("r", soon(), |_| {
                std::thread::sleep(Duration::from_millis(800));
                Ok(("t".to_string(), in_secs(3600)))
            })
        });
        std::thread::sleep(Duration::from_millis(100));
        let start = std::time::Instant::now();
        let r = c.get("r", Deadline::after(Duration::from_millis(100)), |_| {
            panic!("must not fetch while another thread does")
        });
        assert!(r.unwrap_err().to_string().contains("timed out"));
        assert!(start.elapsed() < Duration::from_millis(600));
        assert_eq!(slow.join().unwrap().unwrap(), "t");
    }

    #[test]
    fn the_fetch_gets_the_remaining_budget() {
        let c = TokenCache::new(Duration::from_secs(300));
        c.get("r", Deadline::after(Duration::from_secs(7)), |left| {
            assert!(left <= Duration::from_secs(7) && left > Duration::from_secs(6));
            Ok(("t".to_string(), in_secs(3600)))
        })
        .unwrap();
    }

    #[test]
    fn a_failed_refresh_falls_back_to_a_still_valid_token() {
        let c = TokenCache::new(Duration::from_secs(300));
        c.get("r", soon(), |_| Ok(("old".to_string(), in_secs(120))))
            .unwrap();
        let r = c.get("r", soon(), |_| {
            Err(BackendError::Unavailable("endpoint down".into()))
        });
        assert_eq!(r.unwrap(), "old");
        // Without a usable token the error comes through.
        let r = c.get("x", soon(), |_| {
            Err(BackendError::Unavailable("endpoint down".into()))
        });
        assert!(r.unwrap_err().to_string().contains("endpoint down"));
    }

    #[test]
    fn a_panicking_fetch_does_not_wedge_the_cache() {
        let c = Arc::new(TokenCache::new(Duration::from_secs(300)));
        let c2 = c.clone();
        let _ = std::thread::spawn(move || c2.get("r", soon(), |_| panic!("bug"))).join();
        let r = c.get("r", Deadline::after(Duration::from_millis(200)), |_| {
            Ok(("t".to_string(), in_secs(3600)))
        });
        assert_eq!(r.unwrap(), "t");
    }
}
