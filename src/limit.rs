

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Upper bound on tracked keys. Beyond this, unknown keys are refused rather than growing memory.
const MAX_KEYS: usize = 50_000;

#[derive(Clone, Copy)]
pub struct Rate {
    /// Bucket capacity: the largest burst accepted at once.
    pub burst: f64,
    /// Sustained refill, in requests per second.
    pub per_second: f64,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Default)]
pub struct Limiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Limiter {
    /// Takes one token for `key`. On refusal returns the whole seconds until a token is available.
    pub fn check(&self, key: &str, rate: Rate, at: Instant) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !buckets.contains_key(key) && buckets.len() >= MAX_KEYS {
            return Err(1);
        }
        let bucket = buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens: rate.burst,
            last: at,
        });
        let elapsed = at.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate.per_second).min(rate.burst);
        bucket.last = at;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - bucket.tokens) / rate.per_second).ceil().max(1.0) as u64)
        }
    }

    pub fn prune(&self, at: Instant, idle: Duration) {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, bucket| at.saturating_duration_since(bucket.last) < idle);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}

pub fn client_key(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATE: Rate = Rate {
        burst: 3.0,
        per_second: 1.0,
    };

    #[test]
    fn allows_a_burst_then_refuses_and_refills() {
        let limiter = Limiter::default();
        let start = Instant::now();
        for _ in 0..3 {
            assert!(limiter.check("a", RATE, start).is_ok());
        }
        assert_eq!(limiter.check("a", RATE, start), Err(1));
        assert!(
            limiter.check("b", RATE, start).is_ok(),
            "keys are independent"
        );
        assert!(
            limiter
                .check("a", RATE, start + Duration::from_millis(1100))
                .is_ok()
        );
        assert!(
            limiter
                .check("a", RATE, start + Duration::from_millis(1100))
                .is_err()
        );
    }

    #[test]
    fn refill_never_exceeds_burst() {
        let limiter = Limiter::default();
        let start = Instant::now();
        assert!(limiter.check("a", RATE, start).is_ok());
        let later = start + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(limiter.check("a", RATE, later).is_ok());
        }
        assert!(limiter.check("a", RATE, later).is_err());
    }

    #[test]
    fn prune_drops_only_idle_keys() {
        let limiter = Limiter::default();
        let start = Instant::now();
        limiter.check("old", RATE, start).unwrap();
        limiter
            .check("new", RATE, start + Duration::from_secs(100))
            .unwrap();
        limiter.prune(start + Duration::from_secs(120), Duration::from_secs(60));
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
    }
}
