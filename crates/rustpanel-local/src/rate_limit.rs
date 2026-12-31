//! Lightweight, zero-dependency, memory-bounded fixed-window rate limiter.
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) struct RateLimiter {
    max_entries: usize,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl RateLimiter {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn allow(&self, key: &str, max_requests: u32, window: Duration) -> bool {
        if max_requests == 0 {
            return false;
        }
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        if let Some((started, count)) = buckets.get_mut(key) {
            if now.duration_since(*started) < window {
                if *count < max_requests {
                    *count += 1;
                    return true;
                }
                return false;
            }
            *started = now;
            *count = 1;
            return true;
        }
        if buckets.len() >= self.max_entries {
            buckets.retain(|_, (started, _)| now.duration_since(*started) < window);
            if buckets.len() >= self.max_entries {
                if let Some(oldest_key) = buckets
                    .iter()
                    .min_by_key(|(_, (started, _))| *started)
                    .map(|(k, _)| k.clone())
                {
                    buckets.remove(&oldest_key);
                }
            }
        }
        buckets.insert(key.to_string(), (now, 1));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_blocks_until_window_expires() {
        let limiter = RateLimiter::new(16);
        let win = Duration::from_millis(40);
        assert!(limiter.allow("ip1|site", 2, win));
        assert!(limiter.allow("ip1|site", 2, win));
        assert!(!limiter.allow("ip1|site", 2, win));
        // Distinct key unaffected
        assert!(limiter.allow("ip2|site", 2, win));

        std::thread::sleep(Duration::from_millis(55));
        assert!(limiter.allow("ip1|site", 2, win));
    }

    #[test]
    fn bounds_map_size_at_max_entries() {
        let limiter = RateLimiter::new(4);
        let win = Duration::from_secs(60);
        for i in 0..20 {
            assert!(limiter.allow(&format!("k-{i}"), 2, win));
        }
        let len = limiter.buckets.lock().unwrap().len();
        assert!(len <= 4, "expected bounded len <= 4, got {len}");
    }
}
