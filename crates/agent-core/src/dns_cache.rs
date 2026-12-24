use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct DnsEntry {
    domain: String,
    expires_at: Instant,
}

/// Short-TTL bounded IP -> domain cache for best-effort correlation.
/// Windows resolves DNS through shared `svchost.exe` (`Dnscache`), so entries are always
/// paired with `AttributionQuality::BestEffortDnsCache`.
pub struct DnsCache {
    map: HashMap<IpAddr, VecDeque<DnsEntry>>,
    ttl: Duration,
    max_entries: usize,
    total_entries: usize,
}

impl DnsCache {
    pub fn new(ttl_secs: u64, max_entries: usize) -> Self {
        Self {
            map: HashMap::new(),
            ttl: Duration::from_secs(ttl_secs.max(1)),
            max_entries: max_entries.max(64),
            total_entries: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.total_entries
    }

    pub fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    pub fn record(&mut self, domain_raw: &str, ips: &[IpAddr], now: Instant) {
        let domain = domain_raw.trim().trim_end_matches('.').to_lowercase();
        if should_skip_domain(&domain) {
            return;
        }
        let expires_at = now + self.ttl;
        for &ip in ips {
            if self.total_entries >= self.max_entries {
                self.evict_expired(now);
                if self.total_entries >= self.max_entries {
                    self.evict_one_oldest_bucket();
                }
            }
            let bucket = self.map.entry(ip).or_default();
            // Deduplicate domain inside bucket and push newest to back
            let prev_len = bucket.len();
            bucket.retain(|e| e.domain != domain && e.expires_at > now);
            let removed = prev_len - bucket.len();
            self.total_entries = self.total_entries.saturating_sub(removed);
            bucket.push_back(DnsEntry {
                domain: domain.clone(),
                expires_at,
            });
            self.total_entries = self.total_entries.saturating_add(1);
            // Keep at most 4 recent domains per shared IP
            while bucket.len() > 4 {
                bucket.pop_front();
                self.total_entries = self.total_entries.saturating_sub(1);
            }
        }
    }

    /// Purges expired entries for `ip` and returns up to 2 most recent non-expired domain aliases.
    pub fn lookup(&mut self, ip: IpAddr, now: Instant) -> Option<String> {
        let bucket = self.map.get_mut(&ip)?;
        let prev_len = bucket.len();
        bucket.retain(|e| e.expires_at > now);
        let removed = prev_len - bucket.len();
        self.total_entries = self.total_entries.saturating_sub(removed);
        if bucket.is_empty() {
            self.map.remove(&ip);
            return None;
        }
        let mut names = Vec::with_capacity(2);
        for entry in bucket.iter().rev().take(2) {
            names.push(entry.domain.as_str());
        }
        Some(names.join(", "))
    }

    fn evict_expired(&mut self, now: Instant) {
        let mut removed = 0usize;
        self.map.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|e| e.expires_at > now);
            removed += before - bucket.len();
            !bucket.is_empty()
        });
        self.total_entries = self.total_entries.saturating_sub(removed);
    }

    fn evict_one_oldest_bucket(&mut self) {
        if let Some(ip) = self
            .map
            .iter()
            .min_by_key(|(_, b)| b.front().map_or(Instant::now(), |e| e.expires_at))
            .map(|(ip, _)| *ip)
        {
            if let Some(bucket) = self.map.remove(&ip) {
                self.total_entries = self.total_entries.saturating_sub(bucket.len());
            }
        }
    }
}

fn should_skip_domain(domain: &str) -> bool {
    domain.is_empty()
        || domain == "localhost"
        || domain.ends_with(".in-addr.arpa")
        || domain.ends_with(".ip6.arpa")
}

/// Parses `;`-delimited Windows `Microsoft-Windows-DNS-Client` `QueryResults` strings,
/// skipping CNAME entries prefixed with `type:  5 `.
pub fn parse_dns_query_results(results: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for part in results.split(';') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        // Skip CNAME records like "type:  5 cdn.example.com"
        if token.starts_with("type:") {
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            ips.push(ip);
        }
    }
    ips
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cname_and_ipv4_ipv6() {
        let raw = "type:  5 edge.example.com;93.184.215.14;2606:2800:21f:cb07:6820:80da:af6b:8b2c;";
        let ips = parse_dns_query_results(raw);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0], "93.184.215.14".parse::<IpAddr>().unwrap());
        assert_eq!(
            ips[1],
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c"
                .parse::<IpAddr>()
                .unwrap()
        );
    }

    #[test]
    fn ttl_expiry_and_skipped_domains() {
        let mut cache = DnsCache::new(10, 64);
        let t0 = Instant::now();
        let ip: IpAddr = "93.184.215.14".parse().unwrap();

        cache.record("localhost", &[ip], t0);
        cache.record("14.215.184.93.in-addr.arpa.", &[ip], t0);
        assert!(cache.is_empty());

        cache.record("Example.COM.", &[ip], t0);
        assert_eq!(
            cache.lookup(ip, t0 + Duration::from_secs(1)),
            Some("example.com".to_string())
        );
        assert_eq!(cache.lookup(ip, t0 + Duration::from_secs(11)), None);
    }
}

