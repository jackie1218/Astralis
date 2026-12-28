//! Fast domain-suffix and URL-pattern tracker/malware content blocker.
//!
//! Supports hosts-file rules (`0.0.0.0 tracker.example`), Adblock domain rules
//! (`||tracker.example^`), exception rules (`@@||allowed.example^`), optional
//! `$third-party` / `$~third-party` modifiers, and substring/wildcard path patterns.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::https::{is_exempt_scheme, normalize_host};

/// Default built-in privacy, tracker, telemetry, and test-malware blocklist.
pub const DEFAULT_BLOCKLIST_RULES: &str = r#"
! Astralis Default Privacy, Tracker & Malware Protection Rules
! Ad & Cross-Site Tracking Networks
||doubleclick.net^
||googlesyndication.com^
||googleadservices.com^
||google-analytics.com^
||googletagmanager.com^
||analytics.google.com^
||pagead2.googlesyndication.com^
||adservice.google.com^
||connect.facebook.net^
||pixel.facebook.com^
||an.facebook.com^
||analytics.tiktok.com^
||ads.tiktok.com^
||bat.bing.com^
||ads.linkedin.com^
||px.ads.linkedin.com^
||snap.licdn.com^
||ads.twitter.com^
||analytics.twitter.com^
||static.ads-twitter.com^
||ads.pinterest.com^
||ct.pinterest.com^
||ads.reddit.com^
||events.redditmedia.com^
||amazon-adsystem.com^
||aax.amazon-adsystem.com^
||criteo.com^
||criteo.net^
||outbrain.com^
||taboola.com^
||adnxs.com^
||rubiconproject.com^
||pubmatic.com^
||openx.net^
||casalemedia.com^
||adsrvr.org^
||moatads.com^
||demdex.net^
||omtrdc.net^
||krxd.net^
||bluekai.com^
||exelator.com^
||scorecardresearch.com^
||quantserve.com^
||bidswitch.net^
||tapad.com^
||sharethrough.com^
||indexww.com^
||33across.com^
||zedo.com^

! Session Replay, Telemetry & Fingerprinting Trackers
||hotjar.com^
||static.hotjar.com^
||fullstory.com^
||rs.fullstory.com^
||mixpanel.com^
||api.mixpanel.com^
||segment.io^
||cdn.segment.com^
||api.segment.io^
||amplitude.com^
||api.amplitude.com^
||clarity.ms^
||mouseflow.com^
||crazyegg.com^
||luckyorange.com^
||newrelic.com^
||bam.nr-data.net^
||browser.sentry-cdn.com^

! Cryptomining & Known Malware Test Domains
0.0.0.0 coinhive.com
0.0.0.0 coin-hive.com
0.0.0.0 authedmine.com
0.0.0.0 cryptoloot.pro
0.0.0.0 webminepool.com
0.0.0.0 malware.testing.google.test
0.0.0.0 testsafebrowsing.appspot.com

! Common Tracking Script & Pixel Paths
/pagead/js/adsbygoogle.js
/gtag/js?id=
/fbevents.js
/tr/?id=
"#;

/// Decision produced by [`ContentBlocker::should_block`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockDecision {
    /// Request is allowed.
    Allow,
    /// Request is blocked by `matched_rule`.
    Block {
        /// The original filter rule text that matched the request.
        matched_rule: String,
    },
}

/// Summary statistics returned by [`ContentBlocker::load_rules_str`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadRulesStats {
    /// Number of blocking domain rules added.
    pub domain_rules: usize,
    /// Number of blocking URL/path pattern rules added.
    pub pattern_rules: usize,
    /// Number of exception (`@@`) rules added.
    pub exception_rules: usize,
    /// Number of comment, metadata, or unsupported lines skipped.
    pub skipped_lines: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartyFilter {
    Any,
    ThirdPartyOnly,
    FirstPartyOnly,
}

impl PartyFilter {
    fn matches(self, is_third_party: Option<bool>) -> bool {
        match self {
            Self::Any => true,
            Self::ThirdPartyOnly => is_third_party == Some(true),
            Self::FirstPartyOnly => is_third_party != Some(true),
        }
    }
}

#[derive(Debug, Clone)]
struct DomainRule {
    original: String,
    party: PartyFilter,
}

#[derive(Debug, Clone)]
struct PatternRule {
    original: String,
    /// Optional domain anchor for rules like `||example.com/ads/pixel.js^`.
    domain_anchor: Option<String>,
    /// Fast literal substring when no wildcard/separator regex is required.
    literal_lower: Option<String>,
    /// Compiled case-insensitive regex for wildcard (`*`) or separator (`^`) patterns.
    regex: Option<Regex>,
    party: PartyFilter,
}

impl PatternRule {
    fn matches(&self, url: &Url, url_lower: &str, is_third_party: Option<bool>) -> bool {
        if !self.party.matches(is_third_party) {
            return false;
        }
        if let Some(anchor) = &self.domain_anchor {
            let Some(host) = url.host_str() else {
                return false;
            };
            let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
            if !host_matches_domain(&host_lower, anchor) {
                return false;
            }
        }
        if let Some(lit) = &self.literal_lower {
            return url_lower.contains(lit.as_str());
        }
        if let Some(re) = &self.regex {
            return re.is_match(url_lower);
        }
        false
    }
}

#[derive(Debug, Default)]
struct BlockerRules {
    blocked_domains: HashMap<String, Vec<DomainRule>>,
    exception_domains: HashMap<String, Vec<DomainRule>>,
    blocked_patterns: Vec<PatternRule>,
    exception_patterns: Vec<PatternRule>,
    allowed_page_hosts: HashSet<String>,
}

/// Fast, thread-safe content blocker for ads, trackers, cryptominers, and malware URLs.
#[derive(Debug)]
pub struct ContentBlocker {
    enabled: AtomicBool,
    blocked_count: AtomicU64,
    rules: RwLock<BlockerRules>,
}

impl Default for ContentBlocker {
    fn default() -> Self {
        Self::with_default_rules()
    }
}

impl ContentBlocker {
    /// Creates an empty content blocker with no rules loaded.
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            blocked_count: AtomicU64::new(0),
            rules: RwLock::new(BlockerRules::default()),
        }
    }

    /// Creates a content blocker pre-populated with Astralis's built-in privacy,
    /// tracker, telemetry, and malware protection list.
    pub fn with_default_rules() -> Self {
        let blocker = Self::new();
        blocker.load_rules_str(DEFAULT_BLOCKLIST_RULES);
        blocker
    }

    /// Enables or disables content blocking globally.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Returns `true` if content blocking is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Returns the total number of requests blocked since creation (or last reset).
    pub fn blocked_count(&self) -> u64 {
        self.blocked_count.load(Ordering::Relaxed)
    }

    /// Resets the atomic blocked request counter to zero.
    pub fn reset_blocked_count(&self) {
        self.blocked_count.store(0, Ordering::Relaxed);
    }

    /// Returns the total number of loaded blocking and exception rules.
    pub fn rule_count(&self) -> usize {
        let rules = self.rules.read();
        let dom_block: usize = rules.blocked_domains.values().map(Vec::len).sum();
        let dom_allow: usize = rules.exception_domains.values().map(Vec::len).sum();
        dom_block + dom_allow + rules.blocked_patterns.len() + rules.exception_patterns.len()
    }

    /// Temporarily disables blocking for all requests initiated from `host`
    /// (e.g., user clicked "Disable Shields for this site").
    pub fn allow_page_host(&self, host: &str) {
        if let Ok(normalized) = normalize_host(host) {
            self.rules.write().allowed_page_hosts.insert(normalized);
        }
    }

    /// Re-enables blocking for `host`. Returns `true` if `host` was previously allowlisted.
    pub fn remove_allowed_page_host(&self, host: &str) -> bool {
        if let Ok(normalized) = normalize_host(host) {
            self.rules.write().allowed_page_hosts.remove(&normalized)
        } else {
            false
        }
    }

    /// Parses and appends filter rules from text.
    ///
    /// Supported syntaxes:
    /// - Hosts-file lines: `0.0.0.0 tracker.example`, `127.0.0.1 ads.example`
    /// - Adblock domain rules: `||tracker.example^` (with optional `$third-party` / `$~third-party`)
    /// - Exception rules: `@@||allowed.example^`, `@@/allowed/path`
    /// - Substring / path / wildcard patterns: `/tracking/pixel.js`, `*ads*.js`
    pub fn load_rules_str(&self, input: &str) -> LoadRulesStats {
        let mut stats = LoadRulesStats::default();
        let mut rules = self.rules.write();

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('!')
                || line.starts_with('#')
                || (line.starts_with('[') && line.ends_with(']'))
            {
                stats.skipped_lines += 1;
                continue;
            }

            // Skip cosmetic/element-hiding rules (`##`, `#@#`, `#?#`) which are CSS-only.
            if line.contains("##") || line.contains("#@#") || line.contains("#?#") {
                stats.skipped_lines += 1;
                continue;
            }

            // 1. Check hosts-file syntax (`0.0.0.0 domain1 domain2 # comment`).
            if let Some(hosts) = parse_hosts_line(line) {
                for domain in hosts {
                    if !is_localhost_entry(&domain) {
                        rules
                            .blocked_domains
                            .entry(domain)
                            .or_default()
                            .push(DomainRule {
                                original: line.to_string(),
                                party: PartyFilter::Any,
                            });
                        stats.domain_rules += 1;
                    }
                }
                continue;
            }

            // 2. Check exception prefix (`@@`).
            let (is_exception, body) = match line.strip_prefix("@@") {
                Some(rest) => (true, rest),
                None => (false, line),
            };

            // Split optional Adblock options after `$` (ignoring regex rules `/.../`).
            let (pattern_part, party) = split_rule_options(body);
            if pattern_part.is_empty() {
                stats.skipped_lines += 1;
                continue;
            }

            // 3. Adblock domain-anchored rules (`||...`).
            if let Some(after_anchor) = pattern_part.strip_prefix("||") {
                if let Some(domain) = parse_pure_domain_rule(after_anchor) {
                    let rule = DomainRule {
                        original: line.to_string(),
                        party,
                    };
                    if is_exception {
                        rules
                            .exception_domains
                            .entry(domain)
                            .or_default()
                            .push(rule);
                        stats.exception_rules += 1;
                    } else {
                        rules
                            .blocked_domains
                            .entry(domain)
                            .or_default()
                            .push(rule);
                        stats.domain_rules += 1;
                    }
                    continue;
                }

                // Domain anchor + path/wildcard pattern (e.g., `||example.com/ads/*`).
                if let Some((dom, path_pat)) = split_domain_and_path(after_anchor)
                    && let Some(pat_rule) = compile_pattern_rule(
                        line.to_string(),
                        Some(dom),
                        path_pat,
                        party,
                    )
                {
                    if is_exception {
                        rules.exception_patterns.push(pat_rule);
                        stats.exception_rules += 1;
                    } else {
                        rules.blocked_patterns.push(pat_rule);
                        stats.pattern_rules += 1;
                    }
                    continue;
                }
            }

            // 4. General substring / path / wildcard URL pattern.
            if let Some(pat_rule) =
                compile_pattern_rule(line.to_string(), None, pattern_part, party)
            {
                if is_exception {
                    rules.exception_patterns.push(pat_rule);
                    stats.exception_rules += 1;
                } else {
                    rules.blocked_patterns.push(pat_rule);
                    stats.pattern_rules += 1;
                }
            } else {
                stats.skipped_lines += 1;
            }
        }

        stats
    }

    /// Evaluates whether `url` (optionally requested from `page_origin`) should be blocked.
    ///
    /// Increments the atomic [`Self::blocked_count`] counter whenever a request is blocked.
    pub fn should_block(&self, url: &Url, page_origin: Option<&Url>) -> BlockDecision {
        if !self.enabled.load(Ordering::Relaxed) {
            return BlockDecision::Allow;
        }

        if is_exempt_scheme(url.scheme()) {
            return BlockDecision::Allow;
        }

        let rules = self.rules.read();

        // Respect per-site user allowlist.
        if let Some(page) = page_origin
            && let Some(page_host) = page.host_str().and_then(|h| normalize_host(h).ok())
            && rules.allowed_page_hosts.contains(&page_host)
        {
            return BlockDecision::Allow;
        }

        let is_third_party = page_origin.and_then(|page| compute_third_party(url, page));
        let host_lower = url
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase());
        let url_lower = url.as_str().to_ascii_lowercase();

        // 1. Check domain exceptions (O(label count)).
        if let Some(host) = host_lower.as_deref()
            && find_matching_domain_rule(&rules.exception_domains, host, is_third_party).is_some()
        {
            return BlockDecision::Allow;
        }

        // 2. Check pattern exceptions.
        if rules
            .exception_patterns
            .iter()
            .any(|p| p.matches(url, &url_lower, is_third_party))
        {
            return BlockDecision::Allow;
        }

        // 3. Check blocked domains (O(label count)).
        if let Some(host) = host_lower.as_deref()
            && let Some(matched) =
                find_matching_domain_rule(&rules.blocked_domains, host, is_third_party)
        {
            self.blocked_count.fetch_add(1, Ordering::Relaxed);
            return BlockDecision::Block {
                matched_rule: matched.original.clone(),
            };
        }

        // 4. Check blocked URL/path patterns.
        for pattern in &rules.blocked_patterns {
            if pattern.matches(url, &url_lower, is_third_party) {
                self.blocked_count.fetch_add(1, Ordering::Relaxed);
                return BlockDecision::Block {
                    matched_rule: pattern.original.clone(),
                };
            }
        }

        BlockDecision::Allow
    }
}

fn parse_hosts_line(line: &str) -> Option<Vec<String>> {
    let without_comment = line.split('#').next()?.trim();
    let mut parts = without_comment.split_whitespace();
    let first = parts.next()?;
    if !matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return None;
    }
    let hosts: Vec<String> = parts
        .filter_map(|token| normalize_host(token).ok())
        .collect();
    if hosts.is_empty() {
        None
    } else {
        Some(hosts)
    }
}

fn is_localhost_entry(host: &str) -> bool {
    matches!(
        host,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
    )
}

fn split_rule_options(body: &str) -> (&str, PartyFilter) {
    let Some((pattern, options_str)) = body.rsplit_once('$') else {
        return (body, PartyFilter::Any);
    };

    // Only treat `$` as Adblock option separator if options look like valid option keywords.
    let mut party = PartyFilter::Any;
    let mut valid_opts = false;
    for opt in options_str.split(',') {
        let opt_lower = opt.trim().to_ascii_lowercase();
        match opt_lower.as_str() {
            "third-party" | "3p" => {
                party = PartyFilter::ThirdPartyOnly;
                valid_opts = true;
            }
            "~third-party" | "1p" | "first-party" => {
                party = PartyFilter::FirstPartyOnly;
                valid_opts = true;
            }
            "script" | "image" | "stylesheet" | "xmlhttprequest" | "xhr" | "subdocument"
            | "document" | "font" | "media" | "ping" | "websocket" | "other" | "important"
            | "match-case" => {
                valid_opts = true;
            }
            s if s.starts_with('~') || s.starts_with("domain=") => {
                valid_opts = true;
            }
            _ => {}
        }
    }

    if valid_opts {
        (pattern, party)
    } else {
        (body, PartyFilter::Any)
    }
}

fn parse_pure_domain_rule(after_anchor: &str) -> Option<String> {
    let trimmed = after_anchor.strip_suffix('^').unwrap_or(after_anchor);
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('*')
        || trimmed.contains('^')
        || trimmed.contains('?')
    {
        return None;
    }
    normalize_host(trimmed).ok()
}

fn split_domain_and_path(after_anchor: &str) -> Option<(String, &str)> {
    let slash_idx = after_anchor.find('/')?;
    let domain_part = &after_anchor[..slash_idx];
    let path_part = &after_anchor[slash_idx..];
    if domain_part.contains('*') || domain_part.contains('^') {
        return None;
    }
    let normalized = normalize_host(domain_part).ok()?;
    Some((normalized, path_part))
}

fn compile_pattern_rule(
    original: String,
    domain_anchor: Option<String>,
    pattern: &str,
    party: PartyFilter,
) -> Option<PatternRule> {
    let lower = pattern.to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }

    if !lower.contains('*') && !lower.contains('^') && !lower.starts_with('|') && !lower.ends_with('|')
    {
        return Some(PatternRule {
            original,
            domain_anchor,
            literal_lower: Some(lower),
            regex: None,
            party,
        });
    }

    // Translate Adblock wildcard `*`, separator `^`, and start/end `|` anchors into a regex.
    let mut regex_str = String::with_capacity(lower.len() * 2);
    let mut chars = lower.chars().peekable();

    if chars.peek() == Some(&'|') {
        chars.next();
        regex_str.push('^');
    }

    let mut anchor_end = false;
    let remaining: String = chars.collect();
    let core = match remaining.strip_suffix('|') {
        Some(stripped) => {
            anchor_end = true;
            stripped
        }
        None => remaining.as_str(),
    };

    for ch in core.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '^' => regex_str.push_str("(?:[^a-zA-Z0-9_.%-]|$)"),
            other => regex_str.push_str(&regex::escape(&other.to_string())),
        }
    }

    if anchor_end {
        regex_str.push('$');
    }

    let compiled = Regex::new(&regex_str).ok()?;
    Some(PatternRule {
        original,
        domain_anchor,
        literal_lower: None,
        regex: Some(compiled),
        party,
    })
}

fn host_matches_domain(host_lower: &str, domain_lower: &str) -> bool {
    if host_lower == domain_lower {
        return true;
    }
    host_lower
        .strip_suffix(domain_lower)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

fn find_matching_domain_rule<'a>(
    map: &'a HashMap<String, Vec<DomainRule>>,
    host_lower: &str,
    is_third_party: Option<bool>,
) -> Option<&'a DomainRule> {
    let mut candidate = host_lower;
    loop {
        if let Some(rules) = map.get(candidate)
            && let Some(matched) = rules.iter().find(|r| r.party.matches(is_third_party))
        {
            return Some(matched);
        }
        match candidate.split_once('.') {
            Some((_, rest)) if !rest.is_empty() => candidate = rest,
            _ => return None,
        }
    }
}

fn compute_third_party(request_url: &Url, page_origin: &Url) -> Option<bool> {
    let req_host = request_url
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let page_host = page_origin
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();

    Some(registrable_domain(&req_host) != registrable_domain(&page_host))
}

/// Lightweight registrable-domain (eTLD+1) heuristic supporting common multi-part suffixes.
fn registrable_domain(host: &str) -> &str {
    if host.parse::<std::net::IpAddr>().is_ok()
        || (host.starts_with('[') && host.ends_with(']'))
    {
        return host;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() <= 2 {
        return host;
    }
    let last_two = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let take = if matches!(
        last_two.as_str(),
        "co.uk" | "org.uk" | "gov.uk" | "ac.uk" | "com.au" | "net.au" | "co.jp" | "com.br" | "co.in"
    ) && parts.len() >= 3
    {
        3
    } else {
        2
    };
    let start_idx = parts.len() - take;
    // Compute byte offset of `parts[start_idx]` within `host`.
    let offset: usize = parts[..start_idx].iter().map(|p| p.len() + 1).sum();
    &host[offset..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_block_known_trackers_and_malware() {
        let blocker = ContentBlocker::with_default_rules();
        assert!(blocker.rule_count() >= 50);

        let page = Url::parse("https://news.example.com/article").unwrap();
        let tracker = Url::parse("https://www.google-analytics.com/analytics.js").unwrap();
        let malware = Url::parse("https://malware.testing.google.test/testing/malware/").unwrap();
        let benign = Url::parse("https://news.example.com/assets/app.js").unwrap();

        assert!(matches!(
            blocker.should_block(&tracker, Some(&page)),
            BlockDecision::Block { .. }
        ));
        assert!(matches!(
            blocker.should_block(&malware, Some(&page)),
            BlockDecision::Block { .. }
        ));
        assert_eq!(
            blocker.should_block(&benign, Some(&page)),
            BlockDecision::Allow
        );
        assert_eq!(blocker.blocked_count(), 2);
    }

    #[test]
    fn supports_hosts_adblock_exceptions_and_patterns() {
        let blocker = ContentBlocker::new();
        let stats = blocker.load_rules_str(
            r#"
            ! Comment line
            # Another comment
            0.0.0.0 bad-host.example
            ||tracker.example^
            @@||allowed.tracker.example^
            /tracking/pixel.gif
            ||cdn.example.net/ads/*.js^
            ||thirdparty-only.example^$third-party
            "#,
        );
        assert_eq!(stats.domain_rules, 3);
        assert_eq!(stats.exception_rules, 1);
        assert_eq!(stats.pattern_rules, 2);

        let page = Url::parse("https://mysite.org/").unwrap();

        // Hosts rule matches exact and subdomain.
        let hosts_hit = Url::parse("https://sub.bad-host.example/x").unwrap();
        assert!(matches!(
            blocker.should_block(&hosts_hit, Some(&page)),
            BlockDecision::Block { .. }
        ));

        // Adblock domain rule blocks subdomain...
        let blocked_sub = Url::parse("https://metrics.tracker.example/hit").unwrap();
        assert!(matches!(
            blocker.should_block(&blocked_sub, Some(&page)),
            BlockDecision::Block { .. }
        ));

        // ...but exception rule overrides it!
        let allowed_sub = Url::parse("https://allowed.tracker.example/ok").unwrap();
        assert_eq!(
            blocker.should_block(&allowed_sub, Some(&page)),
            BlockDecision::Allow
        );

        // Substring path pattern matches on any host.
        let pixel = Url::parse("https://any.example/tracking/pixel.gif?id=9").unwrap();
        assert!(matches!(
            blocker.should_block(&pixel, Some(&page)),
            BlockDecision::Block { .. }
        ));

        // Domain + wildcard path rule matches.
        let wildcard = Url::parse("https://static.cdn.example.net/ads/banner.js?v=1").unwrap();
        assert!(matches!(
            blocker.should_block(&wildcard, Some(&page)),
            BlockDecision::Block { .. }
        ));

        // $third-party rule allows first-party and blocks third-party.
        let tp_url = Url::parse("https://api.thirdparty-only.example/ping").unwrap();
        let same_site_page = Url::parse("https://www.thirdparty-only.example/home").unwrap();
        assert_eq!(
            blocker.should_block(&tp_url, Some(&same_site_page)),
            BlockDecision::Allow
        );
        assert!(matches!(
            blocker.should_block(&tp_url, Some(&page)),
            BlockDecision::Block { .. }
        ));
    }

    #[test]
    fn site_allowlist_and_disable_toggle_work() {
        let blocker = ContentBlocker::with_default_rules();
        let page = Url::parse("https://trusted.example/").unwrap();
        let tracker = Url::parse("https://doubleclick.net/ad.js").unwrap();

        assert!(matches!(
            blocker.should_block(&tracker, Some(&page)),
            BlockDecision::Block { .. }
        ));

        blocker.allow_page_host("trusted.example");
        assert_eq!(
            blocker.should_block(&tracker, Some(&page)),
            BlockDecision::Allow
        );

        blocker.remove_allowed_page_host("trusted.example");
        blocker.set_enabled(false);
        assert_eq!(
            blocker.should_block(&tracker, Some(&page)),
            BlockDecision::Allow
        );
    }

    #[test]
    fn handles_multihost_lines_pattern_exceptions_and_atomic_counter() {
        use std::sync::Arc;
        use std::thread;

        let blocker = Arc::new(ContentBlocker::new());
        blocker.load_rules_str(
            r#"
            127.0.0.1 localhost
            0.0.0.0 alpha.bad beta.bad # inline comment
            /tracking/beacon.js
            @@/tracking/beacon.js?safe=1
            "#,
        );

        // Localhost in hosts file must be ignored.
        assert_eq!(
            blocker.should_block(&Url::parse("http://localhost/").unwrap(), None),
            BlockDecision::Allow
        );

        // Internal schemes are never blocked even if pattern matches.
        assert_eq!(
            blocker.should_block(
                &Url::parse("astralis://settings/tracking/beacon.js").unwrap(),
                None
            ),
            BlockDecision::Allow
        );

        // Exception pattern overrides blocking pattern.
        assert_eq!(
            blocker.should_block(
                &Url::parse("https://site.example/tracking/beacon.js?safe=1").unwrap(),
                None
            ),
            BlockDecision::Allow
        );
        assert!(matches!(
            blocker.should_block(
                &Url::parse("https://site.example/tracking/beacon.js?id=99").unwrap(),
                None
            ),
            BlockDecision::Block { .. }
        ));

        blocker.reset_blocked_count();
        assert_eq!(blocker.blocked_count(), 0);

        // Concurrent requests across threads update atomic counter accurately.
        let mut handles = Vec::new();
        for i in 0..4 {
            let b = Arc::clone(&blocker);
            handles.push(thread::spawn(move || {
                let target = if i % 2 == 0 {
                    Url::parse("https://sub.alpha.bad/x").unwrap()
                } else {
                    Url::parse("https://beta.bad/y").unwrap()
                };
                for _ in 0..25 {
                    assert!(matches!(
                        b.should_block(&target, None),
                        BlockDecision::Block { .. }
                    ));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(blocker.blocked_count(), 100);
    }
}
