use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

const STOPWORDS: &[&str] = &[
    "a", "about", "after", "all", "an", "and", "any", "are", "as", "at", "be", "been", "being",
    "but", "by", "can", "check", "checks", "contain", "contains", "could", "day", "days", "did",
    "discuss", "discusses", "do", "does", "during", "explain", "find", "for", "from", "give",
    "had", "happen", "happens", "has", "have", "here", "how", "i", "in", "indicator", "indicators",
    "into", "is", "it", "its", "latest", "like", "list", "look", "me", "mention", "mentions",
    "more", "most", "of", "on", "or", "our", "out", "over", "past", "please", "pulse", "pulses",
    "recent", "regarding", "related", "report", "reports", "search", "show", "shows", "since",
    "some", "summarize", "tell", "than", "that", "the", "their", "them", "there", "these", "they",
    "this", "those", "threat", "threats", "to", "today", "up", "us", "using", "was", "we", "were",
    "what", "when", "where", "which", "who", "why", "with", "would", "you", "your",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractedQuery {
    pub exact_iocs: Vec<String>,
    pub exact_cves: Vec<String>,
    pub exact_attack_ids: Vec<String>,
    pub bm25_terms: Vec<String>,
}

impl ExtractedQuery {
    pub fn is_empty(&self) -> bool {
        self.exact_iocs.is_empty()
            && self.exact_cves.is_empty()
            && self.exact_attack_ids.is_empty()
            && self.bm25_terms.is_empty()
    }
}

pub fn refang_text(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for (from, to) in [
        ("HXXPS://", "https://"),
        ("hxxps://", "https://"),
        ("Hxxps://", "https://"),
        ("HXXP://", "http://"),
        ("hxxp://", "http://"),
        ("Hxxp://", "http://"),
        ("[://]", "://"),
        ("[:]", ":"),
        ("(:)", ":"),
        ("[.]", "."),
        ("(.)", "."),
        ("{.}", "."),
        ("[dot]", "."),
        ("(dot)", "."),
        ("[DOT]", "."),
        ("(DOT)", "."),
        ("[@]", "@"),
        ("[at]", "@"),
        ("[AT]", "@"),
    ] {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

fn strip_surrounding_punct(raw: &str) -> &str {
    raw.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '?' | '!' | '"' | '\'' | '(' | ')' | '<' | '>' | '{' | '}'
        )
    })
    .trim_end_matches('.')
    .trim_start_matches('[')
    .trim_end_matches(']')
}

fn is_valid_ipv4(s: &str) -> bool {
    Ipv4Addr::from_str(s).is_ok()
}

fn is_valid_ipv6(s: &str) -> bool {
    s.contains(':') && Ipv6Addr::from_str(s).is_ok()
}

fn is_hex_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_non_domain_file_ext(tld: &str) -> bool {
    matches!(
        tld,
        "exe" | "dll" | "bin" | "txt" | "ps1" | "bat" | "sh" | "py" | "js" | "zip" | "rar"
            | "pdf" | "doc" | "docx" | "xls" | "xlsx" | "json" | "yaml" | "yml" | "xml" | "csv"
            | "png" | "jpg" | "log" | "sys" | "dat" | "tmp"
    )
}

fn is_likely_domain(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 253
        || s.contains("://")
        || s.contains('/')
        || s.contains('@')
        || s.contains(':')
    {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    if is_non_domain_file_ext(&tld.to_ascii_lowercase()) {
        return false;
    }
    labels.iter().any(|l| l.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn extract_url_host(url_lower: &str) -> Option<&str> {
    let rest = url_lower
        .strip_prefix("https://")
        .or_else(|| url_lower.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    let host_part = authority.rsplit('@').next()?;
    if let Some(bracketed) = host_part.strip_prefix('[') {
        return bracketed.split(']').next();
    }
    Some(host_part.split(':').next().unwrap_or(host_part))
}

fn normalize_cve_token(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    let rest = lower.strip_prefix("cve-")?;
    let (year, id) = rest.split_once('-')?;
    if year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=7).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
    {
        Some(lower)
    } else {
        None
    }
}

fn normalize_attack_id_token(tok: &str) -> Option<String> {
    let lower = tok.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    match bytes[0] {
        b't' => {
            if let Some((base, sub)) = lower[1..].split_once('.') {
                if base.len() == 4
                    && base.bytes().all(|b| b.is_ascii_digit())
                    && sub.len() == 3
                    && sub.bytes().all(|b| b.is_ascii_digit())
                {
                    return Some(lower);
                }
            } else if lower.len() == 5 && bytes[1..].iter().all(|b| b.is_ascii_digit()) {
                return Some(lower);
            }
            None
        }
        b's' | b'g' => {
            if lower.len() == 5 && bytes[1..].iter().all(|b| b.is_ascii_digit()) {
                Some(lower)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn extract_cve_and_attack_ids(text: &str) -> (Vec<String>, Vec<String>) {
    let mut cves = Vec::new();
    let mut cve_seen = HashSet::new();
    let mut attacks = Vec::new();
    let mut atk_seen = HashSet::new();

    for raw in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.') {
        let trimmed = raw.trim_matches(|c: char| c == '-' || c == '.');
        if let Some(cve) = normalize_cve_token(trimmed) {
            if cve_seen.insert(cve.clone()) {
                cves.push(cve);
            }
        } else if let Some(atk) = normalize_attack_id_token(trimmed)
            && atk_seen.insert(atk.clone())
        {
            attacks.push(atk);
        }
    }
    (cves, attacks)
}

pub fn extract_query_entities(raw_query: &str) -> ExtractedQuery {
    let mut exact_iocs = Vec::new();
    let mut exact_cves = Vec::new();
    let mut exact_attack_ids = Vec::new();
    let mut remaining_chunks = Vec::new();

    let mut ioc_seen = HashSet::new();
    let mut cve_seen = HashSet::new();
    let mut atk_seen = HashSet::new();

    for chunk in raw_query.split_whitespace() {
        let refanged = refang_text(chunk);
        let candidate = strip_surrounding_punct(&refanged);
        let lower = candidate.to_ascii_lowercase();

        if lower.is_empty() {
            continue;
        }

        if let Some(cve) = normalize_cve_token(&lower) {
            if cve_seen.insert(cve.clone()) {
                exact_cves.push(cve);
            }
            continue;
        }
        if let Some(atk) = normalize_attack_id_token(&lower) {
            if atk_seen.insert(atk.clone()) {
                exact_attack_ids.push(atk);
            }
            continue;
        }

        if lower.starts_with("http://") || lower.starts_with("https://") {
            if ioc_seen.insert(lower.clone()) {
                exact_iocs.push(lower.clone());
            }
            if let Some(host) = extract_url_host(&lower)
                && !host.is_empty()
                && ioc_seen.insert(host.to_string())
            {
                exact_iocs.push(host.to_string());
            }
            continue;
        }

        if is_valid_ipv4(&lower) || is_valid_ipv6(&lower) || is_hex_hash(&lower) || is_likely_domain(&lower) {
            if ioc_seen.insert(lower.clone()) {
                exact_iocs.push(lower);
            }
            continue;
        }

        // Handle inline CVE/ATT&CK within punctuation or mixed tokens without dropping surrounding text.
        let (inline_cves, inline_atks) = extract_cve_and_attack_ids(chunk);
        for c in inline_cves {
            if cve_seen.insert(c.clone()) {
                exact_cves.push(c);
            }
        }
        for a in inline_atks {
            if atk_seen.insert(a.clone()) {
                exact_attack_ids.push(a);
            }
        }
        remaining_chunks.push(chunk);
    }

    let stopwords: HashSet<&'static str> = STOPWORDS.iter().copied().collect();
    let remainder = remaining_chunks.join(" ");
    let mut bm25_terms = Vec::new();
    for tok in tokenize_text(&remainder) {
        if tok.len() < 2 {
            continue;
        }
        if stopwords.contains(tok.as_str()) {
            continue;
        }
        bm25_terms.push(tok);
    }

    ExtractedQuery {
        exact_iocs,
        exact_cves,
        exact_attack_ids,
        bm25_terms,
    }
}

pub fn tokenize_text(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();

    for ch in input.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
        } else if !current.is_empty() {
            tokens.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn count_term_frequencies(tokens: &[String]) -> HashMap<String, u32> {
    let mut counts = HashMap::with_capacity(tokens.len());
    for t in tokens {
        *counts.entry(t.clone()).or_insert(0) += 1;
    }
    counts
}
