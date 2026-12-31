use std::collections::{HashMap, HashSet};
use std::fs;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::text::{
    count_term_frequencies, extract_cve_and_attack_ids, extract_query_entities, refang_text,
    tokenize_text,
};

pub const BM25_K1: f64 = 1.2;
pub const BM25_B: f64 = 0.75;
pub const NAME_WEIGHT: f64 = 3.0;
pub const TAGS_WEIGHT: f64 = 2.0;
pub const DESCRIPTION_WEIGHT: f64 = 1.0;
pub const MAX_RESULTS: usize = 3;
pub const MAX_SNIPPET_CHARS: usize = 320;

#[derive(Debug, Clone)]
pub struct PulseInput {
    pub id: String,
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub targeted_countries: Vec<String>,
    pub industries: Vec<String>,
    pub malware_families: Vec<String>,
    pub attack_ids: Vec<String>,
    pub adversary: String,
    pub modified_epoch: i64,
    pub modified_iso: String,
    pub indicators: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RetrieveRequest {
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub industry: String,
    #[serde(default)]
    pub modified_from: String,
    #[serde(default)]
    pub modified_to: String,
    #[serde(default)]
    pub sort_by: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RetrieveHit {
    pub pulse_id: String,
    pub name: String,
    pub modified: String,
    pub snippet: String,
    pub matched_on: Vec<String>,
    pub matched_iocs: Vec<String>,
    pub matched_cves: Vec<String>,
    pub matched_attack_ids: Vec<String>,
    pub tags: Vec<String>,
    pub targeted_countries: Vec<String>,
    pub industries: Vec<String>,
    pub malware_families: Vec<String>,
    pub attack_ids: Vec<String>,
    pub adversary: String,
    pub score: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetrieveResponse {
    pub results: Vec<RetrieveHit>,
    pub total_candidates: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct IndexStats {
    pub pulses_indexed: usize,
    pub indicators_indexed: usize,
    pub build_duration_ms: u128,
    pub estimated_index_bytes: usize,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone)]
struct StoredDoc {
    id: String,
    name: String,
    description: String,
    tags: Vec<String>,
    tags_lower: HashSet<String>,
    targeted_countries: Vec<String>,
    countries_lower: HashSet<String>,
    industries: Vec<String>,
    industries_lower: HashSet<String>,
    malware_families: Vec<String>,
    attack_ids: Vec<String>,
    adversary: String,
    modified_epoch: i64,
    modified_iso: String,
    name_len: u32,
    tags_len: u32,
    desc_len: u32,
}

#[derive(Debug, Clone, Copy)]
struct FieldPosting {
    doc_id: usize,
    tf: u32,
}

#[derive(Debug)]
pub struct SearchIndex {
    docs: Vec<StoredDoc>,
    avg_name_len: f64,
    avg_tags_len: f64,
    avg_desc_len: f64,
    doc_freq: HashMap<String, usize>,
    name_postings: HashMap<String, Vec<FieldPosting>>,
    tags_postings: HashMap<String, Vec<FieldPosting>>,
    desc_postings: HashMap<String, Vec<FieldPosting>>,
    exact_iocs: HashMap<String, Vec<usize>>,
    exact_cves: HashMap<String, Vec<usize>>,
    exact_attack_ids: HashMap<String, Vec<usize>>,
    stats: IndexStats,
}

impl SearchIndex {
    pub fn build(pulses: Vec<PulseInput>) -> Self {
        let start = Instant::now();
        let n = pulses.len();

        let mut docs = Vec::with_capacity(n);
        let mut doc_freq: HashMap<String, usize> = HashMap::new();
        let mut name_postings: HashMap<String, Vec<FieldPosting>> = HashMap::new();
        let mut tags_postings: HashMap<String, Vec<FieldPosting>> = HashMap::new();
        let mut desc_postings: HashMap<String, Vec<FieldPosting>> = HashMap::new();
        let mut exact_iocs: HashMap<String, Vec<usize>> = HashMap::new();
        let mut exact_cves: HashMap<String, Vec<usize>> = HashMap::new();
        let mut exact_attack_ids: HashMap<String, Vec<usize>> = HashMap::new();

        let mut total_name_len: u64 = 0;
        let mut total_tags_len: u64 = 0;
        let mut total_desc_len: u64 = 0;
        let mut total_indicators: usize = 0;

        for (doc_id, p) in pulses.into_iter().enumerate() {
            let mut name_text = p.name.clone();
            if !p.adversary.trim().is_empty() {
                name_text.push(' ');
                name_text.push_str(p.adversary.trim());
            }
            let name_tokens = tokenize_text(&name_text);
            let mut tags_combined = p.tags.join(" ");
            if !p.malware_families.is_empty() {
                tags_combined.push(' ');
                tags_combined.push_str(&p.malware_families.join(" "));
            }
            let tags_tokens = tokenize_text(&tags_combined);
            let desc_tokens = tokenize_text(&p.description);

            let name_len = name_tokens.len() as u32;
            let tags_len = tags_tokens.len() as u32;
            let desc_len = desc_tokens.len() as u32;

            total_name_len += u64::from(name_len);
            total_tags_len += u64::from(tags_len);
            total_desc_len += u64::from(desc_len);

            let name_tf = count_term_frequencies(&name_tokens);
            let tags_tf = count_term_frequencies(&tags_tokens);
            let desc_tf = count_term_frequencies(&desc_tokens);

            let mut vocab_seen: HashSet<String> = HashSet::with_capacity(
                name_tf.len() + tags_tf.len() + desc_tf.len(),
            );

            for (term, tf) in name_tf {
                vocab_seen.insert(term.clone());
                name_postings
                    .entry(term)
                    .or_default()
                    .push(FieldPosting { doc_id, tf });
            }
            for (term, tf) in tags_tf {
                vocab_seen.insert(term.clone());
                tags_postings
                    .entry(term)
                    .or_default()
                    .push(FieldPosting { doc_id, tf });
            }
            for (term, tf) in desc_tf {
                vocab_seen.insert(term.clone());
                desc_postings
                    .entry(term)
                    .or_default()
                    .push(FieldPosting { doc_id, tf });
            }
            for term in vocab_seen {
                *doc_freq.entry(term).or_insert(0) += 1;
            }

            // Index exact CVEs and ATT&CK IDs extracted from name, description, tags, and attack_ids.
            let mut doc_cves = HashSet::new();
            let mut doc_attacks = HashSet::new();

            for src in [&p.name, &p.description] {
                let (cves, atks) = extract_cve_and_attack_ids(src);
                doc_cves.extend(cves);
                doc_attacks.extend(atks);
            }
            for tag in &p.tags {
                let (cves, atks) = extract_cve_and_attack_ids(tag);
                doc_cves.extend(cves);
                doc_attacks.extend(atks);
            }
            for atk in &p.attack_ids {
                let trimmed = atk.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    doc_attacks.insert(trimmed);
                }
            }
            for cve in doc_cves {
                exact_cves.entry(cve).or_default().push(doc_id);
            }
            for atk in doc_attacks {
                exact_attack_ids.entry(atk).or_default().push(doc_id);
            }

            // Index active IOCs (plus URL hostnames for convenient host lookups).
            let mut doc_iocs = HashSet::new();
            for raw_ind in p.indicators {
                let trimmed = refang_text(&raw_ind).to_ascii_lowercase();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(host) = extract_url_host_simple(&trimmed)
                    && !host.is_empty()
                {
                    doc_iocs.insert(host.to_string());
                }
                doc_iocs.insert(trimmed);
            }
            total_indicators += doc_iocs.len();
            for ioc in doc_iocs {
                exact_iocs.entry(ioc).or_default().push(doc_id);
            }

            let tags_lower: HashSet<String> = p
                .tags
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let countries_lower: HashSet<String> = p
                .targeted_countries
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let industries_lower: HashSet<String> = p
                .industries
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();

            docs.push(StoredDoc {
                id: p.id,
                name: p.name,
                description: p.description,
                tags: p.tags,
                tags_lower,
                targeted_countries: p.targeted_countries,
                countries_lower,
                industries: p.industries,
                industries_lower,
                malware_families: p.malware_families,
                attack_ids: p.attack_ids,
                adversary: p.adversary,
                modified_epoch: p.modified_epoch,
                modified_iso: p.modified_iso,
                name_len,
                tags_len,
                desc_len,
            });
        }

        let denom = n.max(1) as f64;
        let avg_name_len = (total_name_len as f64 / denom).max(1.0);
        let avg_tags_len = (total_tags_len as f64 / denom).max(1.0);
        let avg_desc_len = (total_desc_len as f64 / denom).max(1.0);

        let estimated_index_bytes = estimate_bytes(
            &docs,
            &doc_freq,
            &name_postings,
            &tags_postings,
            &desc_postings,
            &exact_iocs,
            &exact_cves,
            &exact_attack_ids,
        );

        let stats = IndexStats {
            pulses_indexed: docs.len(),
            indicators_indexed: total_indicators,
            build_duration_ms: start.elapsed().as_millis(),
            estimated_index_bytes,
            rss_bytes: read_process_rss_bytes(),
        };

        Self {
            docs,
            avg_name_len,
            avg_tags_len,
            avg_desc_len,
            doc_freq,
            name_postings,
            tags_postings,
            desc_postings,
            exact_iocs,
            exact_cves,
            exact_attack_ids,
            stats,
        }
    }

    pub fn stats(&self) -> IndexStats {
        self.stats
    }

    pub fn search(&self, req: &RetrieveRequest) -> Result<RetrieveResponse, String> {
        let from_epoch = parse_filter_date_epoch(req.modified_from.trim(), false)?;
        let to_epoch = parse_filter_date_epoch(req.modified_to.trim(), true)?;
        if let (Some(f), Some(t)) = (from_epoch, to_epoch)
            && f > t
        {
            return Err("modified_from must be <= modified_to".to_string());
        }

        let country_filter = req.country.trim().to_ascii_lowercase();
        let industry_filter = req.industry.trim().to_ascii_lowercase();
        let sort_recent = req.sort_by.trim().eq_ignore_ascii_case("recent");

        let extracted = extract_query_entities(&req.query);
        let has_date_or_meta_filter = from_epoch.is_some()
            || to_epoch.is_some()
            || !country_filter.is_empty()
            || !industry_filter.is_empty();
        if self.docs.is_empty() || (extracted.is_empty() && !(sort_recent || has_date_or_meta_filter)) {
            return Ok(RetrieveResponse {
                results: Vec::new(),
                total_candidates: 0,
            });
        }

        // Handle pure recency or date/metadata listing (no search terms left after parsing).
        if extracted.is_empty() {
            let mut filtered: Vec<usize> = self
                .docs
                .iter()
                .enumerate()
                .filter(|(_, doc)| {
                    (country_filter.is_empty() || doc.countries_lower.contains(&country_filter))
                        && (industry_filter.is_empty()
                            || doc.industries_lower.contains(&industry_filter))
                        && from_epoch.map_or(true, |min_e| doc.modified_epoch >= min_e)
                        && to_epoch.map_or(true, |max_e| doc.modified_epoch <= max_e)
                })
                .map(|(idx, _)| idx)
                .collect();
            let total_candidates = filtered.len();
            filtered.sort_by(|&a, &b| {
                self.docs[b]
                    .modified_epoch
                    .cmp(&self.docs[a].modified_epoch)
                    .then_with(|| self.docs[a].id.cmp(&self.docs[b].id))
            });
            let results = filtered
                .into_iter()
                .take(MAX_RESULTS)
                .map(|doc_id| {
                    let doc = &self.docs[doc_id];
                    RetrieveHit {
                        pulse_id: doc.id.clone(),
                        name: doc.name.clone(),
                        modified: doc.modified_iso.clone(),
                        snippet: build_snippet(&doc.description, &[], MAX_SNIPPET_CHARS),
                        matched_on: vec!["recency".to_string()],
                        matched_iocs: vec![],
                        matched_cves: vec![],
                        matched_attack_ids: vec![],
                        tags: doc.tags.iter().take(8).cloned().collect(),
                        targeted_countries: doc.targeted_countries.iter().take(8).cloned().collect(),
                        industries: doc.industries.iter().take(8).cloned().collect(),
                        malware_families: doc.malware_families.iter().take(8).cloned().collect(),
                        attack_ids: doc.attack_ids.iter().take(10).cloned().collect(),
                        adversary: doc.adversary.clone(),
                        score: 0.0,
                    }
                })
                .collect();
            return Ok(RetrieveResponse {
                results,
                total_candidates,
            });
        }

        let mut exact_hits: HashMap<usize, usize> = HashMap::new();
        let mut match_reasons: HashMap<usize, HashSet<&'static str>> = HashMap::new();
        let mut matched_iocs_map: HashMap<usize, Vec<String>> = HashMap::new();
        let mut matched_cves_map: HashMap<usize, Vec<String>> = HashMap::new();
        let mut matched_atks_map: HashMap<usize, Vec<String>> = HashMap::new();
        let mut highlight_terms: Vec<String> = Vec::new();
        let mut explicit_exact_requested = false;

        for ioc in &extracted.exact_iocs {
            if is_strict_exact_ioc(ioc) {
                explicit_exact_requested = true;
            }
            highlight_terms.push(ioc.clone());
            if let Some(doc_ids) = self.exact_iocs.get(ioc) {
                for &doc_id in doc_ids {
                    *exact_hits.entry(doc_id).or_insert(0) += 1;
                    match_reasons
                        .entry(doc_id)
                        .or_default()
                        .insert("exact_ioc");
                    push_unique(&mut matched_iocs_map.entry(doc_id).or_default(), ioc);
                }
            }
        }
        for cve in &extracted.exact_cves {
            explicit_exact_requested = true;
            highlight_terms.push(cve.clone());
            if let Some(doc_ids) = self.exact_cves.get(cve) {
                for &doc_id in doc_ids {
                    *exact_hits.entry(doc_id).or_insert(0) += 1;
                    match_reasons
                        .entry(doc_id)
                        .or_default()
                        .insert("exact_cve");
                    push_unique(
                        &mut matched_cves_map.entry(doc_id).or_default(),
                        &cve.to_ascii_uppercase(),
                    );
                }
            }
        }
        for atk in &extracted.exact_attack_ids {
            explicit_exact_requested = true;
            highlight_terms.push(atk.clone());
            if let Some(doc_ids) = self.exact_attack_ids.get(atk) {
                for &doc_id in doc_ids {
                    *exact_hits.entry(doc_id).or_insert(0) += 1;
                    match_reasons
                        .entry(doc_id)
                        .or_default()
                        .insert("exact_attack_id");
                    push_unique(
                        &mut matched_atks_map.entry(doc_id).or_default(),
                        &atk.to_ascii_uppercase(),
                    );
                }
            }
        }

        // Exact-entity abstention gate: when an explicit CVE, ATT&CK ID, IP, URL, or hex hash is
        // requested and zero pulses match it, do not leak unrelated BM25 matches to the LLM.
        if explicit_exact_requested && exact_hits.is_empty() {
            return Ok(RetrieveResponse {
                results: Vec::new(),
                total_candidates: 0,
            });
        }

        let mut bm25_scores: HashMap<usize, f64> = HashMap::new();
        let mut unique_bm25_terms: HashSet<&str> = HashSet::new();
        for term in &extracted.bm25_terms {
            if !unique_bm25_terms.insert(term.as_str()) {
                continue;
            }
            highlight_terms.push(term.clone());

            let Some(&df) = self.doc_freq.get(term.as_str()) else {
                continue;
            };
            let idf = bm25_idf(self.docs.len(), df);

            if let Some(postings) = self.name_postings.get(term.as_str()) {
                for p in postings {
                    let s = idf
                        * NAME_WEIGHT
                        * bm25_tf_norm(p.tf, self.docs[p.doc_id].name_len, self.avg_name_len);
                    *bm25_scores.entry(p.doc_id).or_insert(0.0) += s;
                    match_reasons.entry(p.doc_id).or_default().insert("bm25");
                }
            }
            if let Some(postings) = self.tags_postings.get(term.as_str()) {
                for p in postings {
                    let s = idf
                        * TAGS_WEIGHT
                        * bm25_tf_norm(p.tf, self.docs[p.doc_id].tags_len, self.avg_tags_len);
                    *bm25_scores.entry(p.doc_id).or_insert(0.0) += s;
                    match_reasons.entry(p.doc_id).or_default().insert("bm25");
                }
            }
            if let Some(postings) = self.desc_postings.get(term.as_str()) {
                for p in postings {
                    let s = idf
                        * DESCRIPTION_WEIGHT
                        * bm25_tf_norm(p.tf, self.docs[p.doc_id].desc_len, self.avg_desc_len);
                    *bm25_scores.entry(p.doc_id).or_insert(0.0) += s;
                    match_reasons.entry(p.doc_id).or_default().insert("bm25");
                }
            }
        }

        // Exact dotted tag fallback when an extracted domain-shaped token (e.g. "asp.net") is not an IOC
        // but matches a stored pulse tag directly.
        let mut exact_tag_bonus: HashMap<usize, f64> = HashMap::new();
        for tok in &extracted.exact_iocs {
            if self.exact_iocs.contains_key(tok) {
                continue;
            }
            for (doc_id, doc) in self.docs.iter().enumerate() {
                if doc.tags_lower.contains(tok) {
                    *exact_tag_bonus.entry(doc_id).or_insert(0.0) += TAGS_WEIGHT;
                    match_reasons.entry(doc_id).or_default().insert("bm25");
                }
            }
        }

        let mut candidate_ids: HashSet<usize> = HashSet::new();
        candidate_ids.extend(exact_hits.keys().copied());
        candidate_ids.extend(bm25_scores.keys().copied());
        candidate_ids.extend(exact_tag_bonus.keys().copied());

        let mut ranked: Vec<(usize, usize, f64)> = Vec::with_capacity(candidate_ids.len());
        for doc_id in candidate_ids {
            let doc = &self.docs[doc_id];
            if !country_filter.is_empty() && !doc.countries_lower.contains(&country_filter) {
                continue;
            }
            if !industry_filter.is_empty() && !doc.industries_lower.contains(&industry_filter) {
                continue;
            }
            if let Some(min_epoch) = from_epoch
                && doc.modified_epoch < min_epoch
            {
                continue;
            }
            if let Some(max_epoch) = to_epoch
                && doc.modified_epoch > max_epoch
            {
                continue;
            }

            let ex = exact_hits.get(&doc_id).copied().unwrap_or(0);
            let bm25 = bm25_scores.get(&doc_id).copied().unwrap_or(0.0)
                + exact_tag_bonus.get(&doc_id).copied().unwrap_or(0.0);
            if ex == 0 && bm25 <= 0.0 {
                continue;
            }
            ranked.push((doc_id, ex, bm25));
        }

        let total_candidates = ranked.len();
        ranked.sort_by(|a, b| {
            let a_has_exact = a.1 > 0;
            let b_has_exact = b.1 > 0;
            if sort_recent {
                return b_has_exact
                    .cmp(&a_has_exact)
                    .then_with(|| self.docs[b.0].modified_epoch.cmp(&self.docs[a.0].modified_epoch))
                    .then_with(|| b.1.cmp(&a.1))
                    .then_with(|| b.2.total_cmp(&a.2))
                    .then_with(|| self.docs[a.0].id.cmp(&self.docs[b.0].id));
            }
            b_has_exact
                .cmp(&a_has_exact)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.total_cmp(&a.2))
                .then_with(|| self.docs[b.0].modified_epoch.cmp(&self.docs[a.0].modified_epoch))
                .then_with(|| self.docs[a.0].id.cmp(&self.docs[b.0].id))
        });

        let mut results = Vec::with_capacity(MAX_RESULTS);
        for (doc_id, ex, bm25) in ranked.into_iter().take(MAX_RESULTS) {
            let doc = &self.docs[doc_id];
            let mut matched: Vec<String> = match_reasons
                .get(&doc_id)
                .map(|set| set.iter().map(|s| (*s).to_string()).collect())
                .unwrap_or_default();
            matched.sort();

            results.push(RetrieveHit {
                pulse_id: doc.id.clone(),
                name: doc.name.clone(),
                modified: doc.modified_iso.clone(),
                snippet: build_snippet(&doc.description, &highlight_terms, MAX_SNIPPET_CHARS),
                matched_on: matched,
                matched_iocs: matched_iocs_map.remove(&doc_id).unwrap_or_default(),
                matched_cves: matched_cves_map.remove(&doc_id).unwrap_or_default(),
                matched_attack_ids: matched_atks_map.remove(&doc_id).unwrap_or_default(),
                tags: doc.tags.iter().take(8).cloned().collect(),
                targeted_countries: doc.targeted_countries.iter().take(8).cloned().collect(),
                industries: doc.industries.iter().take(8).cloned().collect(),
                malware_families: doc.malware_families.iter().take(8).cloned().collect(),
                attack_ids: doc.attack_ids.iter().take(10).cloned().collect(),
                adversary: doc.adversary.clone(),
                score: (ex as f64) * 1000.0 + bm25,
            });
        }

        Ok(RetrieveResponse {
            results,
            total_candidates,
        })
    }
}

fn bm25_idf(num_docs: usize, df: usize) -> f64 {
    let n = num_docs as f64;
    let d = df as f64;
    (((n - d + 0.5) / (d + 0.5)) + 1.0).ln()
}

fn push_unique(list: &mut Vec<String>, val: &str) {
    if list.len() < 8 && !list.iter().any(|existing| existing == val) {
        list.push(val.to_string());
    }
}

fn is_strict_exact_ioc(ioc: &str) -> bool {
    if ioc.starts_with("http://") || ioc.starts_with("https://") {
        return true;
    }
    if ioc.parse::<std::net::Ipv4Addr>().is_ok() || (ioc.contains(':') && ioc.parse::<std::net::Ipv6Addr>().is_ok()) {
        return true;
    }
    matches!(ioc.len(), 32 | 40 | 64) && ioc.bytes().all(|b| b.is_ascii_hexdigit())
}

fn bm25_tf_norm(tf: u32, doc_len: u32, avg_len: f64) -> f64 {
    let tf_f = f64::from(tf);
    let dl_f = f64::from(doc_len.max(1));
    let denom = tf_f + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl_f / avg_len.max(1.0)));
    (tf_f * (BM25_K1 + 1.0)) / denom
}

fn extract_url_host_simple(url_lower: &str) -> Option<&str> {
    let rest = url_lower
        .strip_prefix("https://")
        .or_else(|| url_lower.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    if let Some(bracketed) = host_port.strip_prefix('[') {
        return bracketed.split(']').next();
    }
    Some(host_port.split(':').next().unwrap_or(host_port))
}

fn build_snippet(description: &str, terms: &[String], max_chars: usize) -> String {
    let trimmed = description.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    let mut best_byte_idx: Option<usize> = None;
    for term in terms {
        if term.len() < 2 {
            continue;
        }
        if let Some(idx) = lower.find(term.as_str()) {
            best_byte_idx = match best_byte_idx {
                Some(prev) => Some(prev.min(idx)),
                None => Some(idx),
            };
        }
    }

    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= max_chars {
        return trimmed.to_string();
    }

    let start_char = if let Some(byte_idx) = best_byte_idx {
        let char_pos = trimmed[..byte_idx].chars().count();
        char_pos.saturating_sub(60)
    } else {
        0
    };
    let end_char = (start_char + max_chars).min(chars.len());
    let actual_start = end_char.saturating_sub(max_chars);

    let mut out = String::new();
    if actual_start > 0 {
        out.push_str("...");
    }
    for ch in &chars[actual_start..end_char] {
        out.push(*ch);
    }
    if end_char < chars.len() {
        out.push_str("...");
    }
    out
}

pub fn parse_filter_date_epoch(raw: &str, end_of_day: bool) -> Result<Option<i64>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    // Accept either YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ.
    if let Some((date_part, time_part)) = raw.split_once('T') {
        let base = parse_ymd_epoch(date_part)?;
        let time_str = time_part.trim_end_matches('Z');
        let hms: Vec<&str> = time_str.split(':').collect();
        if hms.len() != 3 {
            return Err(format!("invalid timestamp {raw:?}"));
        }
        let h: i64 = hms[0]
            .parse()
            .map_err(|_| format!("invalid hour in {raw:?}"))?;
        let m: i64 = hms[1]
            .parse()
            .map_err(|_| format!("invalid minute in {raw:?}"))?;
        let s_str = hms[2].split('.').next().unwrap_or(hms[2]);
        let s: i64 = s_str
            .parse()
            .map_err(|_| format!("invalid second in {raw:?}"))?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=59).contains(&s) {
            return Err(format!("time out of range in {raw:?}"));
        }
        return Ok(Some(base + h * 3600 + m * 60 + s));
    }

    let base = parse_ymd_epoch(raw)?;
    if end_of_day {
        Ok(Some(base + 86_399))
    } else {
        Ok(Some(base))
    }
}

fn parse_ymd_epoch(raw: &str) -> Result<i64, String> {
    let parts: Vec<&str> = raw.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err(format!("invalid date {raw:?}: expected YYYY-MM-DD"));
    }
    let year: i64 = parts[0]
        .parse()
        .map_err(|_| format!("invalid year in {raw:?}"))?;
    let month: u32 = parts[1]
        .parse()
        .map_err(|_| format!("invalid month in {raw:?}"))?;
    let day: u32 = parts[2]
        .parse()
        .map_err(|_| format!("invalid day in {raw:?}"))?;

    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return Err(format!("calendar date out of range in {raw:?}"));
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil-from-days inverse algorithm (returns days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[allow(clippy::too_many_arguments)]
fn estimate_bytes(
    docs: &[StoredDoc],
    doc_freq: &HashMap<String, usize>,
    name_postings: &HashMap<String, Vec<FieldPosting>>,
    tags_postings: &HashMap<String, Vec<FieldPosting>>,
    desc_postings: &HashMap<String, Vec<FieldPosting>>,
    exact_iocs: &HashMap<String, Vec<usize>>,
    exact_cves: &HashMap<String, Vec<usize>>,
    exact_attack_ids: &HashMap<String, Vec<usize>>,
) -> usize {
    let mut bytes = std::mem::size_of_val(docs);
    for d in docs {
        bytes += d.id.len() + d.name.len() + d.description.len() + d.modified_iso.len();
        bytes += d.tags.iter().map(|s| s.len() + 24).sum::<usize>();
        bytes += d.targeted_countries.iter().map(|s| s.len() + 24).sum::<usize>();
        bytes += d.industries.iter().map(|s| s.len() + 24).sum::<usize>();
    }
    bytes += doc_freq.keys().map(|k| k.len() + 32).sum::<usize>();
    for postings in [name_postings, tags_postings, desc_postings] {
        for (k, v) in postings {
            bytes += k.len() + 24 + v.len() * std::mem::size_of::<FieldPosting>();
        }
    }
    for exact in [exact_iocs, exact_cves, exact_attack_ids] {
        for (k, v) in exact {
            bytes += k.len() + 24 + v.len() * std::mem::size_of::<usize>();
        }
    }
    bytes
}

fn read_process_rss_bytes() -> u64 {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            return kb * 1024;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_doc(id: &str, name: &str, desc: &str) -> PulseInput {
        PulseInput {
            id: id.to_string(),
            name: name.to_string(),
            description: desc.to_string(),
            tags: vec![],
            targeted_countries: vec![],
            industries: vec![],
            malware_families: vec![],
            attack_ids: vec![],
            adversary: String::new(),
            modified_epoch: 1_700_000_000,
            modified_iso: "2023-11-14T22:13:20Z".to_string(),
            indicators: vec![],
        }
    }

    #[test]
    fn rare_words_outrank_common_words() {
        let mut docs = vec![
            sample_doc("doc-common", "Alert note", "malware malware malware analysis"),
            sample_doc("doc-rare", "Alert note", "malware analysis nemesiis"),
        ];
        // Add extra docs containing "malware" so "malware" has higher document frequency.
        for i in 0..8 {
            docs.push(sample_doc(
                &format!("filler-{i}"),
                "General bulletin",
                "malware campaign observed",
            ));
        }

        let idx = SearchIndex::build(docs);
        let res = idx
            .search(&RetrieveRequest {
                query: "malware nemesiis".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");

        assert!(!res.results.is_empty());
        assert_eq!(res.results[0].pulse_id, "doc-rare");
    }

    #[test]
    fn shorter_document_beats_padded_document_for_same_term_frequency() {
        let docs = vec![
            sample_doc(
                "doc-long",
                "Weekly notice",
                &format!("ransomware {}", "noise ".repeat(150)),
            ),
            sample_doc("doc-short", "Weekly notice", "ransomware alert"),
        ];
        let idx = SearchIndex::build(docs);
        let res = idx
            .search(&RetrieveRequest {
                query: "ransomware".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");

        assert_eq!(res.results.len(), 2);
        assert_eq!(res.results[0].pulse_id, "doc-short");
        assert!(res.results[0].score > res.results[1].score);
    }

    #[test]
    fn name_weight_outranks_body_only_match() {
        let docs = vec![
            sample_doc(
                "body-hit",
                "Enterprise telemetry bulletin",
                "Tracks vzloader activity across multiple sectors with vzloader loader samples.",
            ),
            sample_doc(
                "title-hit",
                "VZLoader advisory",
                "Tracks backdoor activity across enterprise environments.",
            ),
        ];
        let idx = SearchIndex::build(docs);
        let res = idx
            .search(&RetrieveRequest {
                query: "vzloader".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");

        assert_eq!(res.results[0].pulse_id, "title-hit");
    }

    #[test]
    fn empty_filler_only_and_no_match_queries_return_empty() {
        let idx = SearchIndex::build(vec![sample_doc(
            "d1",
            "Qakbot phishing wave",
            "Distributed via malicious attachments.",
        )]);

        for q in ["", "   ", "what are the latest threat pulses please show me"] {
            let res = idx
                .search(&RetrieveRequest {
                    query: q.to_string(),
                    country: String::new(),
                    industry: String::new(),
                    modified_from: String::new(),
                    modified_to: String::new(),
                    sort_by: String::new(),
                })
                .expect("search succeeds");
            assert!(res.results.is_empty(), "expected empty results for {q:?}");
        }

        let no_match = idx
            .search(&RetrieveRequest {
                query: "zzzzunknownmalware999".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");
        assert!(no_match.results.is_empty());
    }

    #[test]
    fn exact_iocs_cves_attack_ids_and_defanged_queries_rank_first() {
        let mut p_text = sample_doc(
            "text-only",
            "CVE campaign bulletin malware analysis",
            "Mentions general vulnerability activity and phishing campaigns.",
        );
        p_text.tags = vec!["malware".to_string()];

        let mut p_ioc = sample_doc("ioc-hit", "Network campaign", "Observed C2 beacon.");
        p_ioc.indicators = vec![
            "https://evil-gate.example/payload".to_string(),
            "198.51.100.42".to_string(),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        ];

        let mut p_cve = sample_doc("cve-hit", "Advisory", "Exploits CVE-2026-99112 in edge servers.");
        p_cve.attack_ids = vec!["T1059.001".to_string()];

        let idx = SearchIndex::build(vec![p_text, p_ioc, p_cve]);

        // Defanged URL with hxxp and [.]
        let r1 = idx
            .search(&RetrieveRequest {
                query: "Do you have hxxps://evil-gate[.]example/payload?".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");
        assert_eq!(r1.results[0].pulse_id, "ioc-hit");
        assert!(r1.results[0].matched_on.contains(&"exact_ioc".to_string()));

        // Defanged IPv4
        let r2 = idx
            .search(&RetrieveRequest {
                query: "Check 198[.]51[.]100[.]42".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");
        assert_eq!(r2.results[0].pulse_id, "ioc-hit");

        // Exact CVE beats text-only
        let r3 = idx
            .search(&RetrieveRequest {
                query: "CVE-2026-99112 campaign".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");
        assert_eq!(r3.results[0].pulse_id, "cve-hit");
        assert!(r3.results[0].matched_on.contains(&"exact_cve".to_string()));

        // Exact ATT&CK ID
        let r4 = idx
            .search(&RetrieveRequest {
                query: "pulses using T1059.001".to_string(),
                country: String::new(),
                industry: String::new(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");
        assert_eq!(r4.results[0].pulse_id, "cve-hit");
    }

    #[test]
    fn metadata_filters_and_top_3_limit_work() {
        let mut docs = Vec::new();
        for i in 0..5 {
            let mut d = sample_doc(
                &format!("us-health-{i}"),
                "LockBit intrusion",
                "Targets healthcare networks.",
            );
            d.targeted_countries = vec!["United States of America".to_string()];
            d.industries = vec!["Healthcare".to_string()];
            d.modified_epoch = 1_765_000_000 + (i as i64) * 86_400;
            d.modified_iso = format!("2025-12-{:02}T00:00:00Z", 10 + i);
            docs.push(d);
        }
        let mut other = sample_doc("de-fin", "LockBit intrusion", "Targets finance.");
        other.targeted_countries = vec!["Germany".to_string()];
        other.industries = vec!["Finance".to_string()];
        docs.push(other);

        let idx = SearchIndex::build(docs);
        let res = idx
            .search(&RetrieveRequest {
                query: "lockbit".to_string(),
                country: "united states of america".to_string(),
                industry: "healthcare".to_string(),
                modified_from: String::new(),
                modified_to: String::new(),
                sort_by: String::new(),
            })
            .expect("search succeeds");

        assert_eq!(res.results.len(), 3);
        assert!(res.results.iter().all(|r| r.pulse_id.starts_with("us-health-")));
    }

    #[test]
    fn missing_exact_cve_or_ioc_abstains_without_bm25_noise() {
        let idx = SearchIndex::build(vec![sample_doc(
            "noise-doc",
            "CVSS score and official patch release date bulletin",
            "Covers general vulnerability patching and CVE-2026-11111.",
        )]);

        let missing_cve = idx
            .search(&RetrieveRequest {
                query: "What is the CVSS score and patch release date for CVE-2099-99999?".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert!(missing_cve.results.is_empty());

        let missing_ip = idx
            .search(&RetrieveRequest {
                query: "Search patch notes for 203.0.113.250".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert!(missing_ip.results.is_empty());
    }

    #[test]
    fn sort_by_recent_returns_newest_pulses_including_filter_only() {
        let mut old_doc = sample_doc("old", "Ransomware report", "Old ransomware wave with ransomware details.");
        old_doc.modified_epoch = 1_650_000_000;
        old_doc.modified_iso = "2022-04-15T00:00:00Z".to_string();

        let mut new_doc = sample_doc("new", "Security alert", "Brief ransomware mention.");
        new_doc.modified_epoch = 1_798_675_200;
        new_doc.modified_iso = "2026-12-31T00:00:00Z".to_string();

        let idx = SearchIndex::build(vec![old_doc, new_doc]);

        let by_recent_topic = idx
            .search(&RetrieveRequest {
                query: "ransomware".to_string(),
                sort_by: "recent".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert_eq!(by_recent_topic.results[0].pulse_id, "new");

        let recent_only = idx
            .search(&RetrieveRequest {
                query: String::new(),
                sort_by: "recent".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert_eq!(recent_only.results[0].pulse_id, "new");
    }

    #[test]
    fn matched_evidence_and_malware_families_are_returned_and_indexed() {
        let mut d = sample_doc("ev-1", "Edge alert", "Observed intrusion.");
        d.malware_families = vec!["CobaltStrikeTest".to_string()];
        d.attack_ids = vec!["T1027".to_string()];
        d.adversary = "RhysidaGroup".to_string();
        d.indicators = vec!["149.104.111.71".to_string()];

        let idx = SearchIndex::build(vec![d]);

        let atk_res = idx
            .search(&RetrieveRequest {
                query: "T1027".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert_eq!(atk_res.results[0].matched_attack_ids, vec!["T1027".to_string()]);
        assert_eq!(atk_res.results[0].attack_ids, vec!["T1027".to_string()]);
        assert_eq!(atk_res.results[0].malware_families, vec!["CobaltStrikeTest".to_string()]);
        assert_eq!(atk_res.results[0].adversary, "RhysidaGroup");

        let ioc_res = idx
            .search(&RetrieveRequest {
                query: "149.104.111.71".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert_eq!(ioc_res.results[0].matched_iocs, vec!["149.104.111.71".to_string()]);

        let adv_res = idx
            .search(&RetrieveRequest {
                query: "RhysidaGroup".to_string(),
                ..RetrieveRequest::default()
            })
            .expect("search succeeds");
        assert_eq!(adv_res.results[0].pulse_id, "ev-1");
    }
}
