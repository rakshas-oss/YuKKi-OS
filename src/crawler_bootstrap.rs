//! Bounded, manifest-first bootstrap for an otherwise empty crawler dataspace.
//!
//! This module performs no network I/O. It parses operator-supplied source
//! metadata and returns explicit seed URLs plus the domains that the operator
//! placed in the manifest. Every URL is still normalized by `Crawler` before
//! admission and fetched through the crawler's normal DNS/robots/redirect policy.

use quick_xml::{events::Event, reader::Reader, XmlVersion};
use serde::Deserialize;
use std::{collections::HashSet, fs, path::Path, time::Duration};
use thiserror::Error;

pub const MAX_BOOTSTRAP_MANIFEST_BYTES: usize = 1024 * 1024;
pub const MAX_BOOTSTRAP_SOURCES: usize = 256;
pub const MAX_DISCOVERY_ENDPOINTS_PER_SOURCE: usize = 16;
pub const MAX_BOOTSTRAP_URL_BYTES: usize = 4096;
pub const MAX_BOOTSTRAP_ALLOWED_DOMAINS: usize = 256;

#[derive(Debug, Error)]
pub enum BootstrapManifestError {
    #[error("cannot read bootstrap manifest: {0}")]
    Io(#[from] std::io::Error),
    #[error("bootstrap manifest exceeds the 1 MiB size limit")]
    TooLarge,
    #[error("invalid bootstrap manifest: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapManifest {
    pub version: u32,
    pub sources: Vec<BootstrapSource>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapSource {
    pub id: String,
    pub kind: BootstrapSourceKind,
    pub url: String,
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub discovery: BootstrapDiscovery,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapSourceKind {
    Web,
    Sitemap,
    Feed,
    Api,
    DatasetManifest,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapDiscovery {
    #[serde(default)]
    pub sitemaps: Vec<String>,
    #[serde(default)]
    pub feeds: Vec<String>,
}

pub const MAX_DISCOVERY_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DISCOVERY_TOTAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_DISCOVERY_CANDIDATES: usize = 10_000;
pub const MAX_DISCOVERY_ENDPOINTS_PER_MANIFEST: usize = 256;
pub const MAX_DISCOVERY_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_DISCOVERY_PASS_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_XML_DEPTH: usize = 32;
pub const MAX_XML_EVENTS: usize = 200_000;

#[derive(Debug, Clone, Default)]
pub struct BootstrapDiscoveryReport {
    /// Primary source URLs plus newly admitted discovery candidates.
    pub seed_urls: Vec<String>,
    pub endpoints_attempted: usize,
    pub endpoint_failures: usize,
    pub timed_out: bool,
    pub parse_errors: usize,
    pub candidates_seen: usize,
    pub candidates_admitted: usize,
    pub candidates_rejected: usize,
    pub duplicates: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum BootstrapParseError {
    #[error("XML document exceeds the 2 MiB response limit")]
    TooLarge,
    #[error("XML document contains a DTD; DTDs and entities are disabled")]
    DoctypeForbidden,
    #[error("XML nesting exceeds the maximum depth of {MAX_XML_DEPTH}")]
    TooDeep,
    #[error("XML event count exceeds the maximum of {MAX_XML_EVENTS}")]
    TooManyEvents,
    #[error("XML contains too many candidate URLs (maximum {MAX_DISCOVERY_CANDIDATES})")]
    TooManyCandidates,
    #[error("malformed or unsupported XML: {0}")]
    Malformed(String),
}

/// Extract sitemap <loc>, RSS <link> text, and Atom <link href="..."> values.
/// The parser never resolves DTDs or external entities and rejects all DTDs.
pub fn parse_discovery_xml(bytes: &[u8]) -> Result<Vec<String>, BootstrapParseError> {
    if bytes.len() > MAX_DISCOVERY_RESPONSE_BYTES {
        return Err(BootstrapParseError::TooLarge);
    }

    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut depth = 0usize;
    let mut event_count = 0usize;
    let mut capture: Option<(String, usize, String)> = None;
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    loop {
        buffer.clear();
        event_count = event_count.saturating_add(1);
        if event_count > MAX_XML_EVENTS {
            return Err(BootstrapParseError::TooManyEvents);
        }

        let event = reader
            .read_event_into(&mut buffer)
            .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?;
        match event {
            Event::Eof => break,
            Event::DocType(_) => return Err(BootstrapParseError::DoctypeForbidden),
            Event::Start(element) => {
                depth = depth.saturating_add(1);
                if depth > MAX_XML_DEPTH {
                    return Err(BootstrapParseError::TooDeep);
                }
                let tag = element.local_name();
                let name = tag.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();
                if local == "link" {
                    for attribute in element.attributes().with_checks(true) {
                        let attribute = attribute
                            .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?;
                        if attribute.key.local_name().as_ref() == "href" {
                            let href = quick_xml::escape::unescape(attribute.value.as_ref())
                                .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?
                                .trim()
                                .to_string();
                            push_candidate(&mut candidates, &mut seen, href)?;
                        }
                    }
                }
                if local == "loc" || local == "link" {
                    capture = Some((local, depth, String::new()));
                }
            }
            Event::Empty(element) => {
                let tag = element.local_name();
                let name = tag.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();
                if local == "link" {
                    for attribute in element.attributes().with_checks(true) {
                        let attribute = attribute
                            .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?;
                        if attribute.key.local_name().as_ref() == "href" {
                            let href = quick_xml::escape::unescape(attribute.value.as_ref())
                                .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?
                                .trim()
                                .to_string();
                            push_candidate(&mut candidates, &mut seen, href)?;
                        }
                    }
                }
            }
            Event::Text(text) => {
                if let Some((_, _, captured)) = capture.as_mut() {
                    captured.push_str(&text.xml_content(XmlVersion::Implicit1_0));
                    if captured.len() > MAX_BOOTSTRAP_URL_BYTES {
                        return Err(BootstrapParseError::Malformed(
                            "candidate URL exceeds 4096 bytes".into(),
                        ));
                    }
                }
            }
            Event::GeneralRef(reference) => {
                let value = if let Some(character) = reference
                    .resolve_char_ref()
                    .map_err(|error| BootstrapParseError::Malformed(error.to_string()))?
                {
                    if !is_valid_xml_character(character) {
                        return Err(BootstrapParseError::Malformed(
                            "XML contains an invalid character reference".into(),
                        ));
                    }
                    character.to_string()
                } else {
                    match reference.as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "apos" => "'",
                        "quot" => "\\"",
                        _ => {
                            return Err(BootstrapParseError::Malformed(
                                "custom XML entities are not supported".into(),
                            ));
                        }
                    }
                    .to_string()
                };
                if let Some((_, _, captured)) = capture.as_mut() {
                    captured.push_str(&value);
                    if captured.len() > MAX_BOOTSTRAP_URL_BYTES {
                        return Err(BootstrapParseError::Malformed(
                            "candidate URL exceeds 4096 bytes".into(),
                        ));
                    }
                }
            }
            Event::CData(text) => {
                if let Some((_, _, captured)) = capture.as_mut() {
                    captured.push_str(text.as_ref());
                    if captured.len() > MAX_BOOTSTRAP_URL_BYTES {
                        return Err(BootstrapParseError::Malformed(
                            "candidate URL exceeds 4096 bytes".into(),
                        ));
                    }
                }
            }
            Event::End(element) => {
                let tag = element.local_name();
                let name = tag.as_ref();
                let local = name.rsplit(':').next().unwrap_or(name).to_ascii_lowercase();
                if capture
                    .as_ref()
                    .is_some_and(|(captured_name, captured_depth, _)| {
                        captured_name == &local && *captured_depth == depth
                    })
                {
                    if let Some((_, _, value)) = capture.take() {
                        push_candidate(&mut candidates, &mut seen, value.trim().to_string())?;
                    }
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    if depth != 0 || capture.is_some() {
        return Err(BootstrapParseError::Malformed(
            "XML document ended with unclosed elements".into(),
        ));
    }
    Ok(candidates)
}

fn is_valid_xml_character(character: char) -> bool {
    matches!(character, '\u{9}' | '\u{a}' | '\u{d}')
        || ('\u{20}'..='\u{d7ff}').contains(&character)
        || ('\u{e000}'..='\u{fffd}').contains(&character)
        || ('\u{10000}'..='\u{10ffff}').contains(&character)
}

fn push_candidate(
    candidates: &mut Vec<String>,
    seen: &mut HashSet<String>,
    value: String,
) -> Result<(), BootstrapParseError> {
    if value.is_empty() {
        return Ok(());
    }
    if value.len() > MAX_BOOTSTRAP_URL_BYTES {
        return Err(BootstrapParseError::Malformed(
            "candidate URL exceeds 4096 bytes".into(),
        ));
    }
    if seen.insert(value.clone()) {
        if candidates.len() >= MAX_DISCOVERY_CANDIDATES {
            return Err(BootstrapParseError::TooManyCandidates);
        }
        candidates.push(value);
    }
    Ok(())
}

impl BootstrapSource {
    /// Keep discovery candidates inside this source's own allowlist. The
    /// manifest-wide union is only for the crawler's initial admission policy.
    pub fn allows_host(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.allowed_domains.iter().any(|domain| {
            let domain = domain
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            host == domain
                || host
                    .strip_suffix(&domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    }
}

impl BootstrapManifest {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, BootstrapManifestError> {
        let metadata = fs::metadata(path.as_ref())?;
        if metadata.len() > MAX_BOOTSTRAP_MANIFEST_BYTES as u64 {
            return Err(BootstrapManifestError::TooLarge);
        }
        let bytes = fs::read(path)?;
        if bytes.len() > MAX_BOOTSTRAP_MANIFEST_BYTES {
            return Err(BootstrapManifestError::TooLarge);
        }
        let manifest: Self = serde_json::from_slice(&bytes)
            .map_err(|error| BootstrapManifestError::Invalid(error.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), BootstrapManifestError> {
        if self.version != 1 {
            return Err(BootstrapManifestError::Invalid(format!(
                "unsupported version {}; expected 1",
                self.version
            )));
        }
        if self.sources.len() > MAX_BOOTSTRAP_SOURCES {
            return Err(BootstrapManifestError::Invalid(format!(
                "source count exceeds {MAX_BOOTSTRAP_SOURCES}"
            )));
        }
        let total_discovery_endpoints = self
            .sources
            .iter()
            .map(|source| {
                source
                    .discovery
                    .sitemaps
                    .len()
                    .saturating_add(source.discovery.feeds.len())
            })
            .fold(0usize, usize::saturating_add);
        if total_discovery_endpoints > MAX_DISCOVERY_ENDPOINTS_PER_MANIFEST {
            return Err(BootstrapManifestError::Invalid(format!(
                "manifest exceeds {MAX_DISCOVERY_ENDPOINTS_PER_MANIFEST} discovery endpoints"
            )));
        }

        let mut ids = HashSet::with_capacity(self.sources.len());
        for source in &self.sources {
            if source.id.is_empty()
                || source.id.len() > 128
                || !source
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
                || !ids.insert(source.id.as_str())
            {
                return Err(BootstrapManifestError::Invalid(
                    "source IDs must be unique, non-empty, and contain only ASCII letters, digits, '.', '_' or '-'"
                        .into(),
                ));
            }
            if source.allowed_domains.is_empty()
                || source.allowed_domains.len() > MAX_BOOTSTRAP_ALLOWED_DOMAINS
            {
                return Err(BootstrapManifestError::Invalid(format!(
                    "source {} must declare 1..={MAX_BOOTSTRAP_ALLOWED_DOMAINS} allowed domains",
                    source.id
                )));
            }
            let domains = source
                .allowed_domains
                .iter()
                .map(|domain| {
                    domain
                        .trim()
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .collect::<Vec<_>>();
            if domains.iter().any(|domain| {
                domain.is_empty()
                    || domain.len() > 253
                    || domain.contains('/')
                    || domain.contains(':')
                    || domain.contains('*')
                    || domain.contains(' ')
            }) {
                return Err(BootstrapManifestError::Invalid(format!(
                    "source {} contains an invalid allowed domain",
                    source.id
                )));
            }

            validate_source_url(&source.url, &domains, &source.id)?;
            let endpoint_count = source
                .discovery
                .sitemaps
                .len()
                .saturating_add(source.discovery.feeds.len());
            if endpoint_count > MAX_DISCOVERY_ENDPOINTS_PER_SOURCE {
                return Err(BootstrapManifestError::Invalid(format!(
                    "source {} exceeds {MAX_DISCOVERY_ENDPOINTS_PER_SOURCE} discovery endpoints",
                    source.id
                )));
            }
            for endpoint in source
                .discovery
                .sitemaps
                .iter()
                .chain(source.discovery.feeds.iter())
            {
                validate_source_url(endpoint, &domains, &source.id)?;
            }
        }
        Ok(())
    }

    pub fn allowed_domains(&self) -> Vec<String> {
        let mut domains = self
            .sources
            .iter()
            .flat_map(|source| source.allowed_domains.iter())
            .map(|domain| {
                domain
                    .trim()
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect::<Vec<_>>();
        domains.sort();
        domains.dedup();
        domains
    }

    /// The primary source URLs are manifest seeds. Discovery endpoints are
    /// metadata only and are not accidentally enqueued as crawl-page seeds.
    pub fn seed_urls(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        self.sources
            .iter()
            .filter_map(|source| {
                let url = source.url.trim().to_string();
                seen.insert(url.clone()).then_some(url)
            })
            .collect()
    }
}

fn validate_source_url(
    value: &str,
    allowed_domains: &[String],
    source_id: &str,
) -> Result<(), BootstrapManifestError> {
    if value.is_empty() || value.len() > MAX_BOOTSTRAP_URL_BYTES {
        return Err(BootstrapManifestError::Invalid(format!(
            "source {source_id} has an empty or oversized URL"
        )));
    }
    let url = reqwest::Url::parse(value).map_err(|_| {
        BootstrapManifestError::Invalid(format!("source {source_id} has an invalid URL"))
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(BootstrapManifestError::Invalid(format!(
            "source {source_id} URLs must be credential-free HTTP/HTTPS"
        )));
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host.is_empty()
        || !allowed_domains.iter().any(|domain| {
            host == *domain
                || host
                    .strip_suffix(domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    {
        return Err(BootstrapManifestError::Invalid(format!(
            "source {source_id} URL host is outside its own allowlist"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> BootstrapManifest {
        serde_json::from_str(
            r#"{
                "version": 1,
                "sources": [{
                    "id": "observations",
                    "kind": "feed",
                    "url": "https://data.example.org/observations.xml",
                    "allowed_domains": ["data.example.org"],
                    "discovery": {
                        "sitemaps": [],
                        "feeds": ["https://data.example.org/observations.xml"]
                    }
                }]
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn parses_sitemap_loc_entries_and_deduplicates() {
        let xml = br#"<?xml version="1.0"?>
            <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
              <url><loc>https://data.example.org/a</loc></url>
              <url><loc>https://data.example.org/b?x=1&amp;y=2</loc></url>
              <url><loc>https://data.example.org/a</loc></url>
            </urlset>"#;
        assert_eq!(
            parse_discovery_xml(xml).unwrap(),
            vec![
                "https://data.example.org/a",
                "https://data.example.org/b?x=1&y=2"
            ]
        );
    }

    #[test]
    fn parses_rss_text_links_and_atom_href_links() {
        let rss = br#"<rss><channel><item><link>https://data.example.org/item/1</link></item></channel></rss>"#;
        assert_eq!(
            parse_discovery_xml(rss).unwrap(),
            vec!["https://data.example.org/item/1"]
        );

        let atom = br#"<feed xmlns="http://www.w3.org/2005/Atom"><entry><link rel="alternate" href="https://data.example.org/item/2?x=1&amp;y=2"/></entry></feed>"#;
        assert_eq!(
            parse_discovery_xml(atom).unwrap(),
            vec!["https://data.example.org/item/2?x=1&y=2"]
        );
    }

    #[test]
    fn parses_numeric_character_references_in_rss_links() {
        let rss = br#"<rss><channel><item><link>https://data.example.org/a?x=1&#38;y=2</link></item></channel></rss>"#;
        assert_eq!(
            parse_discovery_xml(rss).unwrap(),
            vec!["https://data.example.org/a?x=1&y=2"]
        );
    }

    #[test]
    fn rejects_dtd_entities_malformed_and_deep_xml() {
        let dtd = br#"<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss>&x;</rss>"#;
        assert!(matches!(
            parse_discovery_xml(dtd),
            Err(BootstrapParseError::DoctypeForbidden)
        ));
        assert!(parse_discovery_xml(b"<rss><channel>").is_err());

        let deep = format!(
            "{}<loc>https://data.example.org/a</loc>{}",
            "<a>".repeat(MAX_XML_DEPTH + 1),
            "</a>".repeat(MAX_XML_DEPTH + 1)
        );
        assert!(matches!(
            parse_discovery_xml(deep.as_bytes()),
            Err(BootstrapParseError::TooDeep)
        ));
    }

    #[test]
    fn rejects_oversized_xml_and_candidate_url() {
        assert!(matches!(
            parse_discovery_xml(&vec![b' '; MAX_DISCOVERY_RESPONSE_BYTES + 1]),
            Err(BootstrapParseError::TooLarge)
        ));
        let long_url = format!(
            "https://data.example.org/{}",
            "a".repeat(MAX_BOOTSTRAP_URL_BYTES)
        );
        let xml = format!("<urlset><url><loc>{long_url}</loc></url></urlset>");
        assert!(parse_discovery_xml(xml.as_bytes()).is_err());
    }

    #[test]
    fn discovery_scope_uses_each_sources_own_allowlist() {
        let source = manifest().sources.remove(0);
        assert!(source.allows_host("data.example.org"));
        assert!(source.allows_host("sub.data.example.org"));
        assert!(!source.allows_host("other.example.net"));
        assert!(!source.allows_host("notdata.example.org"));
    }

    #[test]
    fn manifest_seeds_and_domains_are_deterministic() {
        let value = manifest();
        value.validate().unwrap();
        assert_eq!(
            value.seed_urls(),
            vec!["https://data.example.org/observations.xml"]
        );
        assert_eq!(value.allowed_domains(), vec!["data.example.org"]);
    }

    #[test]
    fn empty_manifest_is_a_valid_empty_bootstrap_state() {
        let value: BootstrapManifest =
            serde_json::from_str(r#"{"version":1,"sources":[]}"#).unwrap();
        value.validate().unwrap();
        assert!(value.seed_urls().is_empty());
        assert!(value.allowed_domains().is_empty());
    }

    #[test]
    fn duplicate_source_ids_are_rejected() {
        let mut value = manifest();
        let duplicate = value.sources[0].clone();
        value.sources.push(duplicate);
        assert!(value.validate().is_err());
    }

    #[test]
    fn cross_origin_discovery_endpoints_are_rejected() {
        let mut value = manifest();
        value.sources[0]
            .discovery
            .feeds
            .push("https://other.example.net/feed.xml".into());
        assert!(value.validate().is_err());
    }

    #[test]
    fn unsupported_versions_and_excessive_discovery_are_rejected() {
        let mut value = manifest();
        value.version = 2;
        assert!(value.validate().is_err());

        let mut value = manifest();
        value.sources[0].discovery.feeds = vec!["https://data.example.org/feed".into(); 17];
        assert!(value.validate().is_err());
    }

    #[test]
    fn credentials_and_non_http_schemes_are_rejected() {
        let mut value = manifest();
        value.sources[0].url = "https://user:secret@data.example.org/".into();
        assert!(value.validate().is_err());

        let mut value = manifest();
        value.sources[0].url = "file:///etc/passwd".into();
        assert!(value.validate().is_err());
    }
}
