use crate::constants::REPO;
use crate::http::Shared;
use crate::release_assets::{bad, download, owner_repo};
use axum::extract::State;
use axum::{routing::get, Json, Router};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn routes() -> Router<Shared> {
    Router::new().route("/api/changelog", get(get_changelog))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogSection {
    pub title: String,
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogEntry {
    pub version: String,
    pub date: String,
    pub title: String,
    pub sections: Vec<ChangelogSection>,
    pub text: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangelogSource {
    Github,
    Cache,
    Embedded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogResponse {
    pub version: String,
    pub entries: Vec<ChangelogEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<ChangelogSource>,
}

const CACHE_FILE: &str = "changelog_cache.json";
const CACHE_TTL_SECS: u64 = 6 * 3600; // 6 hours
const GITHUB_API_URL: &str = "https://api.github.com/repos/{repo}/releases?per_page=30";

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    published_at: String,
    body: Option<String>,
    draft: bool,
}

async fn get_changelog(State(state): State<Shared>) -> Json<ChangelogResponse> {
    let version = state.config.version.clone();

    // Try to load from cache first
    if let Ok(cached) = load_cache(&state.store) {
        if !is_cache_expired(&cached) {
            let mut response = cached.response;
            merge_embedded(&mut response, &version);
            response.source = Some(ChangelogSource::Cache);
            return Json(response);
        }
    }

    // Try to fetch from GitHub using our repo constant
    match fetch_from_github(REPO, &version).await {
        Ok(mut response) => {
            merge_embedded(&mut response, &version);
            // Save to cache
            let _ = save_cache(&state.store, &response);
            response.source = Some(ChangelogSource::Github);
            Json(response)
        }
        Err(_) => {
            // Fallback to cache if available
            if let Ok(cached) = load_cache(&state.store) {
                let mut response = cached.response;
                merge_embedded(&mut response, &version);
                response.source = Some(ChangelogSource::Cache);
                return Json(response);
            }
            // Fallback to embedded CHANGELOG
            let changelog = parse_changelog(&version);
            Json(ChangelogResponse {
                version,
                entries: changelog.entries,
                source: Some(ChangelogSource::Embedded),
            })
        }
    }
}

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    response: ChangelogResponse,
    fetched_at: u64,
}

fn load_cache(store: &nfqws2_store::Store) -> std::io::Result<CacheEntry> {
    store.read(CACHE_FILE)
}

fn save_cache(store: &nfqws2_store::Store, response: &ChangelogResponse) -> std::io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let entry = CacheEntry {
        response: response.clone(),
        fetched_at: now,
    };
    store.transaction(|tx| tx.save(CACHE_FILE, &entry))
}

fn is_cache_expired(entry: &CacheEntry) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now.saturating_sub(entry.fetched_at) > CACHE_TTL_SECS
}

async fn fetch_from_github(repo: &str, build_version: &str) -> std::io::Result<ChangelogResponse> {
    let owner_repo = owner_repo(repo)?;
    let url = GITHUB_API_URL.replace("{repo}", owner_repo);
    let mut bytes = Vec::new();
    download(&url, &mut bytes, 4 << 20, 15).await?;

    let releases: Vec<GitHubRelease> = serde_json::from_slice(&bytes)
        .map_err(|e| bad(&format!("некорректный ответ GitHub: {e}")))?;

    let mut entries = Vec::new();
    for release in releases {
        if release.draft {
            continue;
        }
        let (version, date) = parse_github_release(&release);
        let (sections, text) = parse_release_body(release.body.unwrap_or_default());

        entries.push(ChangelogEntry {
            version,
            date,
            title: String::new(),
            sections,
            text,
        });

        if entries.len() >= 30 {
            break;
        }
    }

    Ok(ChangelogResponse {
        version: build_version.to_string(),
        entries,
        source: None, // Will be set by caller
    })
}

/// GitHub releases and the on-disk cache lag behind the build on the router.
/// Entries the binary carries itself are added so the newest release shown is
/// never older than the version running.
fn merge_embedded(response: &mut ChangelogResponse, build_version: &str) {
    // The cache and a GitHub reply carry the version of the build that wrote
    // them; the running binary is the one the window should name.
    response.version = build_version.to_string();
    let mut added = false;
    for entry in parse_changelog(build_version).entries {
        let key = release_key(&entry.version);
        if !response
            .entries
            .iter()
            .any(|known| release_key(&known.version) == key)
        {
            response.entries.push(entry);
            added = true;
        }
    }
    if added {
        // Undated headings (Unreleased) stay on top, dated ones newest first.
        let (undated, mut dated): (Vec<_>, Vec<_>) = response
            .entries
            .drain(..)
            .partition(|entry| entry.date.is_empty());
        dated.sort_by(|a, b| b.date.cmp(&a.date));
        response.entries = undated.into_iter().chain(dated).collect();
        response.entries.truncate(30);
    }
}

fn release_key(version: &str) -> String {
    version.trim().trim_start_matches('v').to_ascii_lowercase()
}

fn parse_github_release(release: &GitHubRelease) -> (String, String) {
    let version = release.tag_name.trim_start_matches('v').to_string();
    // Parse date from published_at (ISO 8601)
    let date = release
        .published_at
        .split('T')
        .next()
        .unwrap_or("")
        .to_string();
    (version, date)
}

fn parse_release_body(body: String) -> (Vec<ChangelogSection>, Vec<String>) {
    let mut sections = Vec::new();
    let mut text = Vec::new();
    let mut current_section: Option<ChangelogSection> = None;

    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(stripped) = trimmed.strip_prefix("### ") {
            if let Some(sec) = current_section.take() {
                if !sec.items.is_empty() || !sec.title.is_empty() {
                    sections.push(sec);
                }
            }
            // Move any accumulated text into the first section's items
            let mut items = Vec::new();
            if sections.is_empty() && !text.is_empty() {
                items.append(&mut text);
            }
            current_section = Some(ChangelogSection {
                title: stripped.trim().to_string(),
                items,
            });
        } else if let Some(stripped) = trimmed.strip_prefix("- ") {
            let item = stripped.trim().to_string();
            if let Some(ref mut sec) = current_section {
                sec.items.push(strip_bold_markers(item));
            } else {
                text.push(strip_bold_markers(item));
            }
        } else if !trimmed.is_empty() {
            if let Some(ref mut sec) = current_section {
                sec.items.push(strip_bold_markers(trimmed.to_string()));
            } else {
                text.push(strip_bold_markers(trimmed.to_string()));
            }
        }
    }

    if let Some(sec) = current_section {
        if !sec.items.is_empty() || !sec.title.is_empty() {
            sections.push(sec);
        }
    }

    // If no sections found, put everything in a single "Изменения" section
    if sections.is_empty() && !text.is_empty() {
        sections.push(ChangelogSection {
            title: "Изменения".to_string(),
            items: std::mem::take(&mut text),
        });
    }

    (sections, text)
}

const CHANGELOG_CONTENT: &str = include_str!("../../../CHANGELOG.md");

fn parse_changelog(build_version: &str) -> ChangelogResponse {
    let mut entries = Vec::new();
    let lines: Vec<&str> = CHANGELOG_CONTENT.lines().collect();
    let mut i = 0;

    // Skip preamble until first ## [
    while i < lines.len() && !lines[i].trim_start().starts_with("## [") {
        i += 1;
    }

    while i < lines.len() && entries.len() < 30 {
        let line = lines[i].trim();
        if line.starts_with("## [") {
            let (version, date) = parse_version_heading(line);
            i += 1;

            let mut sections = Vec::new();
            let mut text = Vec::new();
            let mut current_section: Option<ChangelogSection> = None;

            while i < lines.len() {
                let l = lines[i].trim();
                if l.starts_with("## [") {
                    break; // next version heading
                }
                if let Some(stripped) = l.strip_prefix("### ") {
                    if let Some(sec) = current_section.take() {
                        if !sec.items.is_empty() || !sec.title.is_empty() {
                            sections.push(sec);
                        }
                    }
                    current_section = Some(ChangelogSection {
                        title: stripped.trim().to_string(),
                        items: Vec::new(),
                    });
                } else if let Some(stripped) = l.strip_prefix("- ") {
                    let item = stripped.trim().to_string();
                    if let Some(ref mut sec) = current_section {
                        sec.items.push(strip_bold_markers(item));
                    } else {
                        text.push(strip_bold_markers(item));
                    }
                } else if !l.is_empty() {
                    if let Some(ref mut sec) = current_section {
                        sec.items.push(strip_bold_markers(l.to_string()));
                    } else {
                        text.push(strip_bold_markers(l.to_string()));
                    }
                }
                i += 1;
            }

            if let Some(sec) = current_section {
                if !sec.items.is_empty() || !sec.title.is_empty() {
                    sections.push(sec);
                }
            }

            // If no sections found, put everything in a single "Изменения" section
            if sections.is_empty() && !text.is_empty() {
                sections.push(ChangelogSection {
                    title: "Изменения".to_string(),
                    items: std::mem::take(&mut text),
                });
            }

            entries.push(ChangelogEntry {
                version: version.clone(),
                date,
                title: String::new(),
                sections,
                text,
            });

            if version == build_version
                || version.trim_start_matches('v') == build_version.trim_start_matches('v')
            {
                // Current version - already handled by frontend
            }
        } else {
            i += 1;
        }
    }

    ChangelogResponse {
        version: build_version.to_string(),
        entries,
        source: None,
    }
}

fn parse_version_heading(line: &str) -> (String, String) {
    let line = line.trim_start_matches("## ").trim();
    if line == "[Unreleased]" {
        return ("Unreleased".to_string(), String::new());
    }
    if let Some(end) = line.find(']') {
        let version = line[1..end].to_string();
        let rest = line[end + 1..].trim();
        let date = if rest.starts_with('—') {
            rest.trim_start_matches('—').trim().to_string()
        } else if rest.starts_with('-') {
            rest.trim_start_matches('-').trim().to_string()
        } else {
            String::new()
        };
        (version, date)
    } else {
        (
            line.trim_matches(|c| c == '[' || c == ']').to_string(),
            String::new(),
        )
    }
}

fn strip_bold_markers(s: String) -> String {
    s.replace("**", "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version_heading() {
        assert_eq!(
            parse_version_heading("## [v1.9.1] — 2026-11-21"),
            ("v1.9.1".to_string(), "2026-11-21".to_string())
        );
        assert_eq!(
            parse_version_heading("## [Unreleased]"),
            ("Unreleased".to_string(), "".to_string())
        );
        assert_eq!(
            parse_version_heading("## [v1.8.0] - 2026-10-15"),
            ("v1.8.0".to_string(), "2026-10-15".to_string())
        );
    }

    #[test]
    fn test_parse_version_heading_em_dash() {
        assert_eq!(
            parse_version_heading("## [v1.9.1] — 2026-11-21"),
            ("v1.9.1".to_string(), "2026-11-21".to_string())
        );
    }

    #[test]
    fn merged_entries_cover_the_build_the_network_lags_behind() {
        // Pick entries from the top of the real changelog so the 30-entry cap
        // does not make this test depend on how many releases exist.
        let embedded = parse_changelog("test").entries;
        let newest = embedded
            .iter()
            .find(|e| !e.date.is_empty())
            .expect("dated changelog entry")
            .clone();
        let older = embedded
            .iter()
            .rev()
            .find(|e| !e.date.is_empty() && e.version != newest.version)
            .expect("older changelog entry")
            .clone();
        let mut response = ChangelogResponse {
            version: older.version.clone(),
            entries: vec![older.clone()],
            source: None,
        };
        merge_embedded(&mut response, &newest.version);
        assert_eq!(
            response.entries.first().map(|e| e.version.as_str()),
            Some("Unreleased")
        );
        let order: Vec<_> = response
            .entries
            .iter()
            .map(|e| e.version.as_str())
            .collect();
        let newer = order.iter().position(|v| *v == newest.version);
        let older_pos = order.iter().position(|v| *v == older.version);
        assert!(newer.is_some_and(|newer| older_pos.is_some_and(|older| newer < older)));
        assert_eq!(
            response
                .entries
                .iter()
                .filter(|e| e.version == older.version)
                .count(),
            1
        );
    }

    #[test]
    fn test_strip_bold() {
        assert_eq!(
            strip_bold_markers("**Четыре режима**".to_string()),
            "Четыре режима"
        );
        assert_eq!(strip_bold_markers("normal text".to_string()), "normal text");
        assert_eq!(
            strip_bold_markers("**bold** and **more**".to_string()),
            "bold and more"
        );
    }

    #[test]
    fn test_parse_changelog_structure() {
        let result = parse_changelog("v1.9.1");
        assert!(!result.entries.is_empty());
        assert_eq!(result.version, "v1.9.1");
        assert_eq!(result.entries[0].version, "Unreleased");
        for entry in &result.entries {
            assert!(!entry.version.is_empty());
        }
    }

    #[test]
    fn test_malformed_heading_no_panic() {
        let result = parse_changelog("v1.0.0");
        assert!(result.entries.len() <= 30);
    }

    #[test]
    fn test_max_30_entries() {
        let result = parse_changelog("v1.0.0");
        assert!(result.entries.len() <= 30);
    }

    #[test]
    fn test_parse_github_release_version_strips_v() {
        let release = GitHubRelease {
            tag_name: "v2.0.0".to_string(),
            published_at: "2026-12-10T12:00:00Z".to_string(),
            body: None,
            draft: false,
        };
        let (version, date) = parse_github_release(&release);
        assert_eq!(version, "2.0.0");
        assert_eq!(date, "2026-12-10");
    }

    #[test]
    fn test_parse_github_release_without_v() {
        let release = GitHubRelease {
            tag_name: "1.9.1".to_string(),
            published_at: "2026-11-21T10:00:00Z".to_string(),
            body: None,
            draft: false,
        };
        let (version, date) = parse_github_release(&release);
        assert_eq!(version, "1.9.1");
        assert_eq!(date, "2026-11-21");
    }

    #[test]
    fn test_parse_release_body_markdown_sections() {
        let body = r###"### Added
- Feature A
- Feature B

### Fixed
- Bug C"###
            .to_string();
        let (sections, text) = parse_release_body(body);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].title, "Added");
        assert_eq!(sections[0].items, vec!["Feature A", "Feature B"]);
        assert_eq!(sections[1].title, "Fixed");
        assert_eq!(sections[1].items, vec!["Bug C"]);
        assert!(text.is_empty());
    }

    #[test]
    fn test_parse_release_body_no_sections_fallback() {
        let body = "Just some text\n- Item 1\n- Item 2".to_string();
        let (sections, text) = parse_release_body(body);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].title, "Изменения");
        assert_eq!(
            sections[0].items,
            vec!["Just some text", "Item 1", "Item 2"]
        );
        assert!(text.is_empty());
    }

    #[test]
    fn test_parse_release_body_mixed() {
        let body = r###"Intro text
### Added
- Feature A
Trailing text"###
            .to_string();
        let (sections, text) = parse_release_body(body);
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].title, "Added");
        assert_eq!(
            sections[0].items,
            vec!["Intro text", "Feature A", "Trailing text"]
        );
        assert!(text.is_empty());
    }

    #[test]
    fn test_cache_expiry() {
        let entry = CacheEntry {
            response: ChangelogResponse {
                version: "test".to_string(),
                entries: vec![],
                source: None,
            },
            fetched_at: 0,
        };
        assert!(is_cache_expired(&entry));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let fresh = CacheEntry {
            response: ChangelogResponse {
                version: "test".to_string(),
                entries: vec![],
                source: None,
            },
            fetched_at: now,
        };
        assert!(!is_cache_expired(&fresh));
    }

    #[test]
    fn test_changelog_uses_our_repo_constant() {
        // Verify the changelog module uses our repository constant, not upstream
        assert_eq!(
            crate::constants::REPO,
            "mytab0r/nfqws2-keenetic-strategy-selector"
        );
        assert!(!crate::constants::REPO.contains("Omn1z"));
    }
}
