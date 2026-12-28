//! Fixed public advisory sources only. Matching never chooses a network endpoint.
//! No installer code, system Python or external commands in this module.
use crate::{
    catalog::{Catalog, Interval, Record},
    platform,
    update::Refresh,
    versions::normalize,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, NaiveDate, Utc};
use flate2::{
    Compression,
    read::{GzDecoder, ZlibDecoder},
    write::ZlibEncoder,
};
use regex::Regex;
use rusqlite::{Connection, OpenFlags, params};
use serde_json::Value as Json;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::LazyLock,
    thread,
    time::{Duration, Instant},
};

const OSV: &str = "https://storage.googleapis.com/osv-vulnerabilities/";
const BREW: &str = "https://codeload.github.com/Homebrew/advisory-database/tar.gz/refs/heads/main";
const CISA: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
mod composer;
const REGISTRY: &str = "https://packagist.org/api/security-advisories/?updatedSince=1";
const PROVIDERS: [&str; 6] = ["Packagist", "PyPI", "npm", "CISA", "Composer", "Homebrew"];
const BATCH: usize = 48;
// The daily worker can spend longer catching up while nobody waits for a chat
// reply. Keep a finite request count and a common deadline even after a long gap.
const DAILY_BATCH: usize = 512;
static ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,219}$").unwrap());
static CVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^CVE-[0-9]{4}-[0-9]{4,12}$").unwrap());
static ETAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:W/)?"[a-zA-Z0-9=:._/-]{1,150}"$"#).unwrap());
type Download = (String, Option<Vec<u8>>);
type State = BTreeMap<String, (String, String, String)>;
type Manifest = BTreeMap<String, String>;
trait Fetch: Sync {
    fn get(&self, url: &str, tag: &str, cap: usize) -> Result<Download>;
}
struct Network {
    agent: ureq::Agent,
    deadline: Instant,
    feed_deadline: Instant,
}
impl Network {
    fn new(daily: bool) -> Self {
        #[allow(deprecated)] // The same maintained TLS provider builds on all six targets.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .proxy(None)
            .timeout_resolve(Some(Duration::from_secs(3)))
            .timeout_connect(Some(Duration::from_secs(3)))
            .user_agent("AmIAffected/0.5")
            .build()
            .new_agent();
        let now = Instant::now();
        Self {
            agent,
            // The foreground project check has one shared five-second network budget.
            // Homebrew runs only when the user explicitly chooses a broader Mac scope.
            feed_deadline: now + Duration::from_secs(if daily { 120 } else { 5 }),
            deadline: now + Duration::from_secs(if daily { 143 } else { 45 }),
        }
    }
}
fn limited(reader: impl Read, cap: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    reader.take(cap as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= cap,
        "Invalid response size"
    );
    Ok(bytes)
}
impl Fetch for Network {
    fn get(&self, url: &str, tag: &str, cap: usize) -> Result<Download> {
        let remaining = (if url == BREW {
            self.deadline
        } else {
            self.feed_deadline
        })
        .saturating_duration_since(Instant::now());
        ensure!(remaining > Duration::from_millis(100), "Update time limit");
        ensure!(tag.is_empty() || ETAG.is_match(tag), "Invalid cache tag");
        if !tag.is_empty() && url != REGISTRY {
            // Some CDNs ignore conditional GET. A matching HEAD avoids transferring
            // a large, unchanged archive when a provider supports validators.
            if let Ok(probe) = self
                .agent
                .head(url)
                .config()
                .timeout_global(Some(remaining.min(Duration::from_secs(3))))
                .build()
                .header(
                    "Accept-Encoding",
                    if url == BREW { "identity" } else { "gzip" },
                )
                .call()
                && probe.status().as_u16() == 200
                && probe.headers().get("etag").is_some_and(|v| v == tag)
            {
                return Ok((tag.into(), None));
            }
        }
        let remaining = (if url == BREW {
            self.deadline
        } else {
            self.feed_deadline
        })
        .saturating_duration_since(Instant::now());
        ensure!(remaining > Duration::from_millis(100), "Update time limit");
        let mut req = self
            .agent
            .get(url)
            .config()
            .timeout_global(Some(remaining.min(Duration::from_secs(if url == BREW {
                42
            } else {
                10
            }))))
            .build()
            .header(
                "Accept-Encoding",
                if url == BREW { "identity" } else { "gzip" },
            );
        if !tag.is_empty() && url != REGISTRY {
            req = req.header("If-None-Match", tag);
        }
        let mut res = req.call()?;
        if url != REGISTRY && res.status().as_u16() == 304 && !tag.is_empty() {
            return Ok((tag.into(), None));
        }
        ensure!(res.status().as_u16() == 200, "Missing public data");
        let h = res.headers();
        let next = h
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .filter(|s| ETAG.is_match(s))
            .unwrap_or("")
            .to_owned();
        if url != REGISTRY && !next.is_empty() && next == tag {
            return Ok((next, None));
        }
        let len = h
            .get("content-length")
            .map(|v| v.to_str()?.parse::<usize>().map_err(anyhow::Error::from))
            .transpose()?;
        ensure!(len.is_none_or(|n| n > 0 && n <= cap), "Oversized response");
        let enc = h
            .get("content-encoding")
            .map(|x| x.to_str())
            .transpose()?
            .unwrap_or("identity")
            .to_lowercase();
        let raw = limited(res.body_mut().as_reader(), cap)?;
        ensure!(len.is_none_or(|n| n == raw.len()), "Truncated response");
        let body = match enc.as_str() {
            "gzip" => limited(GzDecoder::new(raw.as_slice()), cap)?,
            "identity" => raw,
            _ => bail!("Unsupported response encoding"),
        };
        // Packagist may return no HTTP validator. Check the decoded response
        // against our own digest and never send that local digest to a server.
        if url == REGISTRY {
            let digest = format!("\"sha256-{}\"", platform::sha(&body));
            let changed = digest != tag;
            return Ok((digest, changed.then_some(body)));
        }
        Ok((next, Some(body)))
    }
}
fn stamp(s: &str) -> Result<DateTime<Utc>> {
    ensure!(s.len() <= 48, "Invalid timestamp");
    let t = DateTime::parse_from_rfc3339(s)?.with_timezone(&Utc);
    ensure!(
        t <= Utc::now() + chrono::Duration::hours(24),
        "Future timestamp"
    );
    Ok(t)
}
fn string(x: &Json) -> Result<&str> {
    x.as_str().context("Expected text")
}
fn array(x: &Json) -> Result<&[Json]> {
    x.as_array().map(Vec::as_slice).context("Expected list")
}
fn optional(x: &Json) -> Result<&[Json]> {
    if x.is_null() { Ok(&[]) } else { array(x) }
}
fn severity(j: &Json) -> String {
    if j["id"].as_str().is_some_and(|s| s.starts_with("MAL-")) {
        return "critical".into();
    }
    let value = j["database_specific"]["severity"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    match value.as_str() {
        "moderate" => return "medium".into(),
        "low" | "medium" | "high" | "critical" => return value,
        _ => {}
    }
    for s in j["severity"].as_array().into_iter().flatten() {
        if let Some(score) = s["score"].as_str().and_then(cvss) {
            return score.into();
        }
    }
    "unknown".into()
}
fn cvss(s: &str) -> Option<&'static str> {
    let mut tokens = s.split('/');
    if !matches!(tokens.next()?, "CVSS:3.0" | "CVSS:3.1") {
        return None;
    }
    let m = tokens
        .map(|p| p.split_once(':'))
        .collect::<Option<BTreeMap<_, _>>>()?;
    let changed = match *m.get("S")? {
        "C" => true,
        "U" => false,
        _ => return None,
    };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match *m.get("PR")? {
        "N" => 0.85,
        "L" => {
            if changed {
                0.68
            } else {
                0.62
            }
        }
        "H" => {
            if changed {
                0.5
            } else {
                0.27
            }
        }
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let mut left = 1.0_f64;
    for key in ["C", "I", "A"] {
        left *= 1.0
            - match *m.get(key)? {
                "H" => 0.56,
                "L" => 0.22,
                "N" => 0.0,
                _ => return None,
            };
    }
    let loss = 1.0 - left;
    let impact = if changed {
        7.52 * (loss - 0.029) - 3.25 * (loss - 0.02).powi(15)
    } else {
        6.42 * loss
    };
    if impact <= 0.0 {
        return None;
    }
    let base = (impact + 8.22 * av * ac * pr * ui) * if changed { 1.08 } else { 1.0 };
    let score = ((base * 100000.0).round() / 10000.0).ceil() as u32;
    Some(match score {
        90.. => "critical",
        70.. => "high",
        40.. => "medium",
        _ => "low",
    })
}
fn clean(s: &str, n: usize) -> bool {
    !s.is_empty() && s.len() <= n && !s.chars().any(char::is_control)
}
fn record(item: &Json, part: &Json, eco: &str) -> Result<Record> {
    let id = string(&item["id"])?;
    ensure!(part["package"]["ecosystem"] == eco, "Mismatched ecosystem");
    ensure!(
        if eco == "Homebrew" {
            id.starts_with("BREW-") && clean(id, 512)
        } else {
            ID.is_match(id)
        },
        "Invalid advisory ID"
    );
    let name = normalize(eco, string(&part["package"]["name"])?);
    ensure!(clean(&name, 512), "Bad package name");
    let mut keys = BTreeSet::new();
    for field in ["aliases", "upstream"] {
        if field == "upstream" && eco != "Homebrew" {
            continue;
        }
        for v in optional(&item[field])? {
            let v = string(v)?;
            if ID.is_match(v) {
                keys.insert(v.to_owned());
            }
        }
    }
    let display = keys
        .iter()
        .find(|s| CVE.is_match(s))
        .map_or(id, String::as_str)
        .to_owned();
    let mut ranges = vec![];
    let mut git = false;
    for rule in optional(&part["ranges"])? {
        if rule["type"] == "GIT" {
            git = true;
            continue;
        }
        ensure!(
            rule["type"] == "ECOSYSTEM" || rule["type"] == "SEMVER",
            "Unexpected rule"
        );
        let r: Interval = serde_json::from_value(rule.clone())?;
        ensure!(!r.events.is_empty(), "Empty range");
        let mut open = false;
        for e in &r.events {
            ensure!(e.len() == 1, "Invalid range");
            let (key, v) = e.first_key_value().unwrap();
            ensure!(clean(v, 512), "Invalid event");
            match key.as_str() {
                "introduced" if !open => open = true,
                "last_affected" | "fixed" | "limit" if open => open = false,
                _ => bail!("Malformed bounds"),
            }
        }
        ranges.push(r);
    }
    let versions = optional(&part["versions"])?
        .iter()
        .map(|v| Ok(string(v)?.to_owned()))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        (git || !ranges.is_empty() || !versions.is_empty())
            && versions.iter().all(|v| clean(v, 512)),
        "Missing version evidence"
    );
    let published = item["published"]
        .as_str()
        .unwrap_or(string(&item["modified"])?);
    stamp(published)?;
    let summary = item["summary"]
        .as_str()
        .or_else(|| item["details"].as_str())
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(450)
        .collect();
    let mut r = Record {
        id: id.into(),
        display,
        aliases: keys.into_iter().collect(),
        eco: eco.into(),
        name,
        published: published.into(),
        summary,
        level: severity(item),
        ranges,
        versions,
        ..Default::default()
    };
    if eco == "Homebrew" {
        r.origin = "Homebrew".into();
        r.resource = part["ecosystem_specific"]["resource"]
            .as_str()
            .unwrap_or("")
            .into();
        r.confidence = item["database_specific"]["confidence"]
            .as_str()
            .unwrap_or("")
            .into();
    }
    Ok(r)
}
fn compress(raw: &[u8]) -> Result<Vec<u8>> {
    let mut z = ZlibEncoder::new(Vec::new(), Compression::new(3));
    z.write_all(raw)?;
    Ok(z.finish()?)
}
fn insert(db: &Connection, r: &Record) -> Result<()> {
    let mut raw = serde_json::to_vec(r)?;
    ensure!(raw.len() < 16_000_000, "Record too large");
    if raw.len() > 550 {
        let mut z = vec![b'Z'];
        z.extend(compress(&raw)?);
        raw = z;
    }
    db.execute(
        "INSERT INTO records(eco,name,data) VALUES(?,?,?)",
        params![r.eco, r.name, raw],
    )?;
    let row = db.last_insert_rowid();
    for key in r
        .aliases
        .iter()
        .chain([&r.id, &r.display])
        .collect::<BTreeSet<_>>()
    {
        db.execute("INSERT INTO aliases VALUES(?,?)", params![key, row])?;
    }
    if !r.id.starts_with("MAL-") {
        db.execute("INSERT INTO news VALUES(?,?)", params![r.published, row])?;
    }
    Ok(())
}
fn remove(db: &Connection, refs: &[i64]) -> Result<()> {
    if refs.is_empty() {
        return Ok(());
    }
    db.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS changed (ref INTEGER PRIMARY KEY); DELETE FROM changed;",
    )?;
    let mut add = db.prepare("INSERT OR IGNORE INTO changed VALUES(?)")?;
    for id in refs {
        add.execute([id])?;
    }
    db.execute_batch(
        "DELETE FROM aliases WHERE ref IN (SELECT ref FROM changed);
    DELETE FROM news WHERE ref IN (SELECT ref FROM changed);
    DELETE FROM records WHERE rowid IN (SELECT ref FROM changed);",
    )?;
    Ok(())
}
fn index(raw: &[u8]) -> Result<Manifest> {
    ensure!(raw.ends_with(b"\n") && raw.is_ascii(), "Truncated manifest");
    let mut m = Manifest::new();
    for line in std::str::from_utf8(raw)?.lines() {
        let (t, key) = line.split_once(',').context("Missing column")?;
        ensure!(
            ID.is_match(key)
                && t.ends_with('Z')
                && t.len() <= 36
                && m.insert(key.into(), t.into()).is_none(),
            "Invalid manifest key"
        );
        // Validate every timestamp, including unchanged records.
        stamp(t)?;
    }
    ensure!(!m.is_empty(), "Missing data");
    Ok(m)
}
struct Replacement {
    rows: Vec<Record>,
    // An entry can disappear from a bulk export before the individual record
    // stops applying. Track it until OSV confirms withdrawal or reassignment.
    outside_index: Option<String>,
}

fn replacement(
    fetch: &impl Fetch,
    eco: &str,
    key: &str,
    expected: &str,
    present: bool,
) -> Result<Replacement> {
    ensure!(ID.is_match(key), "Invalid identifier");
    let url = if present {
        format!("{OSV}{eco}/{key}.json")
    } else {
        format!("https://api.osv.dev/v1/vulns/{key}")
    };
    let raw = fetch
        .get(&url, "", 8_000_000)?
        .1
        .context("Missing record")?;
    let item: Json = serde_json::from_slice(&raw)?;
    let modified = string(&item["modified"])?;
    ensure!(
        item["id"] == key && stamp(modified)? >= stamp(expected)?,
        "Stale or mismatched advisory"
    );
    if let Some(s) = item.get("withdrawn") {
        stamp(string(s)?)?;
        return Ok(Replacement {
            rows: vec![],
            outside_index: None,
        });
    }
    let affected = array(&item["affected"])?;
    ensure!(!affected.is_empty(), "Empty affected list");
    for part in affected {
        ensure!(
            !string(&part["package"]["ecosystem"])?.trim().is_empty(),
            "Invalid ecosystem"
        );
    }
    let parts = affected
        .iter()
        .filter(|p| p["package"]["ecosystem"] == eco)
        .collect::<Vec<_>>();
    ensure!(!present || !parts.is_empty(), "Wrong record ecosystem");
    let outside_index = (!present && !parts.is_empty()).then(|| modified.to_owned());
    let rows = parts
        .into_iter()
        .map(|p| record(&item, p, eco))
        .collect::<Result<_>>()?;
    Ok(Replacement {
        rows,
        outside_index,
    })
}
fn osv(
    db: &Connection,
    eco: &str,
    raw: &[u8],
    fetch: &impl Fetch,
    batch: usize,
) -> Result<(String, u32, u32)> {
    let old: Vec<u8> = db.query_row("SELECT body FROM manifests WHERE eco=?", [eco], |r| {
        r.get(0)
    })?;
    let mut previous: Manifest =
        serde_json::from_slice(&limited(ZlibDecoder::new(old.as_slice()), 48_000_000)?)?;
    let current = index(raw)?;
    ensure!(
        current.len() * 100 >= previous.len() * 98,
        "Incomplete manifest"
    );
    let mut changes = vec![];
    let mut newest = None;
    for (key, t) in &current {
        let now = stamp(t)?;
        newest = Some(newest.map_or(now, |s: DateTime<Utc>| s.max(now)));
        if let Some(before) = previous.get(key) {
            if before == t {
                continue;
            }
            let old = stamp(before)?;
            ensure!(now >= old, "Manifest moved backwards");
            if now == old {
                previous.insert(key.clone(), t.clone());
                continue;
            }
        }
        changes.push((now, key.clone()));
    }
    for key in previous.keys().filter(|k| !current.contains_key(*k)) {
        changes.push((DateTime::<Utc>::MAX_UTC, key.clone()))
    }
    changes.sort_unstable_by(|a, b| b.cmp(a));
    let count = changes.len();
    // Include both recent and older updates when a provider has a backlog.
    // A few inaccessible removals must not permanently starve the useful rows.
    if count > batch && batch >= 4 {
        let reserve = batch / 4;
        let tail = changes.split_off(count - reserve);
        changes.truncate(batch - reserve);
        changes.extend(tail.into_iter().rev());
        // Put the oldest section near the front so it also gets network time.
        changes.rotate_right(reserve);
    } else {
        changes.truncate(batch);
    }
    let mut removed = vec![];
    let mut items = vec![];
    let mut applied = 0;
    let mut verified_by_id = 0;
    for part in changes.chunks(6) {
        let results = thread::scope(|scope| {
            let jobs = part
                .iter()
                .map(|(_, k)| {
                    let expected = current.get(k).or_else(|| previous.get(k)).unwrap();
                    let present = current.contains_key(k);
                    scope.spawn(move || replacement(fetch, eco, k, expected, present))
                })
                .collect::<Vec<_>>();
            jobs.into_iter()
                .map(|job| job.join().ok().and_then(Result::ok))
                .collect::<Vec<_>>()
        });
        for ((_, key), result) in part.iter().zip(results) {
            // Skip a bad entry; do not drop its old warnings or mark it current.
            let Some(Replacement {
                rows,
                outside_index,
            }) = result
            else {
                continue;
            };
            let mut q=db.prepare("SELECT rowid,name,data FROM records WHERE eco=? AND rowid IN (SELECT ref FROM aliases WHERE alias=?)")?;
            let mut entries = q.query(params![eco, key])?;
            while let Some(entry) = entries.next()? {
                if Record::parse(
                    eco,
                    entry.get_ref(1)?.as_str()?,
                    entry.get_ref(2)?.as_blob()?,
                )?
                .id == *key
                {
                    removed.push(entry.get(0)?);
                }
            }
            if let Some(t) = current.get(key) {
                previous.insert(key.clone(), t.clone());
            } else if let Some(t) = outside_index {
                // Never discard a warning just because a listing omitted it.
                // Keep checking the individual record during future refreshes.
                previous.insert(key.clone(), t);
                verified_by_id += 1;
            } else {
                previous.remove(key);
            }
            items.extend(rows);
            applied += 1;
        }
    }
    ensure!(count == 0 || applied > 0, "Pending records unavailable");
    remove(db, &removed)?;
    for item in items {
        insert(db, &item)?;
    }
    db.execute(
        "INSERT OR REPLACE INTO manifests VALUES (?,?)",
        params![eco, compress(&serde_json::to_vec(&previous)?)?],
    )?;
    Ok((
        newest.context("Empty source")?.to_rfc3339(),
        (count - applied).try_into()?,
        verified_by_id,
    ))
}
fn cisa(db: &Connection, raw: &[u8]) -> Result<String> {
    let data: Json = serde_json::from_slice(raw)?;
    let published = stamp(string(&data["dateReleased"])?)?;
    let rows = array(&data["vulnerabilities"])?;
    ensure!(
        data["count"].as_u64() == Some(rows.len() as u64) && !rows.is_empty(),
        "Incomplete CISA list"
    );
    let (n, last): (usize, Option<String>) =
        db.query_row("SELECT count(*),max(added) FROM known", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    ensure!(
        rows.len() * 100 >= n * 98 && last.is_none_or(|t| published.date_naive().to_string() >= t),
        "Stale CISA list"
    );
    db.execute("DELETE FROM known", [])?;
    let mut add = db.prepare("INSERT INTO known(id,added) VALUES (?,?)")?;
    for row in rows {
        let id = string(&row["cveID"])?;
        let day = string(&row["dateAdded"])?;
        ensure!(
            CVE.is_match(id) && day.parse::<NaiveDate>()? <= published.date_naive(),
            "Invalid date or CVE"
        );
        add.execute([id, day])?;
    }
    Ok(published.to_rfc3339())
}
fn brew(db: &Connection, body: &[u8]) -> Result<String> {
    let mut previous = vec![];
    let mut pin = vec![];
    let mut q = db.prepare("SELECT rowid,name,data FROM records WHERE eco='Homebrew'")?;
    let mut prior = q.query([])?;
    while let Some(v) = prior.next()? {
        previous.push(v.get::<_, i64>(0)?);
        if v.get_ref(1)?.as_str()? == "brotli" {
            let r = Record::parse("Homebrew", "brotli", v.get_ref(2)?.as_blob()?)?;
            if r.origin == "upstream" {
                pin.push(r);
            }
        }
    }
    drop(prior);
    let raw = limited(GzDecoder::new(body), 224_000_000)?;
    ensure!(raw.ends_with(&[0; 1024]), "Incomplete archive");
    let mut archive = tar::Archive::new(&raw[..]);
    let mut keys = HashSet::new();
    let mut newest = None;
    let mut records = vec![];
    for (n, entry) in archive.entries()?.enumerate() {
        ensure!(n < 80_000, "Too many files");
        let file = entry?;
        let path = file.path()?.to_str().context("Invalid path")?.to_owned();
        if !path.starts_with("advisory-database-main/advisories/")
            || file.header().entry_type().is_dir()
        {
            continue;
        }
        ensure!(
            file.header().entry_type().is_file() && file.size() <= 4_000_000,
            "Bad advisory file"
        );
        // Never unpack the archive. The only accepted entries are advisory JSON data.
        let j: Json = serde_json::from_slice(&limited(file, 4_000_000)?)?;
        let key = string(&j["id"])?;
        ensure!(
            path == format!("advisory-database-main/advisories/{key}.json")
                && keys.insert(key.to_owned())
                && string(&j["schema_version"])?.starts_with("1."),
            "Bad identifier"
        );
        let t = stamp(string(&j["modified"])?)?;
        newest = Some(newest.map_or(t, |old: DateTime<Utc>| old.max(t)));
        if let Some(when) = j.get("withdrawn") {
            stamp(string(when)?)?;
            continue;
        }
        let parts = array(&j["affected"])?;
        ensure!(!parts.is_empty(), "Empty advisory");
        for part in parts {
            records.push(record(&j, part, "Homebrew")?);
        }
    }
    ensure!(
        !records.is_empty() && records.len() * 10 >= previous.len() * 9,
        "Incomplete archive"
    );
    remove(db, &previous)?;
    for row in records {
        insert(db, &row)?;
    }
    for row in pin {
        if !db.prepare("SELECT 1 FROM aliases JOIN records ON ref=records.rowid WHERE alias=? AND eco='Homebrew' AND name='brotli'")?.exists([&row.display])? {insert(db,&row)?;}
    }
    Ok(newest.context("No records")?.to_rfc3339())
}
fn state(db: &Connection) -> Result<State> {
    let mut q = db.prepare("SELECT name,etag,modified,checked FROM feed_state")?;
    let rows = q.query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?))))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn endpoint(k: &str) -> (String, usize) {
    match k {
        "Homebrew" => (BREW.into(), 48_000_000),
        "Composer" => (REGISTRY.into(), 24_000_000),
        "CISA" => (CISA.into(), 8_000_000),
        name => (
            format!("{OSV}{name}/modified_id.csv"),
            if name == "npm" {
                32_000_000
            } else {
                10_000_000
            },
        ),
    }
}
fn populate(
    seed: &Path,
    folder: &Path,
    fetch: &impl Fetch,
    providers: &[&str],
    batch: usize,
) -> Result<Refresh> {
    let target = folder.join("catalog.sqlite");
    let lock_path = folder.join("update.lock");
    ensure!(
        !lock_path.is_symlink()
            && (!lock_path.try_exists()?
                || (!platform::redirected(&lock_path)? && lock_path.is_file())),
        "Invalid update lock"
    );
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(&lock_path)?;
    lock.try_lock()?;
    ensure!(
        !platform::redirected(seed)?
            && (!target.try_exists()? || (!platform::redirected(&target)? && target.is_file()))
            && !target.is_symlink(),
        "Invalid catalog"
    );
    let prior = Connection::open_with_flags(seed, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    prior.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let before = state(&prior)?;
    let base: String = prior.query_row("SELECT stamp FROM meta", [], |r| r.get(0))?;
    let baseline = stamp(&base)?;
    ensure!(baseline <= Utc::now(), "Future catalog");
    if target != seed
        && target.exists()
        && let Ok(t) = Catalog::checked_stamp(&target)
    {
        ensure!(
            stamp(&t)? <= baseline
                && !before
                    .values()
                    .any(|(_, _, checked)| stamp(checked).is_err()),
            "Another update won"
        );
        // The conservative floor can stay unchanged when a single source is down.
        // If the seed isn't already that newest usable cache, retry on the next check.
        ensure!(stamp(&t)? < baseline, "New cache already available");
    }
    drop(prior);
    let checked = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut result = Refresh::state("unchanged");
    result.checked_at = Some(checked.clone());
    let scratch = tempfile::tempdir_in(folder)?;
    let path = scratch.path().join("next.sqlite");
    let mut db = None;
    let mut unchanged = vec![];
    thread::scope(|scope| -> Result<()> {
        let jobs = providers
            .iter()
            .map(|&key| {
                let tag = before.get(key).map_or("", |s| s.0.as_str());
                let (url, cap) = endpoint(key);
                (key, tag, scope.spawn(move || fetch.get(&url, tag, cap)))
            })
            .collect::<Vec<_>>();
        for (key, old, job) in jobs {
            let (tag, body) = match job
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("Feed failed")))
            {
                Ok((tag, None)) if !tag.is_empty() && tag == old => {
                    unchanged.push(key);
                    result.unchanged.push(key.to_owned());
                    continue;
                }
                Ok((tag, Some(body))) if tag.is_empty() || ETAG.is_match(&tag) => (tag, body),
                _ => {
                    result.failed.push(key.to_owned());
                    continue;
                }
            };
            if db.is_none() {
                fs::copy(seed, &path)?;
                let writable =
                    Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                writable.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA journal_mode=MEMORY; PRAGMA synchronous=FULL; BEGIN;")?;
                db = Some(writable);
            }
            let sp = db.as_mut().unwrap().savepoint()?;
            let apply = || -> Result<(u32, u32)> {
                let (last, pending, direct) = match key {
                    "Homebrew" => (brew(&sp, &body)?, 0, 0),
                    "Composer" => (composer::update(&sp, &body)?, 0, 0),
                    "CISA" => (cisa(&sp, &body)?, 0, 0),
                    _ => osv(&sp, key, &body, fetch, batch)?,
                };
                let old = before.get(key);
                if let Some((_, prev, _)) = old {
                    ensure!(stamp(&last)? >= stamp(prev)?, "Stale release");
                }
                let (newtag, date) = if pending > 0 {
                    ("", old.map_or(base.as_str(), |s| s.2.as_str()))
                } else if direct > 0 {
                    // A bulk-list ETag alone can't verify an omitted record.
                    ("", checked.as_str())
                } else {
                    (tag.as_str(), checked.as_str())
                };
                sp.execute(
                    "INSERT OR REPLACE INTO feed_state VALUES(?,?,?,?)",
                    params![key, newtag, last, date],
                )?;
                Ok((pending, direct))
            };
            match apply() {
                Ok((n, direct)) => {
                    sp.commit()?;
                    if direct > 0 {
                        result.verified_by_id.insert(key.into(), direct);
                    }
                    if n > 0 {
                        result.pending.insert(key.into(), n);
                    }
                    result.refreshed.push(key.into());
                }
                Err(_) => {
                    sp.finish()?;
                    result.failed.push(key.into());
                }
            }
        }
        Ok(())
    })?;
    if let Some(tx) = db
        && !result.refreshed.is_empty()
    {
        for name in unchanged {
            tx.execute(
                "UPDATE feed_state SET checked=? WHERE name=?",
                [checked.as_str(), name],
            )?;
        }
        let after = state(&tx)?;
        let floor = PROVIDERS
            .iter()
            .map(|k| stamp(after.get(*k).map_or(base.as_str(), |v| v.2.as_str())))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .min()
            .context("No sources")?;
        ensure!(floor >= baseline, "Catalog moved backwards");
        tx.execute(
            "UPDATE meta SET stamp=?,count=(SELECT count(*) FROM records)",
            [floor.to_rfc3339()],
        )?;
        tx.execute_batch("COMMIT;")?;
        drop(tx);
        Catalog::checked_stamp(&path)?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)?
            .sync_all()?;
        fs::rename(&path, &target)?;
    }
    result.status = if result.failed.len() == providers.len() {
        "unavailable"
    } else if !result.failed.is_empty() || !result.pending.is_empty() {
        "partial"
    } else if !result.refreshed.is_empty() {
        "updated"
    } else {
        "unchanged"
    }
    .into();
    Ok(result)
}
pub fn refresh(seed: &Path, home: &Path, brew: bool, daily: bool) -> Result<Refresh> {
    let folder = platform::root(home);
    platform::dir(&folder)?;
    let sources = if brew {
        &PROVIDERS[..]
    } else {
        &PROVIDERS[..PROVIDERS.len() - 1]
    };
    let mut result = populate(
        seed,
        &folder,
        &Network::new(daily),
        sources,
        if daily { DAILY_BATCH } else { BATCH },
    )?;
    result.sources = sources.iter().map(|s| s.to_string()).collect();
    Ok(result)
}

#[cfg(test)]
mod tests;
