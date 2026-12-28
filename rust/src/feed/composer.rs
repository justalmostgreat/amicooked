//! Supplement OSV with Packagist's global advisory feed. No package-specific queries.
//! A range we cannot interpret blocks the suggestion of an automatic update.
use super::*;
use crate::versions::Version;

const ECO: &str = "Packagist";
static PKSA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^PKSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$").unwrap());
static GHSA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$").unwrap());
static PACKAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+$").unwrap());
static TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(>=|<=|<|==|=)?\s*([vV]?[0-9][0-9a-zA-Z._+-]*)$").unwrap());

fn interval(rule: &str) -> Option<Interval> {
    let rule = rule.trim();
    let mut start = None;
    let mut end = None;
    let mut closed = false;
    if let Some((a, b)) = rule.split_once(" - ") {
        // Composer's partial upper hyphen bounds are wildcards, not exact releases.
        if b.matches('.').count() < 2 {
            return None;
        }
        start = Some(a.trim());
        end = Some(b.trim());
        closed = true;
    } else if rule != "*" {
        let parts: Vec<_> = if rule.contains(',') {
            rule.split(',').collect()
        } else if TOKEN.is_match(rule) {
            vec![rule]
        } else {
            rule.split_whitespace().collect()
        };
        if parts.is_empty() || parts.len() > 2 {
            return None;
        }
        for part in &parts {
            let m = TOKEN.captures(part.trim())?;
            let v = m.get(2)?.as_str();
            match m.get(1).map_or("", |s| s.as_str()) {
                ">=" if start.is_none() => start = Some(v),
                "<" | "<=" if end.is_none() => {
                    end = Some(v);
                    closed = &m[1] == "<=";
                }
                "" | "=" | "==" if parts.len() == 1 => {
                    start = Some(v);
                    end = Some(v);
                    closed = true;
                }
                _ => return None,
            }
        }
    }
    let lo = start.unwrap_or("0");
    let min = Version::parse(ECO, lo)?;
    let event = |k: &str, v: &str| BTreeMap::from([(k.to_owned(), v.to_owned())]);
    let mut events = vec![event("introduced", lo)];
    if let Some(hi) = end {
        let max = Version::parse(ECO, hi)?;
        if min > max || (min == max && !closed) {
            return None;
        }
        events.push(event(if closed { "last_affected" } else { "fixed" }, hi));
    }
    Some(Interval {
        kind: "ECOSYSTEM".into(),
        events,
    })
}

fn item(row: &Json, key: &str, name: &str) -> Result<Record> {
    let id = string(&row["advisoryId"])?;
    ensure!(
        PKSA.is_match(id) && row["packageName"] == key && PACKAGE.is_match(name),
        "Mismatched registry record"
    );
    let mut aliases = BTreeSet::new();
    if let Some(cve) = row["cve"].as_str().filter(|s| CVE.is_match(s)) {
        aliases.insert(cve.to_owned());
    }
    for source in optional(&row["sources"])?.iter().chain([row]) {
        if let Some(value) = source["remoteId"].as_str() {
            let key = value
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim_end_matches(".yaml");
            if GHSA.is_match(key) {
                aliases.insert(key.to_string());
            }
        }
    }
    let published = format!("{}Z", string(&row["reportedAt"])?.replace(' ', "T"));
    stamp(&published)?;
    let bounds = string(&row["affectedVersions"])?;
    ensure!(clean(bounds, 8192), "Missing registry ranges");
    let ranges = bounds
        .replace("||", "|")
        .split('|')
        .map(|s| interval(s).unwrap_or_default())
        .collect();
    let level = match row["severity"].as_str() {
        Some(v @ ("critical" | "high" | "medium" | "low")) => v,
        Some("moderate") => "medium",
        _ => "unknown",
    };
    let summary = row["title"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(320)
        .collect();
    Ok(Record {
        id: id.into(),
        display: aliases.first().map_or(id, String::as_str).into(),
        aliases: aliases.into_iter().collect(),
        published,
        name: normalize(ECO, name),
        eco: ECO.into(),
        origin: "Packagist".into(),
        level: level.into(),
        ranges,
        summary,
        ..Default::default()
    })
}

pub(super) fn update(db: &Connection, raw: &[u8]) -> Result<String> {
    let feed: Json = serde_json::from_slice(raw)?;
    let groups = feed["advisories"]
        .as_object()
        .context("Missing advisory map")?;
    ensure!(groups.len() >= 1500, "Incomplete public index");
    // A distinct PKSA ID owns these rows, even where a matching OSV row
    // carries the PKSA ID as one of its aliases. Preserve OSV-only records.
    let mut prior = BTreeMap::new();
    {
        let mut q=db.prepare("SELECT rowid,name,data FROM records WHERE eco='Packagist' AND rowid IN (SELECT ref FROM aliases WHERE alias GLOB 'PKSA-*')")?;
        let mut rows = q.query([])?;
        while let Some(v) = rows.next()? {
            let r = Record::parse(ECO, v.get_ref(1)?.as_str()?, v.get_ref(2)?.as_blob()?)?;
            if PKSA.is_match(&r.id) {
                prior.insert(
                    (r.id.clone(), r.name.clone()),
                    (v.get::<_, i64>(0)?, serde_json::to_vec(&r)?),
                );
            }
        }
    }
    let old_len = prior.len();
    let mut newest = None;
    let mut seen = HashSet::new();
    let mut update = vec![];
    let mut removed = vec![];
    for (key, rows) in groups {
        ensure!(clean(key, 512), "Bad registry group");
        let names = key.split(',').map(str::trim).collect::<Vec<_>>();
        ensure!(names.len() <= 10, "Unexpected package list");
        for row in array(rows)? {
            let id = string(&row["advisoryId"])?;
            ensure!(seen.insert(id), "Repeated registry ID");
            for name in &names {
                let entry = item(row, key, name)?;
                let t = stamp(&entry.published)?;
                newest = Some(newest.map_or(t, |s: DateTime<Utc>| s.max(t)));
                if let Some((rowid, bytes)) = prior.remove(&(entry.id.clone(), entry.name.clone()))
                {
                    if serde_json::to_vec(&entry)? == bytes {
                        continue;
                    }
                    removed.push(rowid);
                }
                update.push(entry);
            }
        }
    }
    ensure!(
        seen.len() >= 9000 && prior.len() * 100 <= old_len * 2,
        "Incomplete registry feed"
    );
    removed.extend(prior.into_values().map(|v| v.0));
    remove(db, &removed)?;
    for r in update {
        insert(db, &r)?;
    }
    Ok(newest.context("No registry records")?.to_rfc3339())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        catalog::select,
        versions::{Matcher, Status::*},
    };
    use serde_json::json;
    fn row(rule: &str) -> Result<Record> {
        let j = json!({"packageName":"demo/example","advisoryId":"PKSA-aaaa-bbbb-cccc","reportedAt":"2025-01-01 11:12:13",
             "cve":"CVE-2025-12345","affectedVersions":rule,"sources":[{"remoteId":"GHSA-xxxx-xxxx-xxxx"}]});
        item(&j, "demo/example", "demo/example")
    }
    #[test]
    fn registry_bounds_and_unsupported_not_guessed() -> Result<()> {
        for (rule, raw, status) in [
            (">=8,<8.8.1|>=7,<7.19.1", "7.15.2", Affected),
            (">=8,<8.8.1|>=7,<7.19.1", "7.19.1", Outside),
            (">=8,<8.8.1||>=7,<7.19.1", "8.1.0", Affected),
            (">=7 <7.4.4", "7.4.3", Affected),
            ("=7.4.3", "7.4.4", Outside),
            ("7.4.0 - 7.4.4", "7.4.4", Affected),
            ("7.0 - 7.4", "7.4.4", Unknown),
            ("<=7.4.4", "7.4.4", Affected),
            (">=7,<=7.1.1", "7.1.2", Outside),
            ("dev-main|<7.1", "7.2", Unknown),
            (">=foo", "7.2", Unknown),
            ("<8,", "8.1", Unknown),
        ] {
            let r = row(rule)?;
            assert_eq!(
                Matcher::new(&r)
                    .check(&r, Version::parse(ECO, raw).as_ref())
                    .0,
                status,
                "{rule}"
            );
        }
        Ok(())
    }
    #[test]
    fn alternate_source_can_block_suggested_fix() -> Result<()> {
        for reverse in [false, true] {
            let mut osv = row("<7.15.2")?;
            osv.id = "GHSA-xxxx-xxxx-xxxx".into();
            let mut list = vec![osv, row("<7.19.1")?];
            if reverse {
                list.reverse();
            }
            let records = select(list);
            assert_eq!(records.len(), 1);
            let (r, m) = &records[0];
            assert_eq!(
                m.check(r, Version::parse(ECO, "7.15.2").as_ref()).0,
                Affected
            );
            assert_eq!(
                m.check(r, Version::parse(ECO, "7.19.2").as_ref()).0,
                Outside
            );
        }
        Ok(())
    }
}
