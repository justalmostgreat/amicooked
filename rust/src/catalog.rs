//! Read the same immutable SQLite snapshot as the portable edition. No feed requests.
use crate::versions::Matcher;
use anyhow::{Context, Result, ensure};
use flate2::read::ZlibDecoder;
use rusqlite::{Connection, OpenFlags, Params};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    path::Path,
};

#[derive(Deserialize, Debug, Default)]
pub struct Interval {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default, Debug)]
pub struct Record {
    pub id: String,
    pub eco: String,
    pub name: String,
    pub display: String,
    pub aliases: Vec<String>,
    pub published: String,
    pub summary: String,
    pub level: String,
    pub ranges: Vec<Interval>,
    pub versions: Vec<String>,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub confidence: String,
}
impl Record {
    pub fn parse(eco: &str, name: &str, bytes: &[u8]) -> Result<Self> {
        let row = match bytes.first() {
            Some(b'[') => {
                let (id, published, aliases): (String, String, Vec<String>) =
                    serde_json::from_slice(bytes)?;
                ensure!(id.starts_with("MAL-"), "Unexpected compact record");
                Self {
                    display: id.clone(),
                    id,
                    eco: eco.into(),
                    name: name.into(),
                    aliases,
                    published,
                    summary: format!("Malicious code in {name} ({eco})"),
                    level: "critical".into(),
                    ranges: vec![Interval {
                        kind: "SEMVER".into(),
                        events: vec![BTreeMap::from([("introduced".into(), "0".into())])],
                    }],
                    ..Default::default()
                }
            }
            Some(b'Z') => {
                let mut reader = ZlibDecoder::new(&bytes[1..]);
                let mut raw = Vec::new();
                reader.by_ref().take(64_000_001).read_to_end(&mut raw)?;
                ensure!(
                    raw.len() <= 64_000_000 && reader.total_in() == (bytes.len() - 1) as u64,
                    "Bad compressed advisory"
                );
                serde_json::from_slice(&raw)?
            }
            _ => serde_json::from_slice(bytes)?,
        };
        ensure!(
            row.name == name && row.eco == eco,
            "Catalog package key mismatch"
        );
        Ok(row)
    }
    fn identity(&self) -> &str {
        if self.display.starts_with("CVE-") {
            return &self.display;
        }
        std::iter::once(&self.id)
            .chain(&self.aliases)
            .find(|id| id.starts_with("GHSA-"))
            .unwrap_or(&self.id)
    }
    pub fn describe(&self) -> String {
        let mut labels = Vec::new();
        for rng in &self.ranges {
            let mut start = String::new();
            for event in &rng.events {
                if let Some(v) = event.get("introduced") {
                    start = if v == "0" {
                        "All versions".into()
                    } else {
                        format!("From {v}")
                    };
                } else if !start.is_empty() {
                    let until = if let Some(v) = event.get("last_affected") {
                        format!("through {v}")
                    } else {
                        format!(
                            "before {}",
                            event
                                .get("fixed")
                                .or_else(|| event.get("limit"))
                                .map_or("?", String::as_str)
                        )
                    };
                    let label = if start == "All versions" {
                        until
                    } else {
                        format!("{start} {until}")
                    };
                    if !labels.contains(&label) {
                        labels.push(label);
                    }
                    start.clear();
                }
            }
            if !start.is_empty() && !labels.contains(&start) {
                labels.push(start);
            }
        }
        if !labels.is_empty() {
            labels.join(" or ")
        } else {
            match self.versions.len() {
                0 => "Version range unavailable".into(),
                1 => "1 listed release".into(),
                n => format!("{n} listed releases"),
            }
        }
    }
}

/// Prefer the reviewed alias and merge only records from the same provider ID.
pub fn select(records: Vec<Record>) -> Vec<(Record, Matcher)> {
    let mut out: Vec<Record> = Vec::with_capacity(records.len());
    let mut seen = HashMap::new();
    for mut item in records {
        let key = (
            item.eco.clone(),
            item.name.clone(),
            item.identity().to_owned(),
        );
        let pos = *seen.entry(key).or_insert(out.len());
        if pos == out.len() {
            out.push(item);
            continue;
        }
        let prev = &mut out[pos];
        if prev.id == item.id {
            prev.ranges.append(&mut item.ranges);
            prev.versions.append(&mut item.versions);
        } else if !prev.id.starts_with("GHSA-") && item.id.starts_with("GHSA-") {
            *prev = item
        }
    }
    out.into_iter()
        .map(|r| {
            let m = Matcher::new(&r);
            (r, m)
        })
        .collect()
}

#[derive(Serialize)]
pub struct Meta {
    pub refresh: crate::update::Refresh,
    pub date: String,
    pub count: usize,
    pub kev: usize,
    pub homebrew: usize,
}
pub struct Catalog {
    pub db: Connection,
    pub known: HashMap<String, String>,
    pub meta: Meta,
}
impl Catalog {
    fn connect(path: &Path) -> Result<Connection> {
        let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .context("Cannot open local catalog. Keep amiaffected-mac.sqlite beside the executable or provide --catalog.")?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }
    pub fn stamp(path: &Path) -> Result<String> {
        Ok(Self::connect(path)?.query_row("SELECT stamp FROM meta", [], |r| r.get(0))?)
    }
    pub fn checked_stamp(path: &Path) -> Result<String> {
        let db = Self::connect(path)?;
        let check: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        ensure!(
            check == "ok",
            "The cached catalog did not pass its integrity check"
        );
        let stamp:String=db.query_row("SELECT stamp FROM meta WHERE count=(SELECT count(*) FROM records) AND (SELECT count(*) FROM feed_state)=4 AND EXISTS(SELECT 1 FROM known) AND EXISTS(SELECT 1 FROM aliases) AND EXISTS(SELECT 1 FROM news)",[],|r|r.get(0))?;
        chrono::DateTime::parse_from_rfc3339(&stamp)?;
        Ok(stamp)
    }
    pub fn open(path: &Path) -> Result<Self> {
        let db = Self::connect(path)?;
        let (date, count) = db.query_row("SELECT stamp,count FROM meta", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
        let homebrew = db.query_row(
            "SELECT count(*) FROM records WHERE eco='Homebrew'",
            [],
            |r| r.get(0),
        )?;
        let known = db
            .prepare("SELECT id,added FROM known")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        let meta = Meta {
            refresh: crate::update::Refresh::state("offline"),
            date,
            count,
            kev: known.len(),
            homebrew,
        };
        Ok(Self { db, known, meta })
    }
    fn read(&self, sql: &str, params: impl Params) -> Result<Vec<Record>> {
        let mut statement = self.db.prepare_cached(sql)?;
        let mut rows = statement.query(params)?;
        let mut found = vec![];
        while let Some(row) = rows.next()? {
            found.push(Record::parse(
                row.get_ref(0)?.as_str()?,
                row.get_ref(1)?.as_str()?,
                row.get_ref(2)?.as_blob()?,
            )?);
        }
        Ok(found)
    }
    pub fn by_id(&self, id: &str) -> Result<Vec<Record>> {
        self.read("SELECT eco,name,data FROM records WHERE rowid IN (SELECT ref FROM aliases WHERE alias=?)",[id])
    }
    pub fn package(&self, eco: &str, name: &str) -> Result<Vec<Record>> {
        self.read(
            "SELECT eco,name,data FROM records WHERE eco=? AND name=?",
            [eco, name],
        )
    }
    pub fn has_package(&self, eco: &str, name: &str) -> Result<bool> {
        Ok(self
            .db
            .prepare_cached("SELECT 1 FROM records WHERE eco=? AND name=? LIMIT 1")?
            .exists([eco, name])?)
    }
    pub fn recent(&self, limit: usize) -> Result<Vec<Record>> {
        self.read("SELECT r.eco,r.name,r.data FROM news n JOIN records r ON n.ref=r.rowid ORDER BY n.published DESC LIMIT ?",[limit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires the full offline snapshot in ../dist"]
    fn complete_catalog() -> Result<()> {
        let path = std::env::var_os("AMIAFFECTED_MAC_TEST_DB")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| "../dist/amiaffected-mac.sqlite".into());
        let db = Catalog::open(&path)?;
        let mut stmt = db.db.prepare("SELECT eco,name,data FROM records")?;
        let mut cursor = stmt.query([])?;
        let mut count = 0;
        while let Some(row) = cursor.next()? {
            let entry = Record::parse(
                row.get_ref(0)?.as_str()?,
                row.get_ref(1)?.as_str()?,
                row.get_ref(2)?.as_blob()?,
            )?;
            let matcher = Matcher::new(&entry);
            assert_eq!(
                matcher.check(&entry, None).0,
                crate::versions::Status::Unknown
            );
            count += 1;
        }
        assert_eq!(count, db.meta.count);
        println!("Verified {count} records");
        Ok(())
    }

    #[test]
    fn compressed_and_plain() {
        use std::io::Write;
        let normal=br#"{"eco":"npm","id":"A","aliases":[],"name":"x","display":"A","published":"","level":"low","ranges":[],"summary":"ok","versions":[]}"#;
        let mut z = flate2::write::ZlibEncoder::new(vec![b'Z'], flate2::Compression::default());
        z.write_all(normal).unwrap();
        let bytes = z.finish().unwrap();
        assert_eq!(Record::parse("npm", "x", &bytes).unwrap().id, "A");
        assert_eq!(Record::parse("npm", "x", normal).unwrap().id, "A");
        assert!(Record::parse("npm", "bad", normal).is_err());
        assert!(Record::parse("npm", "x", b"Zbad").is_err());
        let compact = Record::parse("npm", "x", br#"["MAL-2025-123","2025",[]]"#).unwrap();
        assert_eq!(compact.describe(), "All versions");
    }
    #[test]
    fn alias_priority() {
        let make = |id: &str| Record {
            id: id.into(),
            display: "CVE-2025-6514".into(),
            versions: vec![id.into()],
            ..Default::default()
        };
        let rows = select(vec![
            make("PYSEC-a"),
            make("GHSA-1"),
            make("GHSA-1"),
            make("GHSA-2"),
        ]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0.versions, ["GHSA-1", "GHSA-1"]);
    }
}
