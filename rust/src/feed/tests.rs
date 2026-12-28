use super::*;
use serde_json::json;
use std::{path::PathBuf, sync::Mutex};
const BEFORE: &str = "2024-01-02T00:00:00Z";
const NOW: &str = "2024-01-03T01:02:03.123456789Z";
#[derive(Default)]
struct Fake {
    data: BTreeMap<String, Vec<u8>>,
    calls: Mutex<Vec<String>>,
    down: bool,
}
impl Fetch for Fake {
    fn get(&self, url: &str, tag: &str, cap: usize) -> Result<Download> {
        self.calls.lock().unwrap().push(url.to_owned());
        ensure!(!self.down, "offline");
        if let Some(body) = self.data.get(url) {
            ensure!(body.len() <= cap, "cap");
            return Ok(("\"new\"".into(), Some(body.clone())));
        }
        ensure!(!tag.is_empty(), "No mock");
        Ok((tag.to_owned(), None))
    }
}
fn row(eco: &str, id: &str, pkg: &str) -> Json {
    json!({"id":id,"schema_version":"1.5.0","aliases":["CVE-2024-12345"],"modified":NOW,"published":BEFORE,"summary":"Test summary",
        "database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":eco,"name":pkg},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]})
}
fn seed(dir: &Path) -> Result<PathBuf> {
    let p = dir.join("seed.sqlite");
    let db = Connection::open(&p)?;
    db.execute_batch("CREATE TABLE records(eco TEXT,name TEXT,data BLOB);CREATE TABLE aliases(alias TEXT,ref INTEGER,PRIMARY KEY(alias,ref));CREATE TABLE news(published TEXT,ref INTEGER);CREATE TABLE known(id TEXT PRIMARY KEY,added TEXT);CREATE TABLE manifests(eco TEXT PRIMARY KEY,body BLOB);CREATE TABLE meta(stamp TEXT,count INTEGER);CREATE TABLE feed_state(name TEXT PRIMARY KEY,etag TEXT,modified TEXT,checked TEXT);INSERT INTO known VALUES ('CVE-2024-12345','2024-01-01');")?;
    for eco in PROVIDERS {
        db.execute(
            "INSERT INTO feed_state VALUES(?,?,?,?)",
            [eco, "\"a\"", BEFORE, BEFORE],
        )?;
        if !matches!(eco, "CISA" | "Composer" | "Homebrew") {
            db.execute(
                "INSERT INTO manifests VALUES(?,?)",
                params![eco, compress(b"{}")?],
            )?;
        }
    }
    let item = row("npm", "TEST-123", "timer");
    insert(&db, &record(&item, &item["affected"][0], "npm")?)?;
    db.execute("INSERT INTO meta VALUES(?,1)", [BEFORE])?;
    Ok(p)
}
fn sample(eco: &str, id: &str, name: &str) -> Result<Fake> {
    let mut fetch = Fake::default();
    fetch
        .data
        .insert(endpoint(eco).0, format!("{NOW},{id}\n").into_bytes());
    fetch.data.insert(
        format!("{OSV}{eco}/{id}.json"),
        serde_json::to_vec(&row(eco, id, name))?,
    );
    Ok(fetch)
}
#[test]
fn updates_each_ecosystem_without_inventory() -> Result<()> {
    for (eco, name) in [
        ("npm", "example-timer"),
        ("PyPI", "example_timer"),
        ("Packagist", "demo/timer"),
    ] {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let original = seed(&root)?;
        let old = platform::hash_file(&original)?;
        let fetch = sample(eco, "TEST-456", name)?;
        let r = populate(&original, &root, &fetch, &PROVIDERS, BATCH)?;
        assert_eq!(r.status, "updated");
        assert_eq!(r.refreshed, [eco]);
        let path = root.join("catalog.sqlite");
        let db = Catalog::open(&path)?;
        assert_eq!(db.meta.count, 2);
        assert_eq!(db.package(eco, &normalize(eco, name))?.len(), 1);
        assert_eq!(db.by_id("TEST-456")?.len(), 1);
        drop(db);
        assert_eq!(old, platform::hash_file(&original)?);
        assert!(
            fetch
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|x| x.starts_with("https://") && !x.contains(name))
        );
        let before = platform::hash_file(&path)?;
        let r = populate(
            &path,
            &root,
            &Fake {
                down: true,
                ..Default::default()
            },
            &PROVIDERS,
            BATCH,
        )?;
        assert_eq!(r.status, "unavailable");
        assert_eq!(r.failed.len(), PROVIDERS.len());
        assert_eq!(before, platform::hash_file(&path)?);
        let r = populate(&path, &root, &Fake::default(), &PROVIDERS, BATCH)?;
        assert_eq!(r.status, "unchanged");
        assert_eq!(before, platform::hash_file(&path)?);
    }
    Ok(())
}
#[test]
fn partial_rollback_keeps_old_cisa_and_new_php() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let original = seed(&root)?;
    let mut fetch = sample("Packagist", "TEST-456", "demo/timer")?;
    fetch.data.insert(CISA.into(),serde_json::to_vec(&json!({"count":1,"dateReleased":NOW,"vulnerabilities":[{"cveID":"invalid","dateAdded":"2024-01-01"}]}))?);
    fetch.data.insert(BREW.into(), b"invalid archive".to_vec());
    let r = populate(&original, &root, &fetch, &PROVIDERS, BATCH)?;
    assert_eq!(r.status, "partial");
    assert_eq!(r.failed, ["CISA", "Homebrew"]);
    let db = Catalog::open(&root.join("catalog.sqlite"))?;
    assert_eq!(db.meta.count, 2);
    assert!(db.known.contains_key("CVE-2024-12345"));
    assert_eq!(stamp(&db.meta.date)?, stamp(BEFORE)?);
    Ok(())
}
#[test]
fn refuses_bad_metadata_and_conflicting_updates() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let original = seed(&root)?;
    let mut fetch = sample("npm", "TEST-456", "timer")?;
    fetch.data.insert(
        format!("{OSV}npm/TEST-456.json"),
        serde_json::to_vec(&row("npm", "WRONG", "timer"))?,
    );
    let r = populate(&original, &root, &fetch, &PROVIDERS, BATCH)?;
    assert_eq!(r.status, "partial");
    assert_eq!(r.failed, ["npm"]);
    assert!(!root.join("catalog.sqlite").exists());
    let locked = OpenOptions::new()
        .write(true)
        .open(root.join("update.lock"))?;
    locked.try_lock()?;
    assert!(populate(&original, &root, &fetch, &PROVIDERS, BATCH).is_err());
    for value in [
        "",
        "invalid\n",
        "2024-01-01T00:00:00Z,../x\n",
        "2003-02-01T00:00:00Z,x-1",
        "2099-01-01T00:00:00Z,x-1\n",
        "2003-02-01T00:00:00Z,x-1\n2003-02-01T00:00:00Z,x-1\n",
    ] {
        assert!(index(value.as_bytes()).is_err());
    }
    assert!(ETAG.is_match("\"ok\""));
    assert!(!ETAG.is_match("\"x\"\r\nX-Test: true"));
    assert!(limited(&b"four"[..], 3).is_err());
    Ok(())
}
#[test]
fn pending_and_withdrawal() -> Result<()> {
    let d = tempfile::tempdir()?;
    let root = d.path().canonicalize()?;
    let original = seed(&root)?;
    let mut fetch = sample("npm", "TEST-456", "timer")?;
    let other = sample("npm", "TEST-888", "other")?;
    fetch.data.extend(other.data);
    fetch.data.insert(
        endpoint("npm").0,
        format!("{NOW},TEST-456\n{NOW},TEST-888\n").into_bytes(),
    );
    let a = populate(&original, &root, &fetch, &PROVIDERS, 1)?;
    assert_eq!(a.status, "partial");
    assert_eq!(a.pending["npm"], 1);
    let path = root.join("catalog.sqlite");
    assert_eq!(Catalog::open(&path)?.meta.count, 2);
    let b = populate(&path, &root, &fetch, &PROVIDERS, 1)?;
    assert_eq!(b.status, "updated");
    assert_eq!(Catalog::open(&path)?.meta.count, 3);
    let next = "2024-01-04T00:00:00Z";
    fetch.data.insert(
        endpoint("npm").0,
        format!("{next},TEST-456\n{NOW},TEST-888\n").into_bytes(),
    );
    fetch.data.insert(
        format!("{OSV}npm/TEST-456.json"),
        serde_json::to_vec(&json!({"id":"TEST-456","modified":next,"withdrawn":next}))?,
    );
    let c = populate(&path, &root, &fetch, &PROVIDERS, 1)?;
    assert_eq!(c.status, "updated");
    let db = Catalog::open(&path)?;
    assert!(db.by_id("TEST-456")?.is_empty());
    assert_eq!(db.meta.count, 2);
    Ok(())
}
#[test]
fn removed_listing_keeps_an_individually_verified_warning_and_rechecks_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let original = seed(&root)?;
    let path = root.join("catalog.sqlite");
    let eco = "Packagist";
    let mut fetch = Fake::default();
    let mut listing = String::new();
    for i in 0..50 {
        let id = format!("TEST-{i:03}");
        listing.push_str(&format!("{NOW},{id}\n"));
        fetch.data.insert(
            format!("{OSV}{eco}/{id}.json"),
            serde_json::to_vec(&row(eco, &id, "example/timer"))?,
        );
    }
    fetch
        .data
        .insert(endpoint(eco).0, listing.as_bytes().to_vec());
    let a = populate(&original, &root, &fetch, &PROVIDERS, 50)?;
    assert_eq!(a.status, "updated");
    assert!(a.unchanged.contains(&"CISA".to_string()));
    let target = "TEST-000";
    let check = format!("https://api.osv.dev/v1/vulns/{target}");
    let remaining = listing.split_once('\n').unwrap().1.as_bytes().to_vec();
    fetch.data.insert(endpoint(eco).0, remaining);
    // An omission or a broken API must not delete a warning or mark it current.
    for response in [
        json!({"id":target,"modified":NOW,"affected":[]}),
        json!({"id":target,"modified":NOW,"affected":[{}]}),
        json!({"id":"TEST-999","modified":NOW,"withdrawn":NOW}),
        json!({"id":target,"modified":BEFORE,"withdrawn":BEFORE}),
    ] {
        fetch
            .data
            .insert(check.clone(), serde_json::to_vec(&response)?);
        let b = populate(&path, &root, &fetch, &PROVIDERS, BATCH)?;
        assert_eq!(b.failed, [eco]);
        assert_eq!(b.status, "partial");
        assert!(b.verified_by_id.is_empty());
        assert_eq!(Catalog::open(&path)?.by_id(target)?.len(), 1);
    }
    fetch.data.insert(
        check.clone(),
        serde_json::to_vec(&row(eco, target, "example/timer"))?,
    );
    for _ in 0..2 {
        let r = populate(&path, &root, &fetch, &PROVIDERS, BATCH)?;
        assert_eq!(r.status, "updated");
        assert_eq!(r.verified_by_id[eco], 1);
        assert_eq!(Catalog::open(&path)?.by_id(target)?.len(), 1);
        let conn = Connection::open(&path)?;
        assert!(state(&conn)?[eco].0.is_empty());
    }
    // Withdrawal from OSV itself is sufficient. Future checks can use ETags again.
    fetch.data.insert(
        check.clone(),
        serde_json::to_vec(&json!({"id":target,"modified":NOW,"withdrawn":NOW}))?,
    );
    let gone = populate(&path, &root, &fetch, &PROVIDERS, BATCH)?;
    assert_eq!(gone.status, "updated");
    assert!(gone.verified_by_id.is_empty());
    assert!(Catalog::open(&path)?.by_id(target)?.is_empty());
    assert!(!state(&Connection::open(&path)?)?[eco].0.is_empty());
    assert_eq!(
        fetch
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|s| **s == check)
            .count(),
        7
    );
    Ok(())
}
#[test]
fn valid_brew_archive_and_cisa() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let original = seed(&root)?;
    let mut fetch = Fake::default();
    let bytes = serde_json::to_vec(&row("Homebrew", "BREW-timer", "timer"))?;
    let mut a = tar::Builder::new(flate2::write::GzEncoder::new(vec![], Compression::fast()));
    let mut h = tar::Header::new_gnu();
    h.set_size(bytes.len().try_into()?);
    h.set_mode(0o600);
    h.set_cksum();
    a.append_data(
        &mut h,
        "advisory-database-main/advisories/BREW-timer.json",
        &bytes[..],
    )?;
    fetch.data.insert(BREW.into(), a.into_inner()?.finish()?);
    fetch.data.insert(CISA.into(),serde_json::to_vec(&json!({"count":1,"dateReleased":NOW,"vulnerabilities":[{"cveID":"CVE-2024-98765","dateAdded":"2024-01-02"}]}))?);
    let r = populate(&original, &root, &fetch, &PROVIDERS, BATCH)?;
    assert_eq!(r.status, "updated");
    assert_eq!(r.refreshed, ["CISA", "Homebrew"]);
    let db = Catalog::open(&root.join("catalog.sqlite"))?;
    assert!(db.known.contains_key("CVE-2024-98765"));
    assert_eq!(db.meta.homebrew, 1);
    assert_eq!(
        cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        Some("critical")
    );
    assert_eq!(cvss("incomplete"), None);
    Ok(())
}

#[test]
fn spikes_progress_across_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().canonicalize()?;
    let bundled = seed(&root)?;
    let mut changes = String::new();
    let mut fetch = Fake::default();
    for n in 0..11 {
        let key = format!("TEST-{n:04}");
        changes.push_str(&format!("{NOW},{key}\n"));
        fetch.data.insert(
            format!("{OSV}npm/{key}.json"),
            serde_json::to_vec(&row("npm", &key, "sample"))?,
        );
    }
    fetch.data.insert(endpoint("npm").0, changes.into_bytes());
    let a = populate(&bundled, &root, &fetch, &PROVIDERS, 4)?;
    assert_eq!(a.pending["npm"], 7);
    let path = root.join("catalog.sqlite");
    {
        let db = Catalog::open(&path)?;
        assert!(!db.by_id("TEST-0000")?.is_empty());
        assert!(!db.by_id("TEST-0010")?.is_empty());
    }
    let b = populate(&path, &root, &fetch, &PROVIDERS, 4)?;
    assert_eq!(b.pending["npm"], 3);
    let c = populate(&path, &root, &fetch, &PROVIDERS, 4)?;
    assert!(c.pending.is_empty());
    assert_eq!(Catalog::open(&path)?.meta.count, 12);
    Ok(())
}
