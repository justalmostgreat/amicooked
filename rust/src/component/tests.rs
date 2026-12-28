use super::*;
use crate::inventory::{INSTALLED, Inventory};
use serde_json::json;
use std::{os::unix::fs::symlink, path::PathBuf};
use tempfile::{TempDir, tempdir};

const BUNDLE: &str = "libexec/lib/perl5/arch/auto/IO/Compress/Brotli/Brotli.bundle";
const LINK: &str = "/opt/homebrew/opt/brotli/lib/libbrotlidec.1.dylib";

fn put(file: &Path, body: impl AsRef<[u8]>) {
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, body).unwrap();
}

fn bottle_fixture() -> (TempDir, PathBuf) {
    let root = tempdir().unwrap();
    let keg = root
        .path()
        .canonicalize()
        .unwrap()
        .join("Cellar/exiftool/13.68");
    let receipt = json!({"source":{"tap":"homebrew/core","versions":{"stable":"13.68"}},"poured_from_bottle":true,
       "runtime_dependencies":[{"full_name":"brotli","version":"1.2.1","declared_directly":true}],"linkage_files":[BUNDLE]});
    put(&keg.join("INSTALL_RECEIPT.json"), receipt.to_string());
    put(
        &keg.join(".brew/exiftool.rb"),
        "class Exiftool < Formula\nfile \"Patches/exiftool/unbundle-brotli.diff\"\ndef install\nrm_r(\"brotli\")\nend\nend\n",
    );
    put(
        &keg.join("libexec/lib/perl5/Image/ExifTool.pm"),
        "package Image::ExifTool;",
    );
    (root, keg)
}

fn classify(keg: &Path, name: &str, resource: &str, id: &str) -> Option<Status> {
    let site = Inventory::site(
        BREW,
        name,
        Some(filename(keg)),
        INSTALLED,
        &keg.join("INSTALL_RECEIPT.json"),
    )
    .unwrap();
    let record = Record {
        eco: BREW.into(),
        resource: resource.into(),
        name: name.into(),
        display: id.into(),
        ..Record::default()
    };
    inspect(&record, &site).map(|c| c.status)
}

#[test]
fn only_matching_certificate_advisory_uses_the_bundle_check() {
    let (_dir, keg) = bottle_fixture();
    let check = || classify(&keg, "exiftool", CA, "CVE-2024-39689").unwrap();
    assert_eq!(check(), Status::Outside);
    assert_eq!(classify(&keg, "exiftool", CA, "CVE-2025-0000"), None);
    assert_eq!(classify(&keg, "exiftool", "other", "CVE-2024-39689"), None);
    let pem = keg.join("libexec/lib/perl5/Mozilla/CA/cacert.pem");
    put(&pem, "truncated");
    assert_eq!(check(), Status::Unknown);
    put(&pem, "GLOBALTRUST 2020\n-----BEGIN CERTIFICATE-----\n");
    assert_eq!(check(), Status::Affected);
}

#[test]
fn missing_or_redirected_metadata_never_clears_a_match() {
    let (_dir, keg) = bottle_fixture();
    let check = || classify(&keg, "exiftool", CA, "CVE-2024-39689").unwrap();
    let path = keg.join(".brew/exiftool.rb");
    fs::remove_file(&path).unwrap();
    assert_eq!(check(), Status::Unknown);
    put(
        &path,
        "class Exiftool < Formula\nresource \"Mozilla::CA\"\ndef install\nend\nend",
    );
    assert_eq!(check(), Status::Unknown);
    put(&path, "class Exiftool < Formula\ndef install\nend\nend");
    symlink("missing", keg.join("libexec/lib/perl5/Mozilla")).unwrap();
    assert_eq!(check(), Status::Unknown);
}

fn mach(link: &str, version: u32) -> Vec<u8> {
    let size = (24 + link.len() + 1).next_multiple_of(8);
    let mut bytes = vec![0_u8; 32 + size];
    for (i, word) in [
        (0, 0xfeed_facf_u32),
        (12, 8),
        (16, 1),
        (20, size as u32),
        (32, 12),
        (36, size as u32),
        (40, 24),
        (48, version),
    ] {
        bytes[i..i + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[56..56 + link.len()].copy_from_slice(link.as_bytes());
    bytes
}

#[test]
fn malformed_or_unrelated_load_commands_are_not_proof() {
    let bundle = mach(LINK, 0x1_02_01);
    let parse = |data: &[u8]| decoder_link(data, Path::new(LINK));
    assert_eq!(parse(&bundle), Some(0x1_02_01));
    for i in 0..bundle.len() {
        assert_eq!(parse(&bundle[..i]), None);
    }
    for i in [0, 12, 16, 20, 32, 36, 40] {
        let mut malformed = bundle.clone();
        malformed[i..i + 4].fill(255);
        assert_eq!(parse(&malformed), None);
    }
    assert_eq!(parse(&mach("/other/libbrotlidec.1.dylib", 0x1_02_01)), None);
    assert_eq!(
        parse(&mach(
            "/opt/homebrew/opt/brotli/lib/libbrotlienc.1.dylib",
            0x1_02_01
        )),
        None
    );
}

#[test]
fn require_consistent_receipts_and_live_decoder_link() {
    let (_dir, keg) = bottle_fixture();
    let check = || classify(&keg, "exiftool", "IO::Compress::Brotli", "CVE-2020-8927").unwrap();
    let prefix = keg.ancestors().nth(3).unwrap();
    let lib = prefix.join("Cellar/brotli/1.2.1/lib/libbrotlidec.1.2.1.dylib");
    let link = prefix.join("opt/brotli/lib/libbrotlidec.1.dylib");
    let receipt = prefix.join("Cellar/brotli/1.2.1/INSTALL_RECEIPT.json");
    put(&keg.join(BUNDLE), mach(LINK, 0x1_02_01));
    assert_eq!(check(), Status::Unknown);
    put(&lib, "test library");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    symlink(&lib, &link).unwrap();
    assert_eq!(check(), Status::Unknown);
    put(
        &receipt,
        r#"{"source":{"tap":"homebrew/core","versions":{"stable":"1.2.1"}}}"#,
    );
    assert_eq!(check(), Status::Outside);
    put(&keg.join(BUNDLE), mach(LINK, 0x1_00_07));
    assert_eq!(check(), Status::Unknown);
    put(&keg.join(BUNDLE), mach(LINK, 0x1_02_01));
    put(
        &keg.join("INSTALL_RECEIPT.json"),
        fs::read_to_string(keg.join("INSTALL_RECEIPT.json"))
            .unwrap()
            .replace(BUNDLE, "../Brotli.bundle"),
    );
    assert_eq!(check(), Status::Unknown);
}

#[test]
fn git_component_version_is_distinct_from_git_version() {
    let tmp = tempdir().unwrap();
    let keg = tmp.path().canonicalize().unwrap().join("Cellar/git/2.56.1");
    let check = || classify(&keg, "git", SASL, "CVE-2026-86219").unwrap();
    let source = keg.join("share/perl5/Authen/SASL.pm");
    let module = keg.join("share/perl5/Authen/SASL/Perl/DIGEST_MD5.pm");
    assert_eq!(check(), Status::Unknown);
    put(&source, "# a comment\npackage Authen::SASL 2.2000;");
    put(&module, "package Authen::SASL::Perl::DIGEST_MD5 2.2000;");
    assert_eq!(check(), Status::Affected);
    put(&source, "package Authen::SASL 2.2100;");
    assert_eq!(check(), Status::Unknown);
    put(&module, "package Authen::SASL::Perl::DIGEST_MD5 2.2100;");
    assert_eq!(check(), Status::Outside);
    put(&source, "package Authen::SASL invalid;");
    assert_eq!(check(), Status::Unknown);
}

fn fixture_catalog() -> crate::catalog::Catalog {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE records (eco TEXT,name TEXT,data BLOB); CREATE TABLE aliases(alias TEXT,ref INTEGER);").unwrap();
    for (i, (name, resource, label)) in [
        ("exiftool", CA, "CVE-2024-39689"),
        ("git", SASL, "CVE-2026-86219"),
    ]
    .into_iter()
    .enumerate()
    {
        let data = json!({"id":format!("BREW-{name}-{label}"), "display":label,"name":name,
            "eco":BREW,"resource":resource,"aliases":[label],"published":"2026-01-01","summary":"Example","level":"high",
            "versions":[],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]});
        db.execute(
            "INSERT INTO records VALUES(?1,?2,?3)",
            rusqlite::params![BREW, name, data.to_string().as_bytes()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO aliases VALUES(?1,?2)",
            rusqlite::params![label, i + 1],
        )
        .unwrap();
    }
    crate::catalog::Catalog {
        db,
        known: Default::default(),
        meta: crate::catalog::Meta {
            refresh: crate::update::Refresh::state("offline"),
            date: "2026-01-01".into(),
            count: 2,
            homebrew: 2,
            packagist: 0,
            kev: 0,
        },
    }
}

#[test]
fn independent_installs_keep_their_own_proof_and_priority() {
    use crate::scan::{Filters, scan};
    let (root, good) = bottle_fixture();
    let bad = good.parent().unwrap().join("13.50");
    put(
        &bad.join("INSTALL_RECEIPT.json"),
        r#"{"source":{"tap":"homebrew/core"}}"#,
    );
    put(
        &bad.join("libexec/lib/perl5/Mozilla/CA/cacert.pem"),
        "GLOBALTRUST 2020\n-----BEGIN CERTIFICATE-----\n",
    );
    let mut inv = Inventory::new(root.path().to_owned(), "mac", false, 6);
    inv.cellar(good.ancestors().nth(2).unwrap());
    let db = fixture_catalog();
    let all = scan(&inv, &db, None, &Filters::default()).unwrap();
    assert_eq!(all.rows.len(), 1);
    assert_eq!(all.rows[0].evidence.len(), 1);
    assert_eq!(all.rows[0].evidence[0].version.as_deref(), Some("13.50"));
    assert_eq!(all.fix_plan.unwrap().len(), 1);
    let cve = scan(&inv, &db, Some("CVE-2024-39689"), &Filters::default()).unwrap();
    let evidence = &cve.rows[0].evidence;
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0].status, Status::Affected);
    assert_eq!(evidence[1].status, Status::Outside);
    assert!(evidence[1].fix.is_none());
    let text = crate::report::text(
        &cve,
        &crate::report::View {
            limit: 5,
            ..Default::default()
        },
    );
    assert!(text.contains("GLOBALTRUST 2020") && text.contains("does not bundle"));
    assert!(!text.contains(&root.path().to_string_lossy().to_string()));
}

#[test]
fn filtered_verdict_counts_and_plan_use_visible_rows() {
    use crate::scan::{Filters, scan};
    let (root, keg) = bottle_fixture();
    let cellar = keg.ancestors().nth(2).unwrap();
    let git = cellar.join("git/2.56.1");
    put(
        &git.join("INSTALL_RECEIPT.json"),
        r#"{"source":{"tap":"homebrew/core"}}"#,
    );
    put(
        &git.join("share/perl5/Authen/SASL.pm"),
        "package Authen::SASL 2.2000;",
    );
    put(
        &git.join("share/perl5/Authen/SASL/Perl/DIGEST_MD5.pm"),
        "package Authen::SASL::Perl::DIGEST_MD5 2.2000;",
    );
    let mut inv = Inventory::new(root.path().to_owned(), "mac", false, 6);
    inv.cellar(cellar);
    let db = fixture_catalog();
    let all = scan(&inv, &db, None, &Filters::default()).unwrap();
    assert_eq!(all.status, "affected");
    let step = &all.fix_plan.as_ref().unwrap()[0];
    assert_eq!(step["component"]["version"], "2.2000");
    assert_eq!(step["priority"], "Review");
    for share in [true, false] {
        let output = crate::report::text(
            &all,
            &crate::report::View {
                limit: 3,
                share,
                ..Default::default()
            },
        );
        assert!(output.contains("Server use is unverified"));
        assert!(output.contains("Authen::SASL 2.2000"));
        assert!(output.contains("client side"));
        assert!(!output.contains(&root.path().to_string_lossy().to_string()));
    }
    let targeted = scan(&inv, &db, Some("CVE-2024-39689"), &Filters::default()).unwrap();
    assert_eq!(targeted.status, "outside");
    for f in [
        Filters {
            kev: true,
            ..Default::default()
        },
        Filters {
            package: Some("exiftool"),
            ..Default::default()
        },
        Filters {
            exposure: Some("running"),
            ..Default::default()
        },
    ] {
        let result = scan(&inv, &db, None, &f).unwrap();
        assert_eq!(result.status, "clear");
        assert_eq!(result.counts, json!({"affected":0,"unknown":0,"outside":0}));
        assert!(result.fix_plan.unwrap().is_empty());
        assert!(result.rows.is_empty());
    }
}
