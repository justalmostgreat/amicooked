//! Narrow a formula match only when this installation supplies independent evidence.
//! Never load a Perl module or execute a formula, a discovered binary, or a helper.
use crate::{
    catalog::Record,
    inventory::{BREW, Site, Str, filename, read_bytes, read_file},
    versions::Status,
};
use serde::Serialize;
use serde_json::Value;
use std::{fs, io, path::Path};

#[derive(Debug, Serialize)]
pub struct Component {
    pub status: Status,
    pub name: Str,
    pub version: Option<String>,
    pub reason: Str,
}

impl Component {
    fn new(status: Status, name: Str, version: Option<String>, reason: Str) -> Self {
        Self {
            status,
            name,
            version,
            reason,
        }
    }
    pub fn server_only(&self) -> bool {
        self.name == SASL
    }
    fn unknown(name: Str) -> Self {
        Self::new(Status::Unknown, name, None, "Bundled component unverified")
    }
}

const SASL: &str = "Authen::SASL";
const CA: &str = "Mozilla::CA";
const DECODER: &str = "Brotli decoder";

pub fn inspect(record: &Record, site: &Site) -> Option<Component> {
    if site.eco != BREW || record.eco != BREW || record.name != site.name {
        return None;
    }
    let keg = site.path.parent()?;
    let has_id = |id: &str| record.display == id || record.aliases.iter().any(|v| v == id);
    Some(match (site.name.as_str(), record.resource.as_str()) {
        ("git", SASL) if has_id("CVE-2026-86219") => {
            sasl(keg).unwrap_or_else(|| Component::unknown(SASL))
        }
        ("exiftool", CA) if has_id("CVE-2024-39689") => {
            certificates(keg).unwrap_or_else(|| Component::unknown(CA))
        }
        ("exiftool", "IO::Compress::Brotli") if has_id("CVE-2020-8927") => {
            brotli(keg).unwrap_or_else(|| Component::unknown(DECODER))
        }
        _ => return None,
    })
}

fn sasl(keg: &Path) -> Option<Component> {
    let text = read_file(&keg.join("share/perl5/Authen/SASL.pm"), 128_000).ok()?;
    let declaration = text
        .lines()
        .find(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))?;
    let version = declaration
        .trim()
        .strip_prefix("package Authen::SASL ")?
        .strip_suffix(';')?;
    // This module uses Perl's decimal release numbering (2.2000, 2.2100).
    let decimal = version.strip_prefix("2.")?;
    let implementation = keg.join("share/perl5/Authen/SASL/Perl/DIGEST_MD5.pm");
    let target = format!("package Authen::SASL::Perl::DIGEST_MD5 {version};");
    if !read_file(&implementation, 256_000)
        .ok()?
        .lines()
        .any(|line| line.trim() == target)
    {
        return None;
    }
    if decimal.len() != 4 || !decimal.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (status, reason) = if decimal < "2100" {
        (Status::Affected, "Affected module, server use unverified")
    } else {
        (Status::Outside, "Module version includes the fix")
    };
    Some(Component::new(status, SASL, Some(version.into()), reason))
}

fn bottle(keg: &Path) -> Option<(Value, String)> {
    let receipt: Value =
        serde_json::from_str(&read_file(&keg.join("INSTALL_RECEIPT.json"), 4_000_000).ok()?)
            .ok()?;
    let recipe = read_file(&keg.join(".brew/exiftool.rb"), 128_000).ok()?;
    let stable = filename(keg).split('_').next()?;
    (receipt["source"]["tap"] == "homebrew/core"
        && receipt["source"]["versions"]["stable"] == stable
        && receipt["poured_from_bottle"] == true
        && recipe.starts_with("class Exiftool < Formula")
        && recipe.contains("def install")
        && recipe.trim_end().ends_with("end"))
    .then_some((receipt, recipe))
}

fn certificates(keg: &Path) -> Option<Component> {
    let lib = keg.join("libexec/lib/perl5");
    let pem = lib.join("Mozilla/CA/cacert.pem");
    if let Ok(text) = read_file(&pem, 2_000_000)
        && text.lines().any(|line| line.trim() == "GLOBALTRUST 2020")
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        return Some(Component::new(
            Status::Affected,
            CA,
            None,
            "GLOBALTRUST 2020 present in the bundle",
        ));
    }
    // Absence alone could mean an inaccessible or incomplete installation.
    let (_, recipe) = bottle(keg)?;
    if recipe.contains("Mozilla")
        || lib.canonicalize().ok()? != lib
        || !matches!(fs::symlink_metadata(lib.join("Mozilla")),Err(e) if e.kind()==io::ErrorKind::NotFound)
        || read_file(&lib.join("Image/ExifTool.pm"), 2_000_000)
            .ok()?
            .is_empty()
    {
        return None;
    }
    Some(Component::new(
        Status::Outside,
        CA,
        None,
        "This build does not bundle Mozilla::CA",
    ))
}

// Read just the 64-bit little-endian Mach-O load commands. Unrecognized formats,
// truncated commands, or conflicting links stay unverified. No string search in code.
fn decoder_link(data: &[u8], expected: &Path) -> Option<u32> {
    fn word(buf: &[u8], n: usize) -> Option<u32> {
        Some(u32::from_le_bytes(buf.get(n..n + 4)?.try_into().ok()?))
    }
    if word(data, 0)? != 0xfeed_facf || word(data, 12)? != 8 {
        return None;
    } // MH_BUNDLE
    let n = word(data, 16)?;
    let bytes = word(data, 20)? as usize;
    let mut commands = data.get(32..32 + bytes)?;
    if n > 4096 {
        return None;
    }
    let mut found = None;
    for _ in 0..n {
        let kind = word(commands, 0)?;
        let size = word(commands, 4)? as usize;
        if size < 8 || !size.is_multiple_of(8) {
            return None;
        }
        let cmd = commands.get(..size)?;
        commands = &commands[size..];
        if kind != 0xc {
            continue;
        } // LC_LOAD_DYLIB
        let start = word(cmd, 8)? as usize;
        if start < 24 {
            return None;
        }
        let path = std::ffi::CStr::from_bytes_until_nul(cmd.get(start..)?)
            .ok()?
            .to_str()
            .ok()?;
        if path.contains("libbrotlidec") {
            if found.is_some() || Path::new(path) != expected {
                return None;
            }
            found = Some(word(cmd, 16)?);
        }
    }
    if !commands.is_empty() {
        return None;
    }
    found
}

fn brotli(keg: &Path) -> Option<Component> {
    let (receipt, recipe) = bottle(keg)?;
    // Require removal of the vendored copy as well as a real decoder link.
    if !recipe
        .lines()
        .any(|line| line.trim() == "file \"Patches/exiftool/unbundle-brotli.diff\"")
        || !recipe
            .lines()
            .any(|line| line.trim().starts_with("rm_r(\"brotli\")"))
    {
        return None;
    }
    let dependency = receipt["runtime_dependencies"]
        .as_array()?
        .iter()
        .find(|d| d["full_name"] == "brotli" && d["declared_directly"] == true)?;
    let mut paths = receipt["linkage_files"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .filter(|name| name.ends_with("/auto/IO/Compress/Brotli/Brotli.bundle"));
    let bundle = Path::new(paths.next()?);
    if paths.next().is_some()
        || !bundle.starts_with("libexec/lib/perl5")
        || !bundle
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    let cellar = keg.parent()?.parent()?;
    let prefix = cellar.parent()?;
    let decoder = "opt/brotli/lib/libbrotlidec.1.dylib";
    // The paths inside a copied bottle still refer to its original Homebrew prefix.
    let install_prefix = if prefix == Path::new("/usr/local") {
        "/usr/local"
    } else {
        "/opt/homebrew"
    };
    let linked = decoder_link(
        &read_bytes(&keg.join(bundle), 4_000_000).ok()?,
        &Path::new(install_prefix).join(decoder),
    )?;
    let ver = format!("{}.{}.{}", linked >> 16, (linked >> 8) & 255, linked & 255);
    if dependency["version"] != ver {
        return None;
    }
    // A receipt can predate relinking. Check the actual opt target, too.
    let path = prefix.join(decoder).canonicalize().ok()?;
    let provider = path.parent()?.parent()?;
    if provider.parent()? != cellar.join("brotli")
        || filename(provider).split('_').next()? != ver
        || path != provider.join(format!("lib/libbrotlidec.{ver}.dylib"))
        || !path.is_file()
    {
        return None;
    }
    let dep: Value =
        serde_json::from_str(&read_file(&provider.join("INSTALL_RECEIPT.json"), 4_000_000).ok()?)
            .ok()?;
    if dep["source"]["tap"] != "homebrew/core" || dep["source"]["versions"]["stable"] != ver {
        return None;
    }
    let (status, reason) = if linked >= 0x1_00_08 {
        (Status::Outside, "Uses a separate decoder with this fix")
    } else {
        (Status::Affected, "Linked decoder is in the affected range")
    };
    Some(Component::new(status, DECODER, Some(ver), reason))
}

#[cfg(all(test, unix))]
mod tests;
