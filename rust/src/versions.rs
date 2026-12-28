//! Version order follows the package ecosystem. Unsupported values stay unresolved.
use crate::catalog::{Interval, Record};
use serde::Serialize;
use std::{cell::OnceCell, collections::HashSet};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    Npm(semver::Version),
    Composer([u64; 4], u8, u64),
    Python(pep440_rs::Version),
    Brew(Vec<u64>, u64),
}
impl Version {
    pub fn parse(eco: &str, raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 160 {
            return None;
        }
        match eco {
            "PyPI" => Some(Self::Python(raw.trim().parse().ok()?)),
            "npm" => {
                let mut v = semver::Version::parse(raw.strip_prefix('v').unwrap_or(raw)).ok()?;
                v.build = semver::BuildMetadata::EMPTY;
                Some(Self::Npm(v))
            }
            "Packagist" => {
                // Composer pads releases to four fields. A v prefix is cosmetic.
                // Keep branches, aliases and arbitrary constraints unresolved.
                static RELEASE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(
                    || {
                        regex::Regex::new(r"(?i-u)^v?([0-9]+(?:[.][0-9]+){0,3})(?:[-_.]?(dev|alpha|a|beta|b|rc|stable|patch|pl|p)[._-]?([0-9]+)?)?(?:[+][a-z0-9._-]+)?$").unwrap()
                    },
                );
                let m = RELEASE.captures(raw)?;
                let mut parts = [0; 4];
                for (n, val) in m[1].split('.').enumerate() {
                    parts[n] = val.parse().ok()?;
                }
                let phase = match m
                    .get(2)
                    .map_or("", |x| x.as_str())
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "dev" => 0,
                    "alpha" | "a" => 1,
                    "beta" | "b" => 2,
                    "rc" => 3,
                    "" | "stable" => 4,
                    "p" | "patch" | "pl" => 5,
                    _ => return None,
                };
                Some(Self::Composer(
                    parts,
                    phase,
                    m.get(3).map_or("0", |x| x.as_str()).parse().ok()?,
                ))
            }
            "Homebrew" => {
                if !raw
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'_' || b == b'.')
                {
                    return None;
                }
                let (v, rev) = raw.split_once('_').unwrap_or((raw, "0"));
                let mut parts: Vec<u64> = v
                    .split('.')
                    .map(|s| s.parse().ok())
                    .collect::<Option<_>>()?;
                while parts.last() == Some(&0) {
                    parts.pop();
                }
                Some(Self::Brew(parts, rev.parse().ok()?))
            }
            _ => None,
        }
    }
}
pub fn normalize(eco: &str, name: &str) -> String {
    if eco != "PyPI" {
        return name.to_ascii_lowercase();
    }
    let mut result = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !result.ends_with('-') {
                result.push('-');
            }
        } else {
            result.push(c.to_ascii_lowercase())
        }
    }
    result
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Affected,
    Unknown,
    Outside,
}
impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Affected => "affected",
            Self::Unknown => "unknown",
            Self::Outside => "outside",
        }
    }
}
struct Bound {
    start: Option<Version>,
    end: Option<Version>,
    inclusive: bool,
    fix: Option<String>,
}
pub struct Matcher {
    unknown: bool,
    bounds: Vec<Bound>,
    explicit: OnceCell<HashSet<Option<Version>>>,
}
impl Matcher {
    pub fn new(r: &Record) -> Self {
        let mut m = Self {
            unknown: r.ranges.is_empty() && r.versions.is_empty(),
            bounds: vec![],
            explicit: OnceCell::new(),
        };
        for rule in &r.ranges {
            if m.compile(&r.eco, rule).is_none() {
                m.unknown = true
            }
        }
        m
    }
    fn compile(&mut self, eco: &str, rule: &Interval) -> Option<()> {
        if rule.events.is_empty() || !matches!(rule.kind.as_str(), "ECOSYSTEM" | "SEMVER") {
            return None;
        }
        let mut open: Option<Option<Version>> = None;
        for event in &rule.events {
            if event.len() != 1 {
                return None;
            }
            let (k, v) = event.first_key_value()?;
            match k.as_str() {
                "introduced" if open.is_none() => {
                    open = Some(if v == "0" {
                        None
                    } else {
                        Some(Version::parse(eco, v)?)
                    })
                }
                "fixed" | "limit" | "last_affected" => {
                    let start = open.take()?;
                    let end = Version::parse(eco, v)?;
                    if start.as_ref().is_some_and(|s| s > &end) {
                        return None;
                    }
                    self.bounds.push(Bound {
                        start,
                        end: Some(end),
                        inclusive: k == "last_affected",
                        fix: (k == "fixed").then(|| v.clone()),
                    })
                }
                _ => return None,
            }
        }
        if let Some(start) = open {
            self.bounds.push(Bound {
                start,
                end: None,
                inclusive: false,
                fix: None,
            })
        }
        Some(())
    }
    pub fn check<'a>(&'a self, r: &Record, current: Option<&Version>) -> (Status, Option<&'a str>) {
        let Some(v) = current else {
            return (Status::Unknown, None);
        };
        let mut hit = false;
        let mut best: Option<&Bound> = None;
        for b in &self.bounds {
            if b.start.as_ref().is_none_or(|s| v >= s)
                && b.end
                    .as_ref()
                    .is_none_or(|e| v < e || (b.inclusive && v == e))
            {
                hit = true;
                if b.fix.is_some() && best.is_none_or(|prev| b.end < prev.end) {
                    best = Some(b)
                }
            }
        }
        if hit {
            return (Status::Affected, best.and_then(|b| b.fix.as_deref()));
        }
        if !r.versions.is_empty() {
            let set = self.explicit.get_or_init(|| {
                r.versions
                    .iter()
                    .map(|s| Version::parse(&r.eco, s))
                    .collect()
            });
            if set.contains(&Some(v.clone())) {
                return (Status::Affected, None);
            }
            if r.eco == "Homebrew" && set.contains(&None) {
                return (Status::Unknown, None);
            }
        }
        (
            if self.unknown {
                Status::Unknown
            } else {
                Status::Outside
            },
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::*;
    #[test]
    fn order() {
        let v = |eco: &str, s: &str| Version::parse(eco, s).unwrap();
        assert!(v("npm", "0.1.16-rc.1") < v("npm", "0.1.16"));
        assert_eq!(v("npm", "v0.1.16+build.3"), v("npm", "0.1.16"));
        assert!(v("PyPI", "1!1.0.post1") > v("PyPI", "1!1.0"));
        assert_eq!(v("PyPI", "1.0.0"), v("PyPI", "1"));
        assert!(v("Homebrew", "2.0_11") > v("Homebrew", "2_2"));
        let php = |raw| v("Packagist", raw);
        assert_eq!(php("v2.1"), php("2.1.0.0"));
        assert!(php("1.0.0-rc.1") < php("1.0.0"));
        assert!(php("2.4.1-p12") > php("2.4.1-p2"));
        assert!(php("3.1.4.1") > php("3.1.4"));
        assert!(php("1.0-beta2") < php("1.0-RC1"));
        for raw in [
            "dev-main",
            "^3.3",
            "*",
            "1.x-dev",
            "1 || 3",
            "1.0 as 2",
            "1.3.4.5.6",
        ] {
            assert!(Version::parse("Packagist", raw).is_none());
        }
        assert!(Version::parse("npm", "latest").is_none());
        assert!(Version::parse("Homebrew", "bad").is_none());
        assert_eq!(normalize("PyPI", "F_oO-..bar"), "f-oo-bar");
    }
    #[test]
    fn bounds() {
        let mut r = Record {
            eco: "npm".into(),
            ..Default::default()
        };
        let rule = |events: &str| {
            serde_json::from_str(&format!(r#"{{"type":"SEMVER","events":{events}}}"#)).unwrap()
        };
        r.ranges.push(rule(r#"[{"introduced":"0.0.5"},{"fixed":"0.1.16"},{"introduced":"1.0.0"},{"last_affected":"1.0.1"}]"#));
        let m = Matcher::new(&r);
        for (raw, status, fix) in [
            ("0.0.4", Outside, None),
            ("0.1.15", Affected, Some("0.1.16")),
            ("0.1.16", Outside, None),
            ("1.0.1", Affected, None),
            ("1.0.2", Outside, None),
            ("latest", Unknown, None),
        ] {
            assert_eq!(
                m.check(&r, Version::parse("npm", raw).as_ref()),
                (status, fix)
            );
        }
        r.ranges = vec![rule(r#"[{"fixed":"0.1.16"}]"#)];
        assert_eq!(
            Matcher::new(&r)
                .check(&r, Version::parse("npm", "0.1.15").as_ref())
                .0,
            Unknown
        );
    }
}
