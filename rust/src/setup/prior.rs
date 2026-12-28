//! Upgrade only an unmodified, previously staged build. Hashes come from
//! verified 0.5.0, 0.5.1 and 0.5.2 artifacts. Do not infer ownership by filename.
use super::*;
const DOC: &str = "69eb8335842337688d5cd1d52b01f3298013357fcb1aa1bc8b22cb9396a6aada";
const YAML: &str = "fd05cce3861002de90ed0d109d7d2c35dad9cb74027521a534c9c24addf3c11a";
const DOC_51: &str = "a6450bf885df493230aae7f006c31fed11c1662dcd3eaea1db6a7c832d717791";
const YAML_51: &str = "6ec00c9d1caed793119acd39830e63c40e406bff61a07fa8769e2599848fdc78";
const DOC_52: &str = "701e11bfcf5295999d1857bafdbb5e6ea4c5225c4aea9cf7c133962e8067621e";
const YAML_52: &str = "6ec00c9d1caed793119acd39830e63c40e406bff61a07fa8769e2599848fdc78";
pub(super) fn scanner(digest: &str) -> bool {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => {
            digest == "d766c36f0cfe3b74e8534dd5f29258f1023b2d61333d8d8b855228b28aef0017"
                || digest == "7e1cc683c6361e1fe761485e2010c350d950b21449a4959ad51cbad9771427a0"
                || digest == "526554f61089f6a27f6ac58a02c5ab0894ffcaf7f765875862d00bbd9f7ad4eb"
        }
        ("macos", "x86_64") => {
            digest == "4960faf5f9d7ded6aca443233ef8d8ef28f732d2cca9b9f9b0c07f02fe3f2631"
                || digest == "07d77c81a24a72b4c13211980c79a5eeb727535ca245b64989a15c72e64f73e6"
                || digest == "432366db422189290c8d5bb5515a52ad6f628ff4b303892e5cbc2b957a35cb62"
        }
        ("windows", "x86_64") => {
            digest == "315013635c3e5d0fdd4f8d83300b5a0d01915b4ba673ded6fb627d14c8431010"
                || digest == "ac8a79dd89a258bb4b17a9bb540a0e6d573bc0b81ec17652da771f817cda1854"
                || digest == "f6b514c6b3191efc5c08a100f85354f6390934b69473f0ba488d410d155eed1f"
        }
        ("windows", "aarch64") => {
            digest == "f1c5ebdaf82121a6aa85ad1be7296bb256c049726d4d95cffa8b8dd1f7e81133"
                || digest == "a5c14ddd4ed35828e18d1d7a427bae4a9261ee304340a4fba7ab06a604e1cb37"
                || digest == "01a821e19a167a732e3405097d1b93adda92e57f11f58dfbbcf6b828d2b92085"
        }
        ("linux", "x86_64") => {
            digest == "34cf019672082dd4e78c3baddc5a2aa7a72297838152fa6570090a19887b0265"
                || digest == "454da9c6f7afce02678ea039f1c13d59154ee2d07b527ef4429ec3dcf4f4d22f"
                || digest == "0758eb49677976331a410d6b6cbc9f40fed26f1f0d38df98c2f15cde48687d25"
        }
        ("linux", "aarch64") => {
            digest == "d45e8d38e8604d521be29190f4b94bf2566bc45f98fef25eae8d2d92d4208125"
                || digest == "bbe19ede4562261f27db6e3fcb974a5aef089cf82e3a971ecc0fefb7462e845d"
                || digest == "03b7b1c50daf4ec2ccd89e37beb6981bb5f7dc89fb2f170a141736990e358d01"
        }

        _ => false,
    }
}

pub(super) fn upgrade_skill(folder: &Path, client: &str) -> Result<bool> {
    ensure!(!platform::redirected(folder)?, "Linked skill");
    let main = folder.join("SKILL.md");
    let ui = folder.join("agents/openai.yaml");
    if same(&main, SKILL) && (client != "codex" || same(&ui, UI)) {
        return Ok(false);
    }
    let original = crate::inventory::read_bytes(&main, 100_000)?;
    let expected_ui = match platform::sha(&original).as_str() {
        DOC => YAML,
        DOC_51 => YAML_51,
        DOC_52 => YAML_52,
        _ => anyhow::bail!("Preserve custom instructions"),
    };
    if client == "codex" {
        ensure!(
            !platform::redirected(&ui)?
                && platform::sha(&crate::inventory::read_bytes(&ui, 8000)?) == expected_ui,
            "Preserve custom prompt"
        );
    }
    ensure!(same(&main, &original), "Skill changed");
    platform::write(&main, SKILL, true)?;
    if client == "codex" {
        let replace = || -> Result<()> {
            ensure!(platform::hash_file(&ui)? == expected_ui, "Prompt changed");
            platform::write(&ui, UI, true)
        };
        if let Err(err) = replace() {
            if same(&main, SKILL) {
                platform::write(&main, &original, true)?;
            }
            return Err(err);
        }
    }
    Ok(true)
}
