# Using Am I Affected with an assistant

For a first check, paste the [one-time prompt](../PROMPT.txt) into a local Codex or Claude Code chat. It runs the verified release from a temporary folder. Reply **Details** to expand the same result. This path does not install a skill or start a schedule.

For optional setup, use the [release guide](../START.md). Setup copies a native scanner with its own offline warning list and attempts to save one reusable skill. The assistant can continue in the current chat with the verified instructions even if shortcut registration is blocked. Setup does not edit shell startup files, modify assistant settings or connect a server automatically.

| What | Location in the current profile |
| --- | --- |
| Mac | `~/Library/Application Support/AmIAffected/bin/amiaffected` |
| Windows | `%USERPROFILE%\AppData\Local\AmIAffected\bin\amiaffected.exe` |
| Linux | `~/.local/share/amiaffected/bin/amiaffected` |
| Codex skill | `~/.agents/skills/amiaffected/` |
| Claude Code skill | `~/.claude/skills/amiaffected/` |

The assistant can read the same [skill](skills/amiaffected/SKILL.md) with `guide` from the verified app even when the original download is gone. It works offline and performs no scan. A missing client command is fine for copying the skill. It takes an actual local assistant session to use it. A custom profile directory may prevent automatic discovery. Restart the chat if a newly added shortcut isn’t visible.

## Ownership and removal

Preview with `setup --assistant codex`, `setup --assistant claude` or `setup --assistant both`. Only after approval, append `--approve`. An exact reinstall is safe. By default any different scanner or skill stays in place. An explicitly approved `--upgrade` can replace the known 0.5.0, 0.5.1 or 0.5.2 scanner for the matching platform and that assistant’s unmodified files. An existing daily configuration blocks scanner replacement. Custom instructions stay untouched.

With informed permission for both setup and the check, `setup --assistant codex --approve --review <project>` returns a single card. Use `claude` for Claude Code. For a previously installed scanner use `review --folder <project> --json`. Either way, the preview shares the exact warning data used for the check. `--offline` uses the saved list. A preview never authorizes an edit.
Exit 2 can indicate a blocked skill, so first check whether the response confirms scanner installation. Do not force a change.

To remove, ask before stopping any active daily check. Use the original verified release executable with `setup --assistant <client> --remove --approve`. Removing one skill keeps the scanner for another. Windows cannot delete a running executable, so use the separate release copy. Setup leaves the warning cache, local check history and undo records available for review. Ask for separate permission before deleting any retained data.

## Optional MCP connection

Daily checks and chat fixes do not require MCP. For an existing local client, launch the absolute path of the verified installed executable with the arguments `mcp --scope folders --folder <approved absolute path>`. Pass each argument separately. Add `--offline` for no feed requests. MCP has five tools.

| Tool | Purpose |
| --- | --- |
| `scan_packages` | Return a limited report in the launch scope |
| `check_cve` | Check one CVE or GitHub advisory |
| `latest_cves` | Show recent public warnings |
| `list_agent_tools` | Summarize supported settings inside the chosen scope |
| `fix_prompt` | Describe a fix plan for one advisory |

No MCP call can expand the launch scope, register a job or apply an edit. Online requests can change the app’s warning cache. Client input cannot override an offline server. The assistant must still get consent to share project details.
