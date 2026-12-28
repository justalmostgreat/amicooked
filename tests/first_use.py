"""Offline black-box checks for a real release binary. Python 3.10+, standard library.
Every project, profile, setting and package in these checks is disposable. No job is registered.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

def profile(home):
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC", "SYSTEMDRIVE", "PATHEXT", "PROCESSOR_ARCHITECTURE") if k in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), TEMP=str(home), TMP=str(home), TMPDIR=str(home),
               LOCALAPPDATA=str(home/"AppData/Local"), APPDATA=str(home/"AppData/Roaming"),
               XDG_CONFIG_HOME=str(home/".config"), CODEX_HOME=str(home/".codex"),
               CLAUDE_CONFIG_DIR=str(home/".claude"), LC_ALL="C", LANG="C",
               PATH=str(home/"no-developer-tools"), GIT_CONFIG_NOSYSTEM="1")
    return env

def root(home):
    return home/("AppData/Local/AmIAffected" if os.name=="nt" else
                 "Library/Application Support/AmIAffected" if sys.platform=="darwin" else ".local/share/amiaffected")

def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()

def main(binary):
    checks = {}
    def check(name, condition):
        if not condition:
            raise AssertionError(name)
        assert name not in checks
        checks[name]=True
        print("PASS",name,flush=True)
    with tempfile.TemporaryDirectory(prefix="Am I Affected check ") as temp:
        base=Path(temp).resolve()
        home=base/"Test Account"
        home.mkdir()
        folder=home/"sample site 私 #1"
        folder.mkdir()
        app=root(home)
        installed=app/"bin"/binary.name
        release=base/"Downloaded copy"
        release.mkdir()
        local=release/binary.name
        shutil.copy2(binary,local)
        codex=home/".agents/skills/amiaffected"
        claude=home/".claude/skills/amiaffected"
        def run(*args,exe=installed,code=0,stdin=b""):
            proc=subprocess.run([exe,*args,"--offline"],input=stdin,capture_output=True,timeout=90,env=profile(home),cwd=folder)
            if proc.returncode!=code:
                raise AssertionError((args,proc.returncode,proc.stderr[-300:],proc.stdout[:150]))
            return proc.stdout.decode("utf-8")
        def obj(*args,**kw):
            return json.loads(run(*args,**kw))
        def setup(client,*args,code=0):
            return obj("setup","--assistant",client,"--approve",*args,exe=local,code=code)
        check("right build","0.5.2" in run("--version",exe=local))
        check("preview does not install","Preview only" in run("setup","--assistant","codex",exe=local) and not app.exists() and not codex.exists())
        info=setup("codex")
        check("Codex only without client command",info["codex"]=="installed" and info["scanner"]=="installed"
              and (codex/"agents/openai.yaml").is_file() and not claude.exists())
        check("setup does not schedule, scan or patch",not any(info[k] for k in ("personal_scan","project_changes","schedule_created")) and not any(folder.iterdir()))
        check("reinstall is safe",setup("codex")["codex"]=="already installed" and sha(installed)==sha(local))
        check("Claude only preserves Codex",setup("claude")["claude"]=="installed" and codex.is_dir() and (claude/"SKILL.md").is_file())
        check("both idempotent",all(v=="already installed" for k,v in setup("both").items() if k in ("scanner","codex","claude")))
        check("remove one keeps scanner",setup("codex","--remove")["scanner"]=="retained" and not codex.exists() and installed.is_file())
        (home/".agents/skills").rmdir()
        (home/".agents/skills").write_text("keep")
        info=setup("both",code=2)
        check("blocked Codex destination",info["codex"].startswith("blocked") and info["claude"]=="already installed" and (home/".agents/skills").read_text()=="keep")
        (home/".agents/skills").unlink()
        setup("codex")
        setup("claude","--remove")
        (home/".claude/skills").rmdir()
        (home/".claude/skills").write_text("keep")
        info=setup("both",code=2)
        check("blocked Claude destination",info["claude"].startswith("blocked") and info["codex"]=="already installed" and (home/".claude/skills").read_text()=="keep")
        (home/".claude/skills").unlink()
        setup("claude")
        original=(claude/"SKILL.md").read_bytes()
        check("blocked install reports a usable recovery", "guide" in info["fallback"])
        (claude/"SKILL.md").write_bytes(b"Custom instructions")
        setup("claude",code=2)
        setup("claude","--remove",code=2)
        check("custom skill stays intact",(claude/"SKILL.md").read_bytes()==b"Custom instructions")
        (claude/"SKILL.md").write_bytes(original)
        release.rename(base/"Moved")
        check("skill self contained after source moves",original==(codex/"SKILL.md").read_bytes() and
              all(s in original for s in (b"daily preview",b"fix plan",b"demo --walkthrough",b"scan --scope folders")) and not local.exists())
        check("standalone recovery guide matches the installed skill",run("guide").encode()==original and not any(folder.iterdir()))
        demo=run("demo","--walkthrough")
        check("fictional demo offline","FIXED IN SAMPLE" in demo and "Sample only" in demo and not any(folder.iterdir()))
        story=run("demo","--project")
        check("fictional PHP demo offline","FICTIONAL PHP" in story and "cookie" in story and "Recheck" in story and "Sample only" in story and not any(folder.iterdir()))
        check("no inherited daily check",obj("daily","status")=={"enabled":False,"registered":False})
        args=("--scope","folders","--folder",folder)
        preview=obj("daily","preview",*args)
        check("explicit offline daily preview",preview["preview_only"] and preview["offline"] and not preview["ai_calls"] and not preview["automatic_repairs"])
        for sub,more in [("enable",args),("disable",()),("review",()),("run",()),("preview",("--scope","folders","--folder",home))]:
            run("daily",sub,*more,code=2)
        check("unapproved or invalid daily operations blocked",not (app/"daily.json").exists() and not (app/"daily-status.json").exists())
        empty=obj("scan",*args,"--json",code=2)
        check("empty means no coverage",empty["status"]=="empty")
        run("scan","--scope","folders","--share",code=2)
        run("scan","--folder",folder/"missing","--share",code=2)
        check("no fallback scope on missing folders",not (folder/"missing").exists())
        lock=folder/"composer.lock"
        lock.write_text(json.dumps({"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.3"}],
                       "packages-dev":[{"name":"example/other","version":"dev-main"}]}))
        (folder/"composer.json").write_text('{"require":{"guzzlehttp/guzzle":"7.19.2","php":"^8.0"}}')
        (folder/"ignored.php").write_text("<?php throw new Exception('never execute this');")
        (home/"requirements.txt").write_text("requests==2.32.3")
        start=time.perf_counter()
        full=obj("scan","--folder",folder,"--json")
        print("Warm fictional project scan (ms)",round(1000*(time.perf_counter()-start)),flush=True)
        check("folder argument stays local",full["stats"]["scope"]=="folders" and full["stats"]["total"]==2 and "requests" not in json.dumps(full))
        check("PHP lock takes precedence, dev branch unresolved",full["counts"]["affected"]>0 and full["stats"]["unresolved"]==1 and full["catalog"]["packagist"]>=13000)
        check("catalog is offline",full["catalog"]["refresh"]["status"]=="offline")
        check("all PHP warnings include an impact statement",all(r["worst_case"] for r in full["rows"] if r["status"]=="affected"))
        red=run("scan",*args,"--share")
        check("chat view omits local paths","guzzlehttp/guzzle" in red and "sample site" not in red and "Test Account" not in red and "cannot establish compromise" in red)
        before=sha(lock)
        plan=obj("fix","plan","--folder",folder)
        check("managed project goes to review",not plan["changes"] and plan["manual_review"][0]["matched_lock_entries"]==1 and sha(lock)==before)
        check("one warning check","guzzlehttp/guzzle" in run("check","CVE-2022-31042",*args,"--share"))
        run("check","CVE-2022-31042 CVE-2022-31043",*args,"--share",code=2)
        run("scan",*args,"--share","--fail-on","high",code=1)
        check("multiple IDs rejected and threshold works",True)
        installed_php=folder/"vendor/composer/installed.json"
        installed_php.parent.mkdir(parents=True)
        for version in [1,2]:
            records=[{"name":"guzzlehttp/guzzle","version":"7.4.3"}]
            installed_php.write_text(json.dumps(records if version==1 else {"packages":records}))
            scan=obj("check","CVE-2022-31042",*args,"--json")
            check("Composer installed format "+str(version),{e["kind"] for r in scan["rows"] for e in r["evidence"]}=={"installed","project"})
        lock.unlink();installed_php.unlink()
        (folder/"composer.json").write_text('{"require":{"guzzlehttp/guzzle":"^7.4","php":"^8.0","ext-json":"*"}}')
        scan=obj("scan",*args,"--json")
        check("unresolved constraint never called affected",scan["stats"]["unresolved"]==1 and scan["counts"]["affected"]==0)
        lock.write_text('{"packages":[')
        invalid=obj("scan",*args,"--json",code=2)
        check("malformed lock does not fall back to manifest",invalid["stats"]["issues"] and invalid["status"]=="empty")
        lock.write_text('{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.3"}]}')
        requests=[("initialize",{"protocolVersion":"2025-11-25"}),("tools/list",{}),("server/discover",{})]
        def call(name,**kw): requests.append(("tools/call",dict(name=name,arguments=kw)))
        call("scan_packages",limit=3);call("check_cve",advisory="CVE-2022-31042")
        call("fix_prompt",advisory="CVE-2022-31042");call("list_agent_tools");call("latest_cves",limit=2)
        call("scan_packages",scope="device");call("scan_packages",limit=200000);call("fix_apply");call("daily_enable")
        payload=b"".join((json.dumps(dict(id=n,method=m,params=params,jsonrpc="2.0"))+"\n").encode() for n,(m,params) in enumerate(requests,1))
        replies=[json.loads(line) for line in run("mcp",*args,stdin=payload).splitlines()]
        check("MCP initialization and discovery",len(replies)==len(requests) and replies[0]["result"]["serverInfo"]["name"]=="amiaffected" and replies[2]["result"]["supportedVersions"])
        tools=replies[1]["result"]["tools"]
        check("five tools and no open-ended input",len(tools)==5 and all(not t["inputSchema"]["additionalProperties"] for t in tools))
        check("all five tools respond offline",all(not r["result"]["isError"] for r in replies[3:8]) and "guzzlehttp/guzzle" in str(replies[3]) and "sample site" not in str(replies))
        check("MCP cannot expand scope, patch or schedule",all(r.get("error") or r.get("result",{}).get("isError") for r in replies[8:]) and not (app/"daily.json").exists())
        cache=app/"catalog.sqlite"
        cache.write_bytes(b"invalid temporary catalog")
        check("last good bundled data after damaged cache",obj("scan",*args,"--json")["counts"]["affected"]>0)
        cache.unlink()
        seed,=app.glob("base-*.sqlite")
        expected=sha(seed)
        seed.write_bytes(b"broken copy")
        run("demo","--walkthrough")
        check("repair private seed from embedded data",sha(seed)==expected)
        (base/"Moved").rename(release)
        check("uninstall both keeps data",setup("both","--remove")["scanner"]=="removed" and seed.is_file() and not (installed.exists() or codex.exists() or claude.exists()))
        check("uninstall can be repeated",setup("both","--remove")["codex"]=="absent")
        installed.write_bytes(b"unrelated")
        run("setup","--assistant","both","--approve",exe=local,code=2)
        check("different executable never overwritten",installed.read_bytes()==b"unrelated")
        check("no edits to shell or assistant settings",not any((home/p).exists() for p in (".bashrc",".zshrc",".claude/settings.json",".codex/config.toml")))
        print("First-use checks passed",len(checks))
if __name__=="__main__":
    if not __debug__: raise RuntimeError("Run Python with assertions enabled")
    main(Path(sys.argv[1]).resolve(strict=True))
