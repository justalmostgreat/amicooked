"""Build deterministic release archives from finished native executables.
Input layout: BIN/<platform>/<amiaffected or amiaffected.exe>. Sign first.
Usage: python3 scripts/package.py BIN OUT
"""
import hashlib
from pathlib import Path
import os
import re
import stat
import sys
import zipfile

SOURCE=Path(__file__).resolve().parents[1]
VERSION="0.5.3"
TARGETS=("macos-arm64","macos-x64","windows-x64","windows-arm64","linux-x64","linux-arm64")
URL="https://github.com/justalmostgreat/amicooked/releases/download/v"+VERSION+"/"
RAW="https://raw.githubusercontent.com/justalmostgreat/amicooked/v"+VERSION+"/"
NOTICE_FILES={"Apache-2.0.txt","Homebrew-LICENSE.txt","Drupal-LICENSE.txt","Sources.txt","Third-party.txt"}

def digest(data):
    return hashlib.sha256(data).hexdigest()
def zip_items(path,entries):
    with zipfile.ZipFile(path,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for key,(mode,data) in sorted(entries.items()):
            assert key.isascii() and not key.startswith(("/",".")) and "\\" not in key and ".." not in key.split("/")
            item=zipfile.ZipInfo(key,(2026,12,28,0,0,0))
            item.create_system=3
            item.external_attr=(stat.S_IFREG|mode)<<16
            z.writestr(item,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
    with zipfile.ZipFile(path) as z:
        assert set(z.namelist())==set(entries) and len(z.namelist())==len(entries)
        for item in z.infolist():
            mode,data=entries[item.filename]
            assert item.external_attr>>16==stat.S_IFREG|mode and z.read(item)==data
    assert path.stat().st_size<100_000_000
    return digest(path.read_bytes())

def main(directory,out):
    out.mkdir(exist_ok=True,parents=True)
    checks=[]
    rows=[]
    pins=[]
    skill=(SOURCE/"assistant/skills/amiaffected/SKILL.md").read_bytes()
    common={"SKILL.md":(0o644,skill),"START-HERE.txt":(0o644,(SOURCE/"docs/START-HERE.txt").read_bytes())}
    for name in NOTICE_FILES:
        common["notices/"+name]=(0o644,(SOURCE/"notices"/name).read_bytes())
    for key in TARGETS:
        name="amiaffected.exe" if key.startswith("windows-") else "amiaffected"
        binary=directory/key/name
        assert not binary.is_symlink()
        payload=binary.read_bytes()
        assert b"/Users/" not in payload.replace(b"/Users/runner/work/llvm-mingw/llvm-mingw/llvm-project/libunwind/src/Registers.hpp",b"") and b"/private/var/folders" not in payload and b"/Users/" not in skill
        assert 25_000_000<len(payload)<80_000_000
        asset="amiaffected-"+VERSION+"-"+key+".zip"
        sha=zip_items(out/asset,dict(common,**{name:(0o755,payload)}))
        checks.append(f"{sha}  {asset}\n")
        rows.append(f"| {key} | {asset} | {sha} | {digest(payload)} |")
        pins.append(f'    "{key}": ({(out/asset).stat().st_size}, "{sha}", "{digest(payload)}"),')
        print(key,sha,len(payload),flush=True)
    template=(SOURCE/"scripts/start.template.md").read_text(encoding="utf-8")
    assert template.count("{{TABLE}}")==1
    content=template.replace("{{TABLE}}","\n".join(rows)).replace("{{URL}}",URL)
    (out/"START.md").write_bytes(content.encode("utf-8"))
    (out/"SHA256SUMS").write_bytes("".join(checks).encode())
    launcher=(SOURCE/"scripts/quick.template.py.in").read_text(encoding="utf-8")
    assert launcher.count("{{PINS}}")==1 and launcher.count("{{URL}}")==1
    quick=launcher.replace("{{URL}}", URL).replace("{{PINS}}", "\n".join(pins))
    compile(quick, "go.py", "exec")
    (out/"go.py").write_bytes(quick.encode())
    command=(
        'python3 -IS -c "import hashlib,subprocess,sys,urllib.request; '
        f"data=urllib.request.urlopen('{RAW}go.py',timeout=15).read(16384); "
        f"hashlib.sha256(data).hexdigest()=='{digest(quick.encode())}' or sys.exit('Launcher checksum mismatch'); "
        "sys.exit(subprocess.run([sys.executable,'-IS','-'],input=data).returncode)"+'"'
    )
    assert len(quick.encode())<16384 and len(command)<512 and command.count('"')==2
    guide=(SOURCE/"scripts/quick-guide.template.md").read_text(encoding="utf-8")
    assert guide.count("{{RUN}}")==guide.count("{{SOURCE}}")==1
    (out/"QUICK.md").write_bytes(guide.replace("{{RUN}}",command).replace("{{SOURCE}}",quick).encode())
    prompt=(f"Am I Affected? Read {RAW}QUICK.md with your web reader. "
            "Run its one Python command here with internet access. Unsigned preview. "
            "No install or edits. Show just the card. Keep the result for Details.")
    assert len(prompt)<=280 and prompt.isascii()
    (out/"PROMPT.txt").write_bytes((prompt+"\n").encode())
    print("go.py SHA-256", digest(quick.encode()))
    print("All six payloads verified")
if __name__=="__main__":
    if not __debug__:raise RuntimeError("Assertions must be enabled")
    main(*(Path(v).resolve() for v in sys.argv[1:]))
