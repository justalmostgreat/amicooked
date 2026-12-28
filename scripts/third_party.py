"""Release engineering. Run against cargo metadata for the locked build, including
the cross-toolchain runtime licenses used in the downloadable archives.
Usage: python3 scripts/third_party.py metadata.json <llvm-mingw-dir> <musl-COPYRIGHT>
"""
from pathlib import Path
from html.parser import HTMLParser
import hashlib
import json
import subprocess
import sys
import tomllib

class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out=[]
    def handle_data(self,text):
        self.out.append(text)
    def handle_starttag(self,tag,attrs):
        if tag in {"p","h1","h2","h3","h4","li","br","pre","tr"}:
            self.out.append("\n")
        if tag=='a':
            link=dict(attrs).get('href','')
            if link.startswith("https://"):self.out.append(link+" ")
        if tag=='td':self.out.append("  ")

root=Path(__file__).resolve().parents[1]
metadata,mingw,musl=map(Path,sys.argv[1:])
data=json.loads(metadata.read_text())
lock=tomllib.loads((root/'rust/Cargo.lock').read_text())
expected={(p["name"],p["version"]) for p in lock["package"] if p.get("source")}
packages=[p for p in data["packages"] if p.get("source")]
assert expected=={(p["name"],p["version"]) for p in packages}
file=root/"notices/Third-party.txt"
texts={}
def reference(body):
    body=body.replace("\r\n","\n").strip()
    key=hashlib.sha256(body.encode()).hexdigest()[:16]
    if not body or texts.setdefault(key,body)!=body:raise ValueError("Invalid text")
    return key

with file.open("w",encoding="utf-8",newline="\n") as out:
    def show(*x):print(*x,file=out)
    show("Am I Affected? 0.5.2\nThird-party acknowledgments\n")
    show("The following list includes the locked Rust packages, including build-only")
    show("and platform-specific packages. Texts shared by multiple packages appear")
    show("once under their identifiers. See Sources.txt for public data credits.\n")
    show("Locked registry packages",len(packages))
    for p in sorted(packages,key=lambda p:(p['name'].lower(),p['version'])):
        base=Path(p["manifest_path"]).parent
        show(f"\n{p['name']} {p['version']}    {p['license'] or 'See texts below'}")
        show(f"https://crates.io/crates/{p['name']}/{p['version']}")
        if p.get("authors"):show(", ".join(p["authors"]))
        paths=[s for s in base.iterdir() if s.name.lower().startswith(("license","licence","copying","notice")) and s.is_file()]
        if p['name']=='r-efi' and not paths:
            assert 'Apache-2.0' in p['license']
            show("Apache-2.0 option. See Apache-2.0.txt.")
            continue
        if not paths:raise ValueError(p["name"])
        for s in sorted(paths):
            show(s.name,reference(s.read_text(encoding='utf-8-sig')))
    docs=Path(subprocess.check_output(["rustc","--print","sysroot"],text=True).strip())/"share/doc/rust"
    parser=Text()
    parser.feed((docs/"COPYRIGHT-library.html").read_text())
    show("\nRust standard library",subprocess.check_output(["rustc","--version"],text=True).strip())
    show("Notices",reference(''.join(parser.out)))
    show("\nLinux static builds")
    show("musl COPYRIGHT",reference(musl.read_text()))
    show("\nWindows builds")
    for s in [mingw/"LICENSE.TXT",*sorted((mingw/"x86_64-w64-mingw32/share/mingw32").glob("COPYING*"))]:
        show(s.name,reference(s.read_text(encoding="utf-8-sig")))
    show("\nTexts")
    for key,body in sorted(texts.items()):
        show("\n"+"-"*72+"\n"+key+"\n"+"-"*72+"\n")
        show(body)
print("Verified package notices",len(packages),"unique texts",len(texts),"bytes",file.stat().st_size)
