"""Isolated offline edits. No package manager or project code is run."""
from pathlib import Path
import json,os,subprocess,tempfile,sys
from first_use import profile
if not __debug__: raise RuntimeError("Assertions must be on")
engine=Path(sys.argv[1]).resolve(strict=True)
cases=0
with tempfile.TemporaryDirectory(prefix="fix workspace ") as d:
 root=Path(d).resolve()
 folder=root/"project with spaces #1"
 folder.mkdir()
 def go(*args,ok=True):
    global cases
    p=subprocess.run([engine,*args,"--offline"],env=profile(root),cwd=folder,text=True,capture_output=True,timeout=30)
    assert (p.returncode==0)==ok,(args,p.stdout,p.stderr)
    cases+=1
    return json.loads(p.stdout) if ok else p.stderr
 def fix(what,*args,ok=True):
    return go("fix",what,"--folder",str(folder),*args,ok=ok)
 for name,raw in {"package.json":b'{"name":"scratch","scripts":{"test":"EXAMPLE_ONLY"},"dependencies": { "lodash" : "4.17.19" }}\r\n',"requirements.txt":b'# preserve me\nrequests == 2.32.3 # comment\r\n',"composer.json":b'{"require":{"guzzlehttp/guzzle":"7.4.3","php":"^8.0"}}\n'}.items():
    f=folder/name
    f.write_bytes(raw)
    change,=fix("plan")["changes"]
    assert change["file"]==name and change["from"]!=change["to"]
    args=("--plan",change["id"])
    fix("apply",*args,ok=False)
    assert f.read_bytes()==raw
    f.write_bytes(raw+b' ')
    fix("apply",*args,"--approve",ok=False)
    assert f.read_bytes()==raw+b' '
    f.write_bytes(raw)
    fix("apply",*args,"--approve")
    new=raw.replace(change['from'].encode(),change['to'].encode())
    assert f.read_bytes()==new
    report=go("scan","--scope","folders","--folder",str(folder),"--json")
    assert report['status']=='clear',report.get("counts")
    fix("apply",*args,"--approve",ok=False)
    fix("undo",*args,ok=False)
    assert f.read_bytes()==new
    f.write_bytes(new+b' ')
    fix("undo",*args,"--approve",ok=False)
    assert f.read_bytes()==new+b' '
    f.write_bytes(new)
    fix("undo",*args,"--approve")
    assert f.read_bytes()==raw
    fix("undo",*args,"--approve",ok=False)
    lock=folder/{"package.json":"package-lock.json","composer.json":"composer.lock","requirements.txt":"uv.lock"}[name]
    lock.write_bytes(b'{}')
    assert not fix("plan")["changes"]
    fix("apply",*args,"--approve",ok=False)
    assert f.read_bytes()==raw
    f.unlink();lock.unlink()
    print(name,change['from'],'->',change['to'],'-> exact rollback')
 source=root/'source'
 source.write_text('requests==2.32.3')
 dst=folder/'requirements.txt'
 os.link(source,dst)
 assert not fix('plan')['changes']
 dst.unlink()
 if os.name!='nt':
    dst.symlink_to(source)
    assert not fix('plan')['changes']
    dst.unlink()
 for content in [b'requests==2.32.3\nrequests==2.32.3', b'requests==2.32.3 --hash=sha256:abc',b'-r other\nrequests==2.32.3',b'requests==2.32.3; sys_platform=="darwin"']:
    dst.write_bytes(content)
    assert not fix('plan')['changes']
    assert dst.read_bytes()==content
 print('Checks passed',cases)
