"""Local checks for the published go.py. No network, project code or system installs.
Usage: python3 -B tests/launcher.py path/to/release-directory
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import io
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
from urllib.error import URLError

assert __debug__
release=Path(sys.argv[1]).resolve(strict=True)
source=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("one_time_check",source/"go.py")
go=importlib.util.module_from_spec(spec)
spec.loader.exec_module(go)

def refused(fn):
    try: fn()
    except (ValueError, OSError): return
    raise AssertionError('Expected failure')

class Reply(io.BytesIO):
    def __init__(self,data,low,high,*,partial=True,broken=False):
        self.status = 206 if partial else 200
        self.headers={'Content-Range':f'bytes {low}-{high}/{len(data)+int(broken)}'}
        super().__init__(data[low:high+1] if partial else data)
    def geturl(self):return "https://release-assets.githubusercontent.com/fixture"

data=bytes(range(203))
for partial in [True,False]:
    with patch.object(go,'request',side_effect=lambda url,a,b: Reply(data,a,b,partial=partial)) as calls:
        assert go.download(go.URL+'sample',len(data))==data
        assert calls.call_count==(1+go.PARTS if partial else 1)
with patch.object(go,'request',side_effect=lambda url,a,b: Reply(data,a,b,broken=True)):
    refused(lambda:go.download(go.URL+'sample',len(data)))
with patch.object(go,'request',side_effect=URLError("unavailable")):
    refused(lambda:go.download(go.URL+'sample',len(data)))
for fake in ['http://github.com/a','https://example.com/b','https://other@github.com/c','file:///tmp/other']:
    refused(lambda:go.trusted(fake))
print('PASS exact ranges, normal full response, incomplete data, offline and unexpected redirects')
assert len(go.BUILD)==6
guide=(release/'QUICK.md').read_text()
command=guide.split('```sh\n',1)[1].split('\n')[0]
assert command.startswith('python3 -IS -c "') and command.endswith('"')
assert guide.split('```python\n',1)[1].split('```')[0].encode()==(release/'go.py').read_bytes()
assert hashlib.sha256((release/'go.py').read_bytes()).hexdigest() in command
assert (release/'PROMPT.txt').read_text().strip() in (source/'README.md').read_text()
assert (release/'QUICK.md').read_bytes()==(source/'QUICK.md').read_bytes()
assert (release/'PROMPT.txt').read_bytes()==(source/'PROMPT.txt').read_bytes()
line=(source/'PROMPT.txt').read_text().strip()
assert line.isascii() and len(line)<=280 and len(line.splitlines())==1
assert line.count("https://")==1 and "v0.5.3/QUICK.md with your web reader" in line
assert "one Python command" in line and "No install or edits." in line
assert "just the card" in line and "Keep the result for Details" in line
argv=shlex.split(command)
assert argv[:3]==['python3','-IS','-c'] and len(argv)==4
launcher=(release/'go.py').read_bytes()
for response in (b'',launcher[:-1],launcher+b'#changed',launcher):
    # The bootstrap must stop on incomplete or changed input. Mock both I/O
    # boundaries, then exercise the exact command printed in the guide.
    with patch('urllib.request.urlopen',return_value=io.BytesIO(response)) as get, \
         patch('subprocess.run',return_value=subprocess.CompletedProcess([],0)) as child:
        try: exec(compile(argv[3],'QUICK.md','exec'),{})
        except SystemExit as result:
            assert result.code==(0 if response==launcher else 'Launcher checksum mismatch')
        else: raise AssertionError('Expected explicit status')
        get.assert_called_once_with('https://raw.githubusercontent.com/justalmostgreat/amicooked/v0.5.3/go.py',timeout=15)
        if response==launcher: child.assert_called_once_with([sys.executable,'-IS','-'],input=launcher)
        else: child.assert_not_called()
print('PASS single prompt, matching guide, displayed launcher and checksum')
with tempfile.TemporaryDirectory() as d:
    root=Path(d).resolve()
    for key,(size,digest,exe_sha) in go.BUILD.items():
        blob=(release/('amiaffected-0.5.3-'+key+'.zip')).read_bytes()
        assert len(blob)==size and hashlib.sha256(blob).hexdigest()==digest
        folder=root/key
        folder.mkdir(mode=0o700)
        refused(lambda:go.extract(blob[:100],key,folder))
        refused(lambda:go.extract(bytes([blob[0]^1])+blob[1:],key,folder))
        with patch.dict(go.BUILD,{key:(size,digest,'0'*64)}):
            refused(lambda:go.extract(blob,key,folder))
        assert not list(folder.iterdir())
        binary=go.extract(blob,key,folder)
        assert hashlib.sha256(binary.read_bytes()).hexdigest()==exe_sha
        assert list(folder.iterdir())==[binary]
        refused(lambda:go.extract(blob,key,folder))
        assert binary.read_bytes()==(release.parent/'native'/key/binary.name).read_bytes() if (release.parent/'native').is_dir() else True
print('PASS six archive pins, executable checks, tampered files, no overwrites')
# Keep the actual on-disk scanner but force offline operation in this fixture.
with tempfile.TemporaryDirectory() as d:
    root=Path(d).resolve()
    test=root/'fake account'
    folder=test/'only project'
    folder.mkdir(parents=True)
    scratch=root/'scratch'
    scratch.mkdir()
    manifest=folder/'composer.json'
    sample=b'{"name":"example/shop","require":{"guzzlehttp/guzzle":"7.4.4"}}'
    manifest.write_bytes(sample)
    archive=(release/('amiaffected-0.5.3-'+go.host()+'.zip')).read_bytes()
    run=subprocess.run
    def offline(cmd,**kwargs):
        if cmd[0]=='/usr/sbin/sysctl': return run(cmd,**kwargs)
        assert cmd[1:]==['quick','--json'] and kwargs['cwd']==folder
        assert scratch in Path(cmd[0]).parents and kwargs.get('shell') is None
        return run([*cmd,'--offline'],**kwargs)
    old=Path.cwd()
    try:
        os.chdir(folder)
        with patch.dict(os.environ,{'HOME':str(test),'USERPROFILE':str(test)}), \
             patch.object(go.sys,'argv',['go.py']),patch.object(go.tempfile,'tempdir',str(scratch)), \
             patch.object(go,'download',return_value=archive),patch.object(go.subprocess,'run',side_effect=offline):
            shown=go.check()
            assert '7.19.2' in shown['card'] and shown['details']['warnings']==17
            assert not list(scratch.iterdir()) and list(test.iterdir())==[folder]
            assert list(folder.iterdir())==[manifest] and manifest.read_bytes()==sample
            os.chdir(test)
            refused(go.check)
    finally:os.chdir(old)
print('PASS real native quick command, no user install, unchanged project, clean temporary account')
