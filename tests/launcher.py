"""Local checks for the published go.py. No network, project code or system installs.
Usage: python3 -B tests/launcher.py path/to/release-directory
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import io
import json
import os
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
        assert calls.call_count==(9 if partial else 1)
with patch.object(go,'request',side_effect=lambda url,a,b: Reply(data,a,b,broken=True)):
    refused(lambda:go.download(go.URL+'sample',len(data)))
with patch.object(go,'request',side_effect=URLError("unavailable")):
    refused(lambda:go.download(go.URL+'sample',len(data)))
for fake in ['http://github.com/a','https://example.com/b','https://other@github.com/c','file:///tmp/other']:
    refused(lambda:go.trusted(fake))
print('PASS exact ranges, normal full response, incomplete data, offline and unexpected redirects')
assert len(go.BUILD)==6
with tempfile.TemporaryDirectory() as d:
    root=Path(d).resolve()
    for key,(size,digest,exe_sha) in go.BUILD.items():
        blob=(release/('amiaffected-0.5.2-'+key+'.zip')).read_bytes()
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
    archive=(release/('amiaffected-0.5.2-'+go.host()+'.zip')).read_bytes()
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
