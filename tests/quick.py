"""Offline test. Only synthetic files, no setup, edits or real workspaces."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
from first_use import profile

exe=Path(sys.argv[1]).resolve(strict=True)
assert __debug__

with tempfile.TemporaryDirectory() as t:
    base=Path(t).resolve()
    home=base/'sample account'
    project=home/'fictional shop #1 私'
    project.mkdir(parents=True)
    scratch=base/'only tmp'
    scratch.mkdir()
    account=profile(home)
    account.update(TMPDIR=str(scratch),TMP=str(scratch),TEMP=str(scratch))
    def invoke(where, *args, fail=False):
        before=sorted(str(p) for p in base.rglob('*'))
        files={p:p.read_bytes() for p in base.rglob('*') if p.is_file() and not p.is_symlink()}
        response=subprocess.run([exe,'quick','--offline',*args],cwd=where,env=account,
                                stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
        assert response.returncode==(2 if fail else 0), (args,response.stderr[:240])
        assert before==sorted(str(p) for p in base.rglob('*'))
        assert not list(scratch.iterdir())
        assert all(file.read_bytes()==data for file,data in files.items())
        return response.stdout.decode()
    (home/'requirements.txt').write_text('requests==2.32.3\n')
    assert 'NO SUPPORTED PACKAGES' in invoke(project)
    manifest=project/'composer.json'
    manifest.write_bytes(b'{"require":{"guzzlehttp/guzzle":"7.4.4","php":"^8.0"}}')
    (project/'irrelevant.txt').write_bytes(b'do-not-print')
    result=json.loads(invoke(project,'--json'))
    assert set(result)=={'card','details'}
    shown,details=result['card'],result['details']
    assert invoke(project).strip()==shown
    assert all(s in shown for s in ['Details for nerds/agents','Reply `Details`','No edits or installation','Worst case','Evidence','17 warnings','7.19.2','7.4.4','Offline'])
    assert not any(s in shown for s in ['May I','daily','setup','`Fix`','Undo','CVE-'])
    assert not any(s in json.dumps(result) for s in ['fictional shop','sample account','do-not-print','requests','/Users/'])
    assert details['checked_versions']==1 and details['warnings_addressed_in_file']==17
    assert details['worst_case_source']=='CVE-2022-31090' and len(details['matched_ids'])==17
    assert details['source_status']['status']=='offline' and details['target_checked_in_release_snapshot']
    assert details['evidence']['file']=='composer.json'
    assert len(shown.split())<100
    print('PASS one project, one concise card, on-demand detail payload, no edits, installs, schedules or leftovers')
    invoke(home,'--json',fail=True)
    invoke(project,'--catalog',base/'whatever',fail=True)
    invoke(project,'--folder',home,fail=True)
    invoke(project,'--approve',fail=True)
    invoke(project,'--scope','mac',fail=True)
    print('PASS rejects home scope, catalog override, other folders, edit and device flags')
    for contents, message in [
        ('{"require":{"guzzlehttp/guzzle":"7.19.2"}}','NO MATCHES'),
        ('{"require":{"guzzlehttp/guzzle":"^7.4"}}','EXACT VERSIONS'),
        ('{"require":','CHECK THE SKIPPED FILES'),
    ]:
        manifest.write_text(contents)
        obj=json.loads(invoke(project,'--json'))
        assert message in obj['card'],obj['card']
        assert obj['details']['warnings_addressed_in_file'] is None
    print('PASS clear, unpinned and damaged file states')
