"""Fictional future data must be able to veto a formerly valid recommendation."""
import json, shutil, sqlite3, sys, subprocess, tempfile
from pathlib import Path
from first_use import profile,root

assert __debug__
app=Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix='future-list ') as t:
    home=Path(t).resolve()
    work=home/'sample'
    work.mkdir()
    manifest=work/'composer.json'
    before=b'{"require":{"guzzlehttp/guzzle":"7.4.4"}}\n'
    manifest.write_bytes(before)
    def run(*args):
        return subprocess.run([app,*args,'--folder',work,'--offline'],cwd=work,env=profile(home),capture_output=True,timeout=20)
    def review():
        p=run('review','--json')
        assert p.returncode==0,p.stderr
        return json.loads(p.stdout)
    state=review()
    first=state['change']
    assert first['to']=='7.19.2'
    bundled,=root(home).glob('base-*.sqlite')
    # This copy of the catalog contains no real profile information.
    saved=root(home)/'catalog.sqlite'
    shutil.copyfile(bundled,saved)
    notice=dict(id="TEST-ONLY",display="TEST-ONLY",eco="Packagist",name="guzzlehttp/guzzle",level="unknown",published="2026-01-01T12:00:00Z",
                aliases=[],summary="Fictional fixture for checking version selection",ranges=[],versions=['7.19.2'])
    conn=sqlite3.connect(saved)
    ref=conn.execute("INSERT INTO records(eco,name,data) VALUES(?,?,?)",('Packagist','guzzlehttp/guzzle',json.dumps(notice).encode())).lastrowid
    conn.execute("INSERT INTO aliases VALUES('TEST-ONLY',?)",(ref,))
    conn.execute("UPDATE meta SET count=(SELECT count(*) FROM records)")
    conn.commit()
    rebuilt=review()
    assert rebuilt['change']['to']=='7.19.1' and rebuilt['change']['id']!=first['id']
    attempt=run('fix','apply','--plan',first['id'],'--approve')
    assert attempt.returncode==2 and manifest.read_bytes()==before
    print('PASS disqualify previously proposed patch, refuse stale approval')
    for rule in [{'type':'ECOSYSTEM','events':[{'introduced':'7.19.1'}]},{}]:
        notice.update(ranges=[rule],versions=[])
        conn.execute("UPDATE records SET data=? WHERE rowid=?",(json.dumps(notice).encode(),ref))
        conn.commit()
        state=review()
        assert state['state']=='manual' and state['change'] is None and 'A ·' not in state['card']
        assert '7.19.2' not in state['card'] and manifest.read_bytes()==before
        assert not json.loads(run('fix','plan').stdout)['changes']
    print('PASS no single-edit offer for unsafe or unrecognized ranges')
    manifest.write_bytes(before.replace(b'7.4.4',b'7.19.2'))
    missing=review()
    assert missing['state']=='incomplete' and 'REVIEW THE WARNING' in missing['card']
    assert 'EXACT VERSIONS NEEDED' not in missing['card']
    print('PASS unsupported advisory rule never presented as an all-clear or missing project version')
    conn.close()
