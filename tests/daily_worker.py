"""Black-box exercise of shipping daily worker. An offline scratch record drives the worker.
No real scheduling, personal scans or notifications. No system job file written."""
from pathlib import Path
import json, os, tempfile, subprocess, sys
from first_use import profile,root
if not __debug__:
    raise RuntimeError("Assertions must be on")
source=Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix='model customer ') as td:
    home=Path(td).resolve()/'fake user'
    home.mkdir(mode=0o700)
    shop=home/'My shop #1'
    shop.mkdir(mode=0o700)
    book=shop/'composer.json'
    pin=lambda v: json.dumps({'require':{'guzzlehttp/guzzle':v}}).encode()
    book.write_bytes(pin('7.4.3'))
    app=root(home)
    installed=app/'bin'/source.name
    config=app/'daily.json'
    record=app/'daily-status.json'
    def do(*args, executable=installed, ok=True):
        assert 'enable' not in args and 'disable' not in args and 'fix' not in args
        result=subprocess.run([executable, *args, '--offline'], cwd=shop, env=profile(home),capture_output=True,timeout=30)
        assert (result.returncode==0)==ok,(args,result.returncode,result.stderr[:80])
        return result.stdout.decode()
    def status():
        # Allow no native scheduler calls. On Windows status probes the real
        # account when a config exists. In that case read our fixture directly.
        if os.name=="nt" and config.exists():
            data=json.loads(config.read_text())
            return dict(registered=False, enabled=data['enabled'],
                        last_run=json.loads(record.read_text()) if record.exists() else None)
        raw=do('daily','status')
        assert str(home) not in raw and 'fingerprints' not in raw and 'guzzle' not in raw
        data=json.loads(raw)
        assert not data['registered']
        return data
    def tick():
        before={f:f.read_bytes() for f in shop.iterdir()}
        do('daily','run')
        assert {f:f.read_bytes() for f in shop.iterdir()}==before
        result=status()['last_run']
        if os.name!='nt':
            assert result['matches_current_schedule'] and result['within_48_hours']
        return result
    do('setup','--assistant','codex','--approve',executable=source)
    assert not status()['enabled'] and not config.exists()
    do('daily','run',ok=False)
    assert not record.exists()
    print('PASS no schedule, no worker without consent')
    fake=dict(scope='folders', folders=[str(shop)], depth=5, offline=True, quiet=True, enabled=True)
    config.write_text(json.dumps(fake))
    first=tick()
    assert first['packages']==1 and first['warnings']==19 and first['fresh']>0 and first['alert']=='muted' and not first['incomplete'],first
    print('PASS first check, 19 warnings, new important matches, muted alert')
    again=tick()
    assert again['warnings']==19 and again['fresh']==0 and again['alert']=='none'
    detail=do('daily','review')
    assert 'guzzlehttp/guzzle' in detail and str(home) not in detail
    print('PASS repeat suppressed, private daily review')
    book.write_bytes(pin('7.19.2'))
    later=tick()
    assert later['packages']==1 and later['warnings']==0 and later['fresh']==0 and not later['incomplete']
    book.write_bytes(pin('7.4.3'))
    assert tick()['fresh']==first['fresh']
    print('PASS change clears matches and returning warnings count again')
    book.rename(shop/'absent')
    missing=tick()
    assert missing['incomplete'] and missing['alert']=='muted' and tick()['alert']=='none'
    print('PASS incomplete scan alerts once')
    data=json.loads(record.read_text())
    data['checked']='2020-01-01T00:00:00Z'
    record.write_text(json.dumps(data))
    if os.name!='nt':
        assert not status()['last_run']['within_48_hours']
    config.write_text(json.dumps({**fake,'depth':4,'enabled':False}))
    if os.name!='nt':
        assert not status()['last_run']['matches_current_schedule']
        print('PASS expired result and changed scope flagged')
    before=record.read_bytes()
    do('daily','run',ok=False)
    assert before==record.read_bytes()
    print('PASS paused worker stays off')
    assert not (home/'Library/LaunchAgents').exists() and not (home/'.config/systemd/user').exists()
    assert not (app/'changes').exists()
    print('PASS no project changes, task files or edit records')
