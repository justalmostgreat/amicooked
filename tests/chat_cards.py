"""Black-box check of the chat contract. No real projects, account settings or jobs."""
import json, os, statistics, subprocess, sys, tempfile, time
from pathlib import Path
from first_use import profile, root

assert __debug__
binary=Path(sys.argv[1]).resolve(strict=True)
def pin(version):
    return ('{"name":"sample/shop","require":{"guzzlehttp/guzzle":"'+version+'","php":"^8.0"}}\r\n').encode()
def invoke(*args,binary=binary,ok=True):
    p=subprocess.run([binary,*args,'--offline'],env=profile(home),cwd=shop,capture_output=True,timeout=30)
    if ok:
        assert p.returncode==0,(p.stderr[:220],p.stdout[:190])
    else:
        assert p.returncode==2,(args,p.stdout[:140])
    return p.stdout.decode()
def review():
    return json.loads(invoke('review','--folder',shop,'--json',binary=exe))
def setup(assistant,ok=True):
    return invoke('setup','--assistant',assistant,'--upgrade','--approve','--review',shop,ok=ok)
def check_card(r):
    assert r['scope']=='one project' and not r['project_changed']
    assert r['warnings']==17 and r['affected_packages']==1 and r['packages_checked']==1
    c=r['change']
    assert c['from']=='7.4.4' and c['to']=='7.19.2' and c['file']=='composer.json'
    assert c['published_release_in_snapshot'] and r['impact_source']=='CVE-2022-31090'
    card=r['card']
    assert card.count('**A ·')==card.count('**B ·')==card.count('recommended')==1
    assert all(k in card for k in ('Guzzle','7.4.4','7.19.2','17 warnings','Worst case','login','Evidence','got in','Trade-off','recheck','Undo','Offline'))
    assert len(card.split())<=125,len(card.split())
    assert not any(k in card for k in ('7.15.2','Terminal','daily','9 AM','May I',c['id'],'CVE-'))
    assert all(x not in json.dumps(r) for x in ('private-face','private-folder','secret-value'))
    assert not (root(home)/'daily.json').exists()
    assert source.read_bytes()==pin('7.4.4')

for assistant in ('codex','claude'):
 with tempfile.TemporaryDirectory(prefix='private-face ') as d:
    home=Path(d).resolve()
    shop=home/'private-folder 私 #1'
    shop.mkdir()
    source=shop/'composer.json'
    source.write_bytes(pin('7.4.4'))
    (shop/'ignored.php').write_text('secret-value')
    (home/'requirements.txt').write_text('requests==2.32.3')
    exe=root(home)/'bin'/binary.name
    invoke('setup','--assistant',assistant,'--review',shop,ok=False)
    invoke('setup','--assistant',assistant,'--review',home,'--approve',ok=False)
    invoke('setup','--assistant',assistant,'--review',shop/'missing','--approve',ok=False)
    assert not exe.exists()
    t=time.perf_counter()
    r=json.loads(setup(assistant))
    print('Cold setup + first card',assistant,round((time.perf_counter()-t)*1000),'ms')
    check_card(r)
    assert r['setup'][assistant]=='installed' and not r['setup']['schedule_created']
    assert not (home/('.agents' if assistant=='claude' else '.claude')).exists()
    assert json.loads(setup(assistant))['setup'][assistant]=='already installed'
    assert invoke('guide',binary=exe).strip()==(home/('.agents' if assistant=='codex' else '.claude')/'skills/amiaffected/SKILL.md').read_text().strip()
    assert invoke('review','--folder',shop,binary=exe).strip()==r['card']
    timings=[]
    for i in range(5):
        t=time.perf_counter()
        current=review()
        timings.append(round(1000*(time.perf_counter()-t),2))
        check_card(current)
        assert r['change']==current['change']
    print('PASS one card and one recommendation',assistant,'median warm offline',statistics.median(timings),'ms',flush=True)
    args=('--folder',shop,'--plan',r['change']['id'])
    invoke('fix','apply',*args,ok=False,binary=exe)
    assert source.read_bytes()==pin('7.4.4')
    saved=json.loads(invoke('fix','apply',*args,'--approve',binary=exe))
    assert not saved['installed_software_changed'] and saved['project_tests']=='not run'
    assert source.read_bytes()==pin('7.19.2')
    after=review()
    assert after['state']=='clear' and after['warnings']==0 and not after['change']
    assert 'A ·' not in after['card'] and 'NO MATCHES' in after['card'] and 'safe' not in after['card']
    invoke('fix','undo',*args,'--approve',binary=exe)
    check_card(review())
    print('PASS approved change 17 → 0, separate undo 0 → 17 and original bytes',assistant)
    source.write_bytes(pin('7.15.2'))
    pending=review()
    assert pending['warnings']==6 and pending['change']['to']=='7.19.2'
    source.write_bytes(pin('7.19.2'))
    assert review()['state']=='clear'
    source.write_bytes(pin('7.4.4'))
    j=json.loads(invoke('scan','--folder',shop,'--json',binary=exe))
    assert all(e['fix']!='7.15.2' for row in j['rows'] for e in row['evidence'])
    assert all(e['fix'] is None for row in j['rows'] for e in row['evidence'] if e['other_advisories'])
    print('PASS formerly suggested version still has six warnings, never offered as a fix')
    lock=shop/'composer.lock'
    lock.write_text('{"packages":[{"name":"guzzlehttp/guzzle","version":"v7.4.4"}]}')
    hold=review()
    assert hold['state']=='manual' and 'LOCKFILE' in hold['card'] and not hold['change'] and 'A ·' not in hold['card']
    lock.write_text('{"packages":[')
    bad=review()
    assert bad['state']=='incomplete' and bad['skipped'] and 'NO MATCHES' not in bad['card'] and not bad['change']
    lock.unlink()
    source.write_bytes(pin('^7.4'))
    assert review()['state']=='incomplete'
    source.unlink()
    assert review()['state']=='empty'
    source.write_bytes(pin('7.4.4'))
    if os.name!='nt':
        temp=shop/'other-file'
        source.rename(temp)
        source.symlink_to(temp)
        assert review()['change'] is None
        source.unlink()
        temp.rename(source)
    for file,record in [('package.json','{"dependencies":{"lodash":"4.17.19"}}'),('requirements.txt','requests==2.32.3\n')]:
        source.unlink(missing_ok=True)
        other=shop/file
        other.write_text(record)
        top=review()
        assert top['warnings']>0 and top['change']['file']==file and top['state']=='update'
        assert 'Guzzle' not in top['card'] and 'cURL' not in top['card']
        source.write_bytes(pin('7.4.4'))
        multi=review()
        assert multi['affected_packages']==2 and multi['card'].count('**A ·')<=1
        assert '2 packages' in multi['card'] and 'packagess' not in multi['card']
        other.unlink()
    assert not (root(home)/'daily.json').exists()
    print('PASS lock, malformed, range, empty, npm, Python, mixed project and no schedule')
print('PASS both assistant entry points and consent boundaries')
