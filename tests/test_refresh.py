"""Use invented warnings and a disposable home. No assistant, installed package, or real feed is read."""
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'rust/src'))
import refresh as r

START='2025-01-01T00:00:00Z'
NEXT='2025-02-01T00:00:00Z'
REF='CVE-2999-121212'
TOOL='amiaffected-mac'

def notice(key='GHSA-2222-3333-4444', eco='npm', name='fictional-clock',
           summary='Denial of service in a fictional timer', stamp=NEXT):
    return dict(id=key,published=START,modified=stamp,aliases=[REF],summary=summary,
                schema_version='1.7.3',affected=[{'package':{'ecosystem':eco,'name':name},
                'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'1.1.0'}]}]}])

def package_archive(record):
    s=io.BytesIO()
    with tarfile.open(fileobj=s,mode='w:gz') as z:
        data=r.json_bytes(record)
        info=tarfile.TarInfo('advisory-database-main/advisories/'+record['id']+'.json')
        info.size=len(data)
        z.addfile(info,io.BytesIO(data))
    return s.getvalue()

def make_db(file):
    db=sqlite3.connect(file)
    db.executescript("""
        CREATE TABLE meta(stamp TEXT,count INTEGER);
        CREATE TABLE known(id TEXT PRIMARY KEY,added TEXT);
        CREATE TABLE aliases(alias TEXT,ref INTEGER,PRIMARY KEY(alias,ref)) WITHOUT ROWID;
        CREATE TABLE records(eco TEXT,name TEXT,data BLOB);
        CREATE TABLE news(published TEXT,ref INTEGER,PRIMARY KEY(published,ref)) WITHOUT ROWID;
        CREATE TABLE manifests(eco TEXT PRIMARY KEY,body BLOB);
        CREATE TABLE feed_state(name TEXT PRIMARY KEY,etag TEXT,modified TEXT,checked TEXT);
        CREATE INDEX packages ON records(eco,name);
        INSERT INTO known VALUES ('CVE-2999-0001','2024-01-01');
        """)
    db.execute('INSERT INTO meta VALUES (?,1)',(START,))
    for key in r.URLS:
        db.execute('INSERT INTO feed_state VALUES (?,?,?,?)',(key,'"initial"',START,START))
    dummy=notice(key='BREW-fixture-1',eco='Homebrew',name='other-tool')
    dummy['aliases']=[]
    r.insert(db,r.record(dummy,dummy['affected'][0],'Homebrew'))
    db.commit()
    db.close()

class Cases(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name).resolve()
        self.home=self.base/'empty home'
        self.folder=self.home/'Library/Application Support/AmIAffectedMac'
        self.folder.mkdir(mode=0o700,parents=True)
        self.db=self.folder/'catalog.sqlite'
        self.seed=self.base/(TOOL+'.sqlite')
        make_db(self.seed)
        self.calls=[]
        self.next={}
    def fetch(self,url,tag,cap):
        self.calls.append(url)
        if url in self.next:
            body=self.next[url]
            if isinstance(body,Exception):raise body
            return '"new"',body
        if url not in r.URLS.values():
            raise ValueError('Unknown URL')
        return tag,None
    def run_update(self,batch=48):
        return r.update(self.db if self.db.exists() else self.seed,self.folder,self.fetch,batch)
    def stage(self,*entries,eco='npm'):
        self.next[r.URLS[eco]]=''.join(i['modified']+','+i['id']+'\n' for i in entries).encode()
        for i in entries:
            self.next[r.OSV+eco+'/'+i['id']+'.json']=r.json_bytes(i)
    def query(self,sql):
        db=sqlite3.connect(self.db)
        try:return db.execute(sql).fetchall()
        finally:db.close()

    def test_every_check_polls_all_providers_not_inventory(self):
        for _ in range(2):
            self.assertEqual(self.run_update()['status'],'unchanged')
        self.assertCountEqual(self.calls,list(r.URLS.values())*2)
        self.assertFalse(self.db.exists())

    def test_new_alias_and_revision_and_withdrawal(self):
        n=notice()
        self.stage(n)
        self.assertEqual(self.run_update()['status'],'updated')
        self.assertEqual(self.query('SELECT count(*) FROM aliases WHERE alias="'+REF+'"'),[(1,)])
        n.update(modified='2025-03-01T00:00:00Z',summary='New text',aliases=['CVE-2999-1234'])
        self.stage(n)
        self.assertEqual(self.run_update()['status'],'updated')
        self.assertEqual(self.query('SELECT count(*) FROM aliases WHERE alias="'+REF+'"'),[(0,)])
        self.assertEqual(self.query('SELECT count FROM meta'),[(2,)])
        n.update(withdrawn='2025-04-01T00:00:00Z',modified='2025-04-01T00:00:00Z')
        self.stage(n)
        self.assertEqual(self.run_update()['status'],'updated')
        self.assertEqual(self.query("SELECT count(*) FROM records WHERE eco='npm'"),[(0,)])
        self.assertEqual(self.query("SELECT count(*) FROM news"),[(1,)])
        self.assertEqual(self.query('SELECT count FROM meta'),[(1,)])

    def test_new_brew_pypi_and_cisa(self):
        self.stage(notice('PYSEC-2999-1','PyPI','Court_Timer'),eco='PyPI')
        self.next[r.URLS['Homebrew']]=package_archive(notice('BREW-test-1','Homebrew','test'))
        self.next[r.URLS['CISA']]=r.json_bytes(dict(dateReleased=NEXT,count=1,
            vulnerabilities=[dict(cveID=REF,dateAdded=NEXT[:10])]))
        self.assertEqual(self.run_update()['status'],'updated')
        self.assertEqual(self.query('SELECT name FROM records ORDER BY name'),[('court-timer',),('test',)])
        self.assertEqual(self.query('SELECT id FROM known'),[(REF,)])

    def test_bad_kev_preserves_original_rows_but_healthy_feed_advances(self):
        self.stage(notice())
        self.next[r.URLS['CISA']]=r.json_bytes(dict(dateReleased=NEXT,count=1,
            vulnerabilities=[dict(cveID='wrong',dateAdded=NEXT[:10])]))
        status=self.run_update()
        self.assertEqual(status['status'],'partial')
        self.assertEqual(status['failed'],['CISA'])
        self.assertEqual(self.query('SELECT id FROM known'),[('CVE-2999-0001',)])
        self.assertEqual(self.query('SELECT stamp FROM meta'),[(START,)])

    def test_timeouts_and_bad_responses_keep_last_good_bytes(self):
        self.stage(notice())
        self.run_update()
        snapshot=self.db.read_bytes()
        self.next={v:TimeoutError() for v in r.URLS.values()}
        self.assertEqual(self.run_update()['status'],'unavailable')
        self.assertEqual(self.db.read_bytes(),snapshot)
        self.next={v:b'partial' for v in r.URLS.values()}
        self.assertEqual(self.run_update()['status'],'unavailable')
        self.assertEqual(self.db.read_bytes(),snapshot)

    def test_rollback_and_bad_id_cannot_remove_old_records(self):
        self.stage(notice())
        self.run_update()
        snapshot=self.db.read_bytes()
        for stamp in (START,'2025-03-01T00:00:00Z'):
            self.stage(notice(stamp=stamp))
            self.next[r.OSV+'npm/'+notice()['id']+'.json']=r.json_bytes(notice('wrong-id',stamp=stamp))
            self.assertEqual(self.run_update()['failed'],['npm'])
            self.assertEqual(self.db.read_bytes(),snapshot)
        self.next={r.URLS['npm']:(NEXT+',../../bad\n').encode()}
        self.calls=[]
        self.assertEqual(self.run_update()['failed'],['npm'])
        self.assertCountEqual(self.calls,r.URLS.values())

    def test_batch_resumes_next_scan(self):
        self.stage(notice(),notice('GHSA-2222-3333-5555',name='new-tool'))
        one=self.run_update(batch=1)
        self.assertEqual(one['pending'],{'npm':1})
        self.assertEqual(one['status'],'partial')
        self.assertEqual(self.query("SELECT etag FROM feed_state WHERE name='npm'"),[('',)])
        two=self.run_update(batch=1)
        self.assertEqual(two['status'],'updated')
        self.assertEqual(self.query('SELECT count FROM meta'),[(3,)])

    def test_interrupted_atomic_replace(self):
        self.stage(notice())
        self.run_update()
        before=self.db.read_bytes()
        self.stage(notice(stamp='2025-03-01T00:00:00Z'))
        with patch.object(r.os,'replace',side_effect=OSError('no space')):
            with self.assertRaises(OSError):self.run_update()
        self.assertEqual(self.db.read_bytes(),before)

    def test_lock_collision_and_symlink(self):
        with open(self.folder/'update.lock','w') as f:
            r.fcntl.flock(f,r.fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):self.run_update()
        self.db.symlink_to(self.seed)
        with self.assertRaises(ValueError):self.run_update()

    def test_cvss_categories(self):
        matrix={'N':'low','L':'medium','H':'high'}
        for impact in ['L','H']:
            v='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:'+impact+'/I:N/A:N'
            self.assertEqual(r.severity({'id':'test','severity':[{'score':v}]}),matrix[impact])
        self.assertEqual(r.severity({'id':'test','severity':[]}), 'unknown')

    def test_native_cache_mcp_cli_and_no_disclosure(self):
        # A real binary in an isolated profile. A fake package, no actual settings or Mac scope.
        exe=self.base/TOOL
        shutil.copy2(ROOT/'dist'/TOOL,exe)
        proj=self.base/'fiction'
        proj.mkdir()
        def package(version):
            (proj/'package.json').write_text(json.dumps({'dependencies':{'fictional-clock':version}}))
        package('1.0.0')
        def run(*args,stdin=''):
            return subprocess.run([str(exe),*args],env={'HOME':str(self.home),'TMPDIR':str(self.base),
                'LANG':'en_US.UTF-8','PATH':'/usr/bin:/bin'},cwd=self.base,
                input=stdin,capture_output=True,text=True,check=True,timeout=10).stdout
        scope=['--scope','folders','--folder',str(proj)]
        self.assertEqual(json.loads(run('scan',*scope,'--offline','--json'))['status'],'clear')
        self.stage(notice())
        self.run_update()
        obj=json.loads(run('scan',*scope,'--offline','--json'))
        self.assertEqual(obj['status'],'affected')
        self.assertEqual(obj['catalog']['refresh']['status'],'offline')
        self.assertIn('crash',obj['rows'][0]['worst_case'])
        for args in (['check',REF,'--share'],['scan','--share'],['prompt',REF]):
            text=run('--offline',*args,*scope)
            self.assertIn('What could happen',text)
            self.assertIn('crash',text)
            self.assertNotIn(str(self.base),text)
        tools={'check_cve':{'advisory':REF},'scan_packages':{},'fix_prompt':{'advisory':REF},
               'latest_cves':{},'list_agent_tools':{}}
        def ask(server_offline,call_offline):
            req=[dict(id=1,method='initialize',params={}),dict(id=2,method='tools/list',params={})]
            for name,args in tools.items():
                params=dict(args)
                if name!='list_agent_tools':params['offline']=call_offline
                req.append(dict(id=len(req)+1,method='tools/call',params=dict(name=name,arguments=params)))
            stdin=''.join(json.dumps(dict(q,jsonrpc='2.0'))+'\n' for q in req)
            s=run('mcp',*scope,*(['--offline'] if server_offline else []),stdin=stdin)
            self.assertNotIn(str(self.base),s)
            return [json.loads(row)['result'] for row in s.splitlines()]
        for mode in (True,False):
            frames=ask(mode,not mode)
            self.assertEqual(frames[0]['serverInfo']['name'],TOOL)
            self.assertEqual(set(x['name'] for x in frames[1]['tools']),set(tools))
            for i,name in enumerate(tools):
                row=frames[i+2]
                self.assertFalse(row['isError'])
                txt=row['content'][0]['text']
                if name!='list_agent_tools':
                    self.assertIn('Offline by request',txt)
                if i<3:
                    self.assertIn('What could happen',txt)
                    self.assertIn('crash',txt)
        package('1.1.0')
        text=run('check',REF,*scope,'--offline')
        self.assertNotIn('What could happen',text)
        self.db.write_bytes(b'not a database')
        self.assertEqual(json.loads(run('scan',*scope,'--offline','--json'))['status'],'clear')

if __name__=='__main__':
    unittest.main(verbosity=2)
