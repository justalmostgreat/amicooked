"""Built into the scanner. Read only public metadata. Never run a downloaded file or accept caller URLs."""
import concurrent.futures as futures
import datetime as dt
import fcntl
import gzip
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tarfile
import subprocess
import sys
import tempfile
import time
import zlib

OSV = 'https://storage.googleapis.com/osv-vulnerabilities/'
URLS = {'npm': OSV + 'npm/modified_id.csv', 'PyPI': OSV + 'PyPI/modified_id.csv',
        'Homebrew': 'https://codeload.github.com/Homebrew/advisory-database/tar.gz/refs/heads/main',
        'CISA': 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'}
CAP = {'npm': 24_000_000, 'PyPI': 8_000_000, 'Homebrew': 48_000_000, 'CISA': 8_000_000}
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{1,219}')
CVE = re.compile(r'CVE-\d{4}-\d{4,12}', re.ASCII)
ETAG = re.compile(r'(?:W/)?"[a-zA-Z0-9=:._/-]{1,150}"')
UTC = dt.timezone.utc
BATCH = 48

def require(ok):
    if not ok:
        raise ValueError('Invalid or incomplete public feed')

def timestamp(x):
    # OSV timestamps can have 9 fractional digits, even for one change list.
    require(isinstance(x, str) and len(x) <= 48)
    x = re.sub(r'\.(\d+)', lambda m: '.' + m[1][:6].ljust(6, '0'), x, count=1)
    value = dt.datetime.fromisoformat(x.replace('Z', '+00:00'))
    require(value.tzinfo is not None)
    return value.astimezone(UTC)

def now():
    return dt.datetime.now(UTC).isoformat(timespec='seconds')

def json_bytes(x):
    return json.dumps(x, separators=(',', ':'), ensure_ascii=False).encode()

def compact(x):
    return zlib.compress(json_bytes(x), 3)

def valid_date(value):
    t = timestamp(value)
    require(t <= dt.datetime.now(UTC) + dt.timedelta(hours=24))
    return t

def download(url, tag, cap, work, deadline):
    """macOS curl, normal HTTPS verification, no redirects, shell, curlrc, cookies or proxy secrets."""
    encoding='Accept-Encoding: identity' if url==URLS['Homebrew'] else 'Accept-Encoding: gzip'
    remaining = min(23.0 if url==URLS['Homebrew'] else 9.0, deadline - time.monotonic())
    if remaining < .2:
        raise TimeoutError()
    with tempfile.TemporaryDirectory(dir=work) as folder:
        header, payload = Path(folder)/'headers', Path(folder)/'body'
        cmd = ['/usr/bin/curl', '-q', '--silent', '--fail', '--proto', '=https',
               '--tlsv1.2', '--header', encoding, '--connect-timeout', '2',
               '--max-time', '%.2f' % remaining, '--max-filesize', str(cap),
               '--dump-header', str(header), '--output', str(payload), '--write-out', '%{http_code}']
        if tag:
            require(ETAG.fullmatch(tag))
            # HEAD avoids entire transfers on CDNs which ignore conditional GET.
            probe=subprocess.run(['/usr/bin/curl','-q','--silent','--fail','--head','--proto','=https',
                '--tlsv1.2','--header',encoding,'--connect-timeout','2',
                '--max-time','3','--output',str(header),'--write-out','%{http_code}','--',url],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=3.25)
            if probe.returncode==0 and probe.stdout==b'200' and header.stat().st_size<100000:
                tags=[v.strip() for k,_,v in (line.partition(':') for line in header.read_text('latin1').splitlines()) if k.lower()=='etag']
                if tags and tags[-1]==tag:
                    return tag,None
            if probe.returncode in (5,6,7,28,35,60):
                raise OSError('Feed unreachable')
            cmd.extend(['--header', 'If-None-Match: ' + tag])
        res = subprocess.run(cmd + ['--', url], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=remaining + .3,
                             env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}, check=True)
        if res.stdout == b'304' and tag:
            return tag, None
        require(res.stdout == b'200' and header.stat().st_size < 100000)
        fields = {k.lower(): v.strip() for k, _, v in
                  (line.partition(':') for line in header.read_text('latin1').splitlines() if ':' in line)}
        newtag = fields.get('etag', '')
        if not ETAG.fullmatch(newtag):
            newtag = ''
        if newtag and newtag == tag:
            return tag, None
        require(0 < payload.stat().st_size <= cap)
        if 'content-length' in fields:
            require(int(fields['content-length']) == payload.stat().st_size)
        enc = fields.get('content-encoding', 'identity').lower()
        require(enc in ('gzip','identity'))
        with (gzip.open if enc == 'gzip' else open)(payload, 'rb') as f:
            body = f.read(cap + 1)
        require(0 < len(body) <= cap)
        return newtag, body

def severity(item):
    """Use the provider rating or FIRST's CVSS v3 base severity bands."""
    if item['id'].startswith('MAL-'):
        return 'critical'
    given = str((item.get('database_specific') or {}).get('severity','')).lower()
    if given in ('low','medium','high','critical','moderate'):
        return 'medium' if given == 'moderate' else given
    for raw in item.get('severity') or []:
        score = raw.get('score', '')
        if not score.startswith(('CVSS:3.0/', 'CVSS:3.1/')):
            continue
        try:
            v = dict(p.split(':', 1) for p in score.split('/')[1:])
            changed = v['S'] == 'C'
            av = {'N':.85, 'A':.62, 'L':.55, 'P':.2}[v['AV']]
            ac = {'L':.77, 'H':.44}[v['AC']]
            pr = {'N':.85, 'L':.68 if changed else .62, 'H':.5 if changed else .27}[v['PR']]
            ui = {'N':.85, 'R':.62}[v['UI']]
            loss = 1 - math.prod(1 - {'H':.56, 'L':.22, 'N':0}[v[key]] for key in 'CIA')
            impact = 7.52*(loss-.029)-3.25*(loss-.02)**15 if changed else 6.42*loss
            if impact <= 0:
                continue
            base = math.ceil(round((impact + 8.22*av*ac*pr*ui)*(1.08 if changed else 1), 5)*10)
            return 'critical' if base >= 90 else 'high' if base >= 70 else 'medium' if base >= 40 else 'low'
        except (KeyError, ValueError):
            continue
    return 'unknown'

def record(item, part, eco):
    package = part['package']
    require(package['ecosystem'] == eco)
    name = package['name'].lower()
    if eco == 'PyPI':
        name = re.sub('[-_.]+', '-', name)
    require(0 < len(name) <= 512 and name.isprintable())
    raw = (item.get('aliases') or []) + (item.get('upstream') or [] if eco == 'Homebrew' else [])
    aliases = sorted(set(a for a in raw if ID.fullmatch(a)))
    label = next((s for s in aliases if CVE.fullmatch(s)), item['id'])
    ranges = []
    for rule in part.get('ranges') or []:
        kind = rule['type']
        if kind not in ('ECOSYSTEM','SEMVER'):
            continue
        events = rule['events']
        require(isinstance(events, list) and events)
        for e in events:
            require(isinstance(e,dict) and len(e)==1 and
                    next(iter(e)) in ('introduced','fixed','last_affected','limit') and
                    isinstance(next(iter(e.values())), str))
        require(next(iter(events[0]))=='introduced')
        ranges.append({'type':kind, 'events':events})
    versions = part.get('versions') or []
    require(isinstance(versions,list) and all(isinstance(v,str) for v in versions))
    require(ranges or versions or any(g.get('type')=='GIT' for g in part.get('ranges') or []))
    summary = ' '.join((item.get('summary') or item.get('details') or '').split())[:450]
    published = item.get('published') or item['modified']
    valid_date(published)
    row = dict(id=item['id'],display=label,aliases=aliases,eco=eco,name=name,summary=summary,
               level=severity(item),published=published,ranges=ranges,versions=versions)
    if eco == 'Homebrew':
        row.update(origin='Homebrew',resource=(part.get('ecosystem_specific') or {}).get('resource') or '',
                   confidence=(item.get('database_specific') or {}).get('confidence') or '')
        require(isinstance(row['resource'],str) and isinstance(row['confidence'],str))
    return row

def insert(db, row):
    content = json_bytes(row)
    require(len(content) < 16_000_000)
    if len(content)>550:
        content = b'Z' + zlib.compress(content, 4)
    ref = db.execute('INSERT INTO records(eco,name,data) VALUES (?,?,?)',
                     (row['eco'],row['name'],content)).lastrowid
    db.executemany('INSERT INTO aliases(alias,ref) VALUES (?,?)',
                   ((x,ref) for x in set([row['id'],row['display']]+row['aliases'])))
    if not row['id'].startswith('MAL-'):
        db.execute('INSERT INTO news(published,ref) VALUES (?,?)',(row['published'],ref))

def remove(db, refs):
    db.execute('CREATE TEMP TABLE IF NOT EXISTS changed (ref INTEGER PRIMARY KEY)')
    db.execute('DELETE FROM changed')
    db.executemany('INSERT OR IGNORE INTO changed VALUES (?)', ((r,) for r in refs))
    for table,key in [('aliases','ref'),('news','ref'),('records','rowid')]:
        db.execute('DELETE FROM '+table+' WHERE '+key+' IN (SELECT ref FROM changed)')

def read_record(blob):
    return json.loads(zlib.decompress(blob[1:]) if blob[:1]==b'Z' else blob)

def kev(db, body):
    feed = json.loads(body)
    entries = feed['vulnerabilities']
    require(len(entries)==feed['count'] and entries)
    released = valid_date(feed['dateReleased'])
    old = db.execute('SELECT count(*),max(added) FROM known').fetchone()
    require(len(entries) >= max(1,old[0]*.98))
    require(not old[1] or released.date().isoformat() >= old[1])
    db.execute('DELETE FROM known')
    for item in entries:
        key, day = item['cveID'],item['dateAdded']
        require(CVE.fullmatch(key) and dt.date.fromisoformat(day) <= released.date())
        db.execute('INSERT INTO known(id,added) VALUES (?,?)',(key,day))
    return released.isoformat()

def brew(db, body):
    # Homebrew regenerates its concatenated API often even when no warnings changed.
    # Read the original data repository by ETag. Do not extract files or execute code.
    with gzip.GzipFile(fileobj=io.BytesIO(body),mode='rb') as z:
        raw=z.read(224_000_001)
    require(1024<=len(raw)<=224_000_000 and raw.endswith(bytes(1024)))
    entries={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as archive:
        for i,entry in enumerate(archive):
            require(i<80000)
            if not entry.name.startswith('advisory-database-main/advisories/') or entry.isdir():
                continue
            require(entry.isfile() and entry.size<=4_000_000 and entry.name.endswith('.json'))
            item=json.load(archive.extractfile(entry))
            require(entry.name=='advisory-database-main/advisories/'+item['id']+'.json')
            require(item['schema_version'].startswith('1.') and item['affected'])
            key=item['affected'][0]['package']['name']
            entries.setdefault(key,[]).append(item)
    old = list(db.execute("SELECT rowid FROM records WHERE eco='Homebrew'"))
    require(sum(map(len,entries.values()))>=max(1,len(old)*.90))
    # A reviewed upstream-only decoder rule is not owned by the Homebrew feed.
    pinned = [read_record(raw) for raw, in db.execute(
        "SELECT data FROM records WHERE eco='Homebrew' AND name='brotli'") if read_record(raw).get('origin')=='upstream']
    remove(db,[t[0] for t in old])
    newest = None
    seen = set()
    count = 0
    for formula,items in entries.items():
        for item in items:
            key = item['id']
            require(key.startswith('BREW-') and key.isprintable() and len(key)<512 and key not in seen)
            seen.add(key)
            mod = valid_date(item['modified'])
            newest = max(newest or mod,mod)
            if item.get('withdrawn'):
                continue
            require(item['affected'])
            for part in item['affected']:
                require(formula==part['package']['name'])
                row = record(item,part,'Homebrew')
                insert(db,row)
                count+=1
    require(count>=max(1,len(old)*.90))
    for row in pinned:
        if not db.execute("SELECT 1 FROM aliases JOIN records ON ref=records.rowid WHERE alias=? AND eco='Homebrew' AND name='brotli'", (row['display'],)).fetchone():
            insert(db,row)
    return newest.isoformat()

def index(body):
    # Reject duplicate, truncated, malformed, future-dated and implausibly small manifests.
    require(body and body.endswith((b'\n',b'\r')))
    values = {}
    for row in body.decode('ascii').splitlines():
        stamp,key = row.split(',')
        require(ID.fullmatch(key) and key not in values)
        require(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z',stamp))
        values[key] = stamp
    require(values)
    return values

def osv(db, eco, body, fetch, batch):
    old = db.execute('SELECT body FROM manifests WHERE eco=?',(eco,)).fetchone()
    previous = json.loads(zlib.decompress(old[0])) if old else {}
    current = index(body)
    require(len(current) >= len(previous)*.98)
    changed = []
    for key,stamp in current.items():
        prior = previous.get(key)
        if prior!=stamp:
            newer = valid_date(stamp)
            if prior:
                before = timestamp(prior)
                require(newer >= before)
                if newer == before:
                    previous[key] = stamp
                    continue
            changed.append((newer,key))
    for key in previous.keys()-current.keys():
        # A disappearance alone cannot retire a warning. Verify it against OSV.
        require(ID.fullmatch(key))
        changed.append((dt.datetime.max.replace(tzinfo=UTC),key))
    chunk = sorted(changed,reverse=True)[:batch]
    def load(pair):
        _,key = pair
        base = OSV+eco+'/'+key+'.json' if key in current else 'https://api.osv.dev/v1/vulns/'+key
        _, raw = fetch(base,'',8_000_000)
        item = json.loads(raw)
        require(item['id']==key)
        mod = valid_date(item['modified'])
        require(mod >= timestamp(current.get(key) or previous[key]))
        affected = [p for p in item.get('affected',[]) if p.get('package',{}).get('ecosystem')==eco]
        if item.get('withdrawn'):
            valid_date(item['withdrawn'])
            affected=[]
        elif key in current:
            require(affected)
        else:
            require('affected' in item and not affected)
        return key,[record(item,part,eco) for part in affected]
    refs,rows = [],[]
    if chunk:
        with futures.ThreadPoolExecutor(max_workers=6) as pool:
            for key,replacements in pool.map(load,chunk):
                for ref,raw in db.execute('SELECT rowid,data FROM records WHERE eco=? AND rowid IN (SELECT ref FROM aliases WHERE alias=?)',(eco,key)):
                    rec = read_record(raw)
                    if (rec[0] if isinstance(rec,list) else rec['id'])==key:
                        refs.append(ref)
                if key in current:
                    previous[key]=current[key]
                else:
                    del previous[key]
                rows.extend(replacements)
        remove(db,refs)
        for row in rows:
            insert(db,row)
    complete = len(chunk)==len(changed)
    db.execute('INSERT OR REPLACE INTO manifests(eco,body) VALUES (?,?)',
               (eco,compact(current if complete else previous)))
    return valid_date(max(current.values())).isoformat(),len(changed)-len(chunk)

def read_state(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='feed_state'").fetchone():
        return {}
    return {k:(etag,modified,checked) for k,etag,modified,checked in db.execute('SELECT * FROM feed_state')}

def update(seed, folder, fetch, batch=BATCH):
    """Write only a private candidate, publish one complete transaction with an atomic rename."""
    seed,folder = Path(seed),Path(folder)
    target = folder/'catalog.sqlite'
    lock = os.open(folder/'update.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not target.is_symlink() and seed.is_file() and not seed.is_symlink())
        require(not target.exists() or target.is_file())
        # Never replace a snapshot published after selection by the caller.
        if seed!=target and target.exists():
            try:
                test = sqlite3.connect(target.as_uri()+'?mode=ro&immutable=1',uri=True)
                try:
                    stamp = test.execute('SELECT stamp FROM meta').fetchone()[0]
                finally:
                    test.close()
            except sqlite3.Error:
                stamp = ''
        else:
            stamp = ''
        db = sqlite3.connect(seed.as_uri()+'?mode=ro&immutable=1',uri=True)
        try:
            db.execute('PRAGMA trusted_schema=OFF')
            state = read_state(db)
            baseline = db.execute('SELECT stamp FROM meta').fetchone()[0]
        finally:
            db.close()
        require(not stamp or timestamp(stamp)<=timestamp(baseline))
        require(valid_date(baseline) <= dt.datetime.now(UTC))
        checked = now()
        checked_ok,failed,changed,pending = [],[],[],{}
        with tempfile.TemporaryDirectory(prefix='.build-',dir=folder) as tmp:
            candidate=Path(tmp)/'next.sqlite'
            db=None
            try:
                # Request all four validators together. Process OSV deltas while a large
                # Homebrew archive is still in transit, under the same wall-clock limit.
                with futures.ThreadPoolExecutor(max_workers=4) as pool:
                    jobs={k:pool.submit(fetch,url,state.get(k,('',))[0],CAP[k])
                          for k,url in URLS.items()}
                    for key in ('npm','PyPI','CISA','Homebrew'):
                        try:
                            tag,body=jobs[key].result()
                            if body is None:
                                require(tag and tag==state[key][0])
                                checked_ok.append(key)
                                continue
                            require(not tag or ETAG.fullmatch(tag))
                        except Exception:
                            failed.append(key)
                            continue
                        if db is None:
                            shutil.copyfile(seed,candidate)
                            candidate.chmod(0o600)
                            db=sqlite3.connect(candidate,isolation_level=None)
                            db.execute('PRAGMA trusted_schema=OFF')
                            db.execute('PRAGMA temp_store=MEMORY')
                            db.execute('PRAGMA journal_mode=MEMORY')
                            db.execute('BEGIN')
                            db.execute('CREATE TABLE IF NOT EXISTS feed_state(name TEXT PRIMARY KEY,etag TEXT,modified TEXT,checked TEXT)')
                        db.execute('SAVEPOINT provider')
                        try:
                            old = state.get(key,('','',baseline))
                            todo = 0
                            if key in ('npm','PyPI'):
                                mod,todo=osv(db,key,body,fetch,batch)
                            else:
                                mod=(brew if key=='Homebrew' else kev)(db,body)
                            require(not old[1] or timestamp(mod)>=timestamp(old[1]))
                            db.execute('INSERT OR REPLACE INTO feed_state VALUES (?,?,?,?)',
                                       (key,'' if todo else tag,mod,old[2] if todo else checked))
                            if todo:
                                pending[key]=todo
                            changed.append(key)
                        except Exception:
                            db.execute('ROLLBACK TO provider')
                            failed.append(key)
                        db.execute('RELEASE provider')
                if changed:
                    db.executemany('UPDATE feed_state SET checked=? WHERE name=?',((checked,k) for k in checked_ok))
                    dates=read_state(db)
                    floor=min([dates.get(k,('','',baseline))[2] for k in URLS],key=timestamp)
                    db.execute('UPDATE meta SET stamp=?,count=(SELECT count(*) FROM records)',(floor,))
                    db.execute('COMMIT')
                    require(db.execute('PRAGMA quick_check').fetchall()==[('ok',)])
                    require(db.execute('SELECT count FROM meta').fetchone()[0]>0)
                    require(db.execute('SELECT 1 FROM known LIMIT 1').fetchone())
            finally:
                if db is not None:
                    db.close()
            if changed:
                with candidate.open('rb') as stream:
                    os.fsync(stream.fileno())
                os.replace(candidate,target)
        status = ('unavailable' if len(failed)==len(URLS) else 'partial' if failed or pending
                  else 'updated' if changed else 'unchanged')
        return dict(status=status,checked_at=checked,failed=failed,pending=pending,refreshed=changed)
    finally:
        os.close(lock)

def main():
    os.umask(0o077)
    seed, folder=map(Path,sys.argv[1:])
    require(seed.is_absolute() and folder.is_absolute())
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    require(folder.resolve()==folder and folder.stat().st_uid==os.getuid()
            and not (folder.stat().st_mode & 0o022))
    deadline=time.monotonic()+19
    with tempfile.TemporaryDirectory(prefix='.fetch-',dir=folder) as private:
        def fetch(url,tag,cap):
            return download(url,tag,cap,private,deadline + (5 if url==URLS['Homebrew'] else 0))
        return update(seed,folder,fetch)

if __name__=='__main__':
    try:
        print(json.dumps(main(),separators=(',',':')))
    except Exception:
        print('{"status":"unavailable"}')
