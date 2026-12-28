"""Rebuild the embedded index from the 0.4.0 seed plus a matching OSV Packagist dump.
Release engineering only. Installed scans never run Python.
"""
import datetime as dt
import gzip
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import zipfile
import zlib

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

def main(seed, archive, manifest):
    require(hashlib.sha256(seed.read_bytes()).hexdigest() ==
            '67bea75b562c2d6e5d54deb25e8370a56c421bf8f2002489b36774eb1f9b2243')
    changes = index(manifest.read_bytes())
    data = Path(__file__).resolve().parents[1] / 'data'
    with tempfile.TemporaryDirectory() as temp, zipfile.ZipFile(archive) as z:
        path = Path(temp) / 'catalog.sqlite'
        shutil.copyfile(seed, path)
        require(len(changes) == len(z.namelist()) == len(set(z.namelist())))
        with sqlite3.connect(path) as db:
            db.execute('PRAGMA trusted_schema=off')
            for key, stamp in sorted(changes.items()):
                require(z.getinfo(key + '.json').file_size < 8_000_000)
                item = json.loads(z.read(key + '.json'))
                require(item['id'] == key and valid_date(item['modified']) >= valid_date(stamp))
                if item.get('withdrawn'):
                    continue
                for part in item.get('affected', []):
                    if part.get('package', {}).get('ecosystem') == 'Packagist':
                        insert(db, record(item, part, 'Packagist'))
            db.execute('INSERT INTO manifests VALUES (?,?)', ('Packagist', compact(changes)))
            # Use the oldest checked time from the original snapshot as a conservative floor.
            db.execute("INSERT INTO feed_state SELECT 'Packagist','',?,stamp FROM meta",
                       (max(changes.values(),key=timestamp),))
            db.execute('UPDATE meta SET count=(SELECT count(*) FROM records)')
            db.commit()
            require(db.execute('PRAGMA quick_check').fetchall() == [('ok',)])
            print(list(db.execute('select eco,count(*) from records group by eco')))
        db.close()
        raw = path.read_bytes()
        (data/'catalog.sqlite.gz').write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
        (data/'SHA256SUMS').write_text(hashlib.sha256(raw).hexdigest()+'  catalog.sqlite\n')
if __name__ == '__main__':
    main(*map(Path,sys.argv[1:]))
