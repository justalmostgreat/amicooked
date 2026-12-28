"""Release-only step. Package a verified, fully refreshed private advisory cache.
The source must come from a disposable profile and contain public feed tables only.
"""
import gzip,hashlib,sqlite3,sys,json,tempfile
from pathlib import Path

def require(value):
    if not value:
        raise ValueError('Only a fully refreshed public catalog can be bundled')

source=Path(sys.argv[1]).resolve()
data=Path(__file__).resolve().parent.parent/'data'
expected={'aliases','records','manifests','feed_state','news','known','meta'}
with tempfile.TemporaryDirectory() as d:
    final=Path(d)/'catalog.sqlite'
    db=sqlite3.connect(source.as_uri()+'?mode=ro&immutable=1',uri=True)
    db.execute('pragma trusted_schema=OFF')
    require({r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE type='table'")}==expected)
    require(not list(db.execute("SELECT name FROM sqlite_schema WHERE type NOT IN ('table','index')")))
    require(db.execute("pragma quick_check").fetchall()==[('ok',)])
    require(db.execute("SELECT count(*) FROM feed_state WHERE name IN ('CISA','Homebrew','PyPI','npm','Packagist','Composer') AND etag!='' AND checked=(SELECT MAX(checked) FROM feed_state)").fetchone()[0]==6)
    require(db.execute("SELECT count=(SELECT count(*) FROM records) FROM meta").fetchone()==(1,))
    db.execute('VACUUM INTO ?', (str(final),))
    db.close()
    # VACUUM can renumber implicit SQLite rowids. Compare every alias and news
    # reference with its source record before using the compact copy.
    rebuilt=sqlite3.connect(final)
    rebuilt.execute("ATTACH DATABASE ? AS orig",(str(source),))
    require(rebuilt.execute("SELECT count(*) FROM records r LEFT JOIN orig.records o ON r.rowid=o.rowid WHERE r.data IS NOT o.data").fetchone()==(0,))
    counts=dict(rebuilt.execute("SELECT eco,count(*) FROM records GROUP BY eco"))
    require(set(counts)=={'npm','Packagist','PyPI','Homebrew'})
    print(counts,list(rebuilt.execute("SELECT * FROM meta")))
    rebuilt.close()
    raw=final.read_bytes()
(data/'catalog.sqlite.gz').write_bytes(gzip.compress(raw,compresslevel=9,mtime=0))
(data/'SHA256SUMS').write_text(hashlib.sha256(raw).hexdigest()+'  catalog.sqlite\n')
