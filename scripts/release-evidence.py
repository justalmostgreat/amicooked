"""Build a small, repeatable release index from public Packagist p2 metadata.
Run only at packaging time. Never look up a package from a user's project.
Usage: python3 scripts/release-evidence.py public-guzzle-p2.json
"""
import json,re,sys
from pathlib import Path
source=Path(sys.argv[1])
items=json.loads(source.read_bytes())['packages']
if set(items)!={'guzzlehttp/guzzle'}:
    raise ValueError('Expect the public Guzzle release history')
def stable(tags):
    versions={tuple(map(int,v.split('.'))):v for r in tags if re.fullmatch(r'\d+\.\d+\.\d+',v:=r['version'].removeprefix('v'))}
    return [versions[key] for key in sorted(versions)]
releases={key:stable(tags) for key,tags in items.items()}
if any(len(versions)<30 for versions in releases.values()):
    raise ValueError('Incomplete release history')
path=Path(__file__).resolve().parents[1]/'data/packagist-releases.json'
path.write_text(json.dumps(releases,sort_keys=True,indent=2)+'\n',encoding='utf-8')
