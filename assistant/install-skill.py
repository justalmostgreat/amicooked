#!/usr/bin/env python3
"""Install the four reviewed skill files. No scanner, client or network calls."""
import argparse
import os
import sys
from pathlib import Path

FILES = ('SKILL.md', 'agents/openai.yaml', 'references/connect.md', 'references/example.md')
ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'skills' / 'amiaffected-mac'


def inspect(path):
    if path.is_symlink():
        raise ValueError('Refusing a symbolic link at the destination.')
    if not path.exists():
        # Check both selected locations before creating even the first skill.
        # A missing destination may have a file or read-only directory above it.
        parent = path.parent
        while not parent.exists() and not parent.is_symlink():
            if parent == parent.parent:
                raise ValueError('The skills folder cannot be reached.')
            parent = parent.parent
        if not parent.is_dir() or not os.access(parent, os.W_OK | os.X_OK):
            raise ValueError('The skills folder is blocked or read-only. '
                             'Choose the other assistant alone or review the folder first.')
        return 'available'
    if not path.is_dir():
        raise ValueError('A file already uses the skill name.')
    found = set()
    for item in path.rglob('*'):
        if item.is_symlink():
            raise ValueError('A skill file is a symbolic link.')
        if not item.is_dir():
            found.add(item.relative_to(path).as_posix())
    if found != set(FILES) or any((path / name).read_bytes() != (SOURCE / name).read_bytes() for name in FILES):
        raise ValueError('An existing skill differs. Keep it and compare the two copies first.')
    return 'already current'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('client', choices=['codex', 'claude', 'both'])
    parser.add_argument('--check', action='store_true', help='Inspect only, without writing files.')
    args = parser.parse_args()
    home = Path.home()
    claude = Path(os.environ.get('CLAUDE_CONFIG_DIR') or str(home / '.claude')).expanduser()
    paths = {'codex': home / '.agents' / 'skills' / 'amiaffected-mac',
             'claude': claude / 'skills' / 'amiaffected-mac'}
    selected = ['codex', 'claude'] if args.client == 'both' else [args.client]
    if SOURCE.is_symlink() or any((SOURCE / name).is_symlink() or not (SOURCE / name).is_file()
                                  or SOURCE not in (SOURCE / name).resolve().parents for name in FILES):
        raise ValueError('The skill package is incomplete or has a link. Use a fresh copy.')
    if any(not paths[name].is_absolute() for name in selected):
        raise ValueError('Use an absolute path for your chosen configuration directory.')
    resolved = [paths[k].resolve() for k in selected]
    if len(set(resolved)) != len(selected):
        raise ValueError('The selected clients share a folder. Choose one client.')
    if any(a in b.parents for a in resolved for b in resolved):
        raise ValueError('The skill folders overlap. Choose separate locations.')
    labels = {'codex': '~/.agents/skills/amiaffected-mac',
              'claude': ('$CLAUDE_CONFIG_DIR' if os.environ.get('CLAUDE_CONFIG_DIR')
                         else '~/.claude') + '/skills/amiaffected-mac'}
    states = {}
    for k in selected:
        try:
            states[k] = inspect(paths[k])
        except (ValueError, OSError) as exc:
            raise ValueError(f'{k} ({labels[k]}) — {exc}') from exc
    os.umask(0o077)
    for k in selected:
        path = paths[k]
        if states[k] == 'available' and not args.check:
            path.mkdir(parents=True, mode=0o700, exist_ok=False)
            for base in ('agents', 'references'):
                (path / base).mkdir(mode=0o700)
            for relative in FILES[1:] + FILES[:1]:
                with (path / relative).open('xb') as dst:
                    dst.write((SOURCE / relative).read_bytes())
            if inspect(path) != 'already current':
                raise OSError('Copy verification failed.')
            states[k] = 'installed and verified'
        print(k, '—', states[k], '—', labels[k])
    print('Assistant availability was not tested. You can read the example in README.md.')
    if not args.check:
        print('If you have the assistant, open a fresh chat. Scanner connections are unchanged. No scan ran.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as exc:
        print('Stopped.', exc, file=sys.stderr)
        sys.exit(1)
