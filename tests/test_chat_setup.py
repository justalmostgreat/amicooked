"""Exercise late permission and destination failures without installing anything."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TestSetup(unittest.TestCase):
    def test_late_failure_keeps_demo_and_skips_registration(self):
        for client in ('codex', 'claude'):
            with self.subTest(client=client), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                user = root / 'test home'
                user.mkdir()
                commands = root / 'bin'
                commands.mkdir()
                shutil.copy2(ROOT / 'setup-assistant.sh', root)
                shutil.copytree(ROOT / 'assistant', root / 'assistant')

                def script(file, body):
                    file.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
                    file.chmod(0o700)

                for name in ('cargo', 'rustc'):
                    script(commands / name, 'test "$1" = --version')
                script(commands / client, 'touch "$HOME/connection-attempted"')
                # Simulate a destination becoming unavailable after the preview.
                block = '.agents' if client == 'codex' else '.claude'
                script(root / 'install.sh', 'printf keep > "$HOME/' + block + '"')
                script(commands / 'amiaffected-mac', '''
case "$*" in
  --version) echo 'test build' ;;
  'demo --walkthrough') echo 'sample completed' ;;
  *) touch "$HOME/unexpected-action"; exit 9 ;;
esac''')
                env = dict(HOME=str(user), PATH=str(commands) + ':/usr/bin:/bin',
                           AMIAFFECTED_MAC_PREFIX=str(root), LANG='en_US.UTF-8')
                proc = subprocess.run(['./setup-assistant.sh', client, '--connect'],
                                      cwd=root, env=env, capture_output=True, text=True,
                                      stdin=subprocess.DEVNULL, timeout=20)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertIn('sample completed', proc.stdout)
                self.assertIn('No new connection was attempted', proc.stderr)
                self.assertEqual((user / block).read_text(), 'keep')
                self.assertFalse((user / 'connection-attempted').exists())
                self.assertFalse((user / 'unexpected-action').exists())


if __name__ == '__main__':
    unittest.main()
