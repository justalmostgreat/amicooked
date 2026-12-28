"""Test the exact recording launchers. The optional live recording launcher explicitly uses offline mode."""

import argparse
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import termios
import time
from pathlib import Path

CLEAR = b"\033[2J\033[H"
RETURN = b"Press Return to finish."
ANSI = re.compile(rb"\033\[[\d;]*[mHJ]")
ROWS, COLS = 28, 90


def verify_screen(payload, live, after):
    plain = ANSI.sub(b"", payload).decode("utf-8").replace("\r", "")
    assert plain.count("Am I Affected?") == 1
    assert ("Offline by request" if live else "OFFLINE") in plain and "\033" not in plain
    for field in [
        "/Users/",
        "/var/",
        "/opt/",
        "/Applications/",
        " PID ",
        str(Path.home()),
        "127.0.0.1",
        "site-packages/",
    ]:
        assert field not in plain, "Private detail in view"
    assert len(plain.splitlines()) <= ROWS - 1, "Screen too tall for recording"
    assert max(map(len, plain.splitlines())) < COLS, "Line wraps in recording"
    if live:
        assert "MAC SCAN" in plain and "SAMPLE" not in plain and "No software changed." in plain
        assert "Matched processes" in plain
    else:
        assert "SAMPLE MAC" in plain and "Playwright MCP" in plain
        assert "CVE-2026-111497" in plain and "Sample only" in plain
        if after:
            assert "FIXED IN SAMPLE" in plain and "Brotli 1.2.1" in plain
            assert "FIX FIRST" not in plain and "CRITICAL" not in plain
        else:
            assert "FIX FIRST" in plain and "Brotli 1.2.0" in plain and "FIXED IN SAMPLE" not in plain
    print(
        "Live" if live else ("Recheck" if after else "Finding"),
        len(plain.splitlines()),
        "lines,",
        max(map(len, plain.splitlines())),
        "columns",
    )


def run(path, live):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    proc = subprocess.Popen(
        [str(path.resolve())],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        cwd=path.resolve().parent.parent,
        env={**os.environ, "TERM": "xterm-256color"},
    )
    os.close(slave)
    try:
        prompts = [RETURN] if live else [b"Press Return to see the simulated fix.", RETURN]
        for i, prompt in enumerate(prompts):
            chunk = bytearray()
            end = time.monotonic() + 30
            while prompt not in chunk:
                assert select.select([master], [], [], max(0, end - time.monotonic()))[0], "No pause"
                data = os.read(master, 65536)
                assert data, "Launcher stopped early"
                chunk.extend(data)
                assert len(chunk) < 65536
            assert proc.poll() is None and chunk.count(CLEAR) == 1
            verify_screen(chunk.split(CLEAR)[1], live, i == 1)
            os.write(master, b"\n")
        assert proc.wait(timeout=10) == 0
    finally:
        os.close(master)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("--live", action="store_true", help="Also read Mac metadata in this account.")
    args = parser.parse_args()
    run(args.folder / "amiaffected-mac-sample.command", False)
    if args.live:
        run(args.folder / "amiaffected-mac-live.command", True)
