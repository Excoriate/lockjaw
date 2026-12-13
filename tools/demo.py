"""Record the Harbor tour with a real terminal and the local binary."""
import json
import os
from pathlib import Path
import pty
import select
import shutil
import subprocess
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
HEIGHT, WIDTH = 30, 108


def drain(fd, timeout):
    data = bytearray()
    until = time.monotonic() + timeout
    while select.select([fd], [], [], max(0, until - time.monotonic()))[0]:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        data.extend(chunk)
    return data.decode()


def record(work):
    shutil.copytree(ROOT / "examples/harbor", work / "harbor")
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (HEIGHT, WIDTH))
    frames = [{"version": 2, "width": WIDTH, "height": HEIGHT, "env": {"TERM": "xterm-256color"}}]
    try:
        with subprocess.Popen(
            [ROOT / "bin/lockjaw", "scan", "harbor"], cwd=work,
            stdin=slave, stdout=slave, stderr=slave,
            env={"HOME": str(work), "TERM": "xterm-256color", "COLORTERM": "truecolor", "PATH": "/nonexistent"},
        ) as process:
            try:
                first = ""
                for _ in range(32):
                    first += drain(master, 0.25)
                    if "Coverage complete" in first and "Findings" in first:
                        break
                else:
                    raise RuntimeError("The findings view did not open")
                frames.append([0, "o", first])
                for at, key in [
                    (2.5, "\r"), (5.5, "\x1b"), (6, "]"), (6.4, "]"),
                    (7.5, "/"), (8, "LJ-PROV-006"), (9, "\r"),
                    (11, "c"), (13, "c"), (14, "e"),
                    (15, "review.html"), (16, "\r"),
                ]:
                    os.write(master, key.encode())
                    frames.append([at, "o", drain(master, 0.4)])
                os.write(master, b"q")
                if process.wait(timeout=5) != 1 or not (work / "review.html").is_file():
                    raise RuntimeError("Expected Harbor's HIGH gate and a completed export")
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        os.close(slave)
    recording = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in frames)
    # Hide the temporary name without shifting the terminal's cursor positions.
    scratch = str(work.resolve())
    display = "/workspaces/terraform-demo" if scratch.startswith("/private/") else "/workspaces/devops"
    if len(display) != len(scratch):
        raise RuntimeError("The demo needs a fixed-width display path")
    recording = recording.replace(scratch, display)
    if any(path in recording for path in ("/Users/", "/home/", "/tmp/", str(ROOT))):
        raise RuntimeError("A local path entered the recording")
    return recording


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="demo-") as directory:
        cast = ROOT / "bin/harbor.cast"
        cast.write_text(record(Path(directory)), encoding="utf-8")
        output = ROOT / "docs/assets/harbor.gif"
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["agg", "--font-size", "16", "--line-height", "1.35",
                        "--last-frame-duration", "2", "--theme", "github-dark",
                        "--text-font-family", "Menlo", cast, output], check=True)
