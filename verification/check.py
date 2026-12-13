"""Run Lockjaw's formal checks and their controls from the checkout."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
JAR = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"


def verify(path):
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"TLC checksum mismatch at {path}. Expected SHA-256 {SHA256}.")


def checker():
    supplied = os.getenv("TLA2TOOLS_JAR")
    if supplied:
        path = Path(supplied).resolve()
    else:
        cache = Path(os.getenv("XDG_CACHE_HOME") or Path.home() / ".cache")
        path = cache.resolve() / "lockjaw-verification" / "tla2tools-1.7.4.jar"
        if not path.exists():
            print(f"Downloading TLC from {JAR}", flush=True)
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
                download = Path(tmp) / path.name
                with urllib.request.urlopen(JAR, timeout=60) as response:
                    download.write_bytes(response.read(8 * 1024 * 1024))
                verify(download)
                download.replace(path)
    verify(path)
    return path


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Install Python 3.11 or newer for tomllib.")
    try:
        os.environ["TLA2TOOLS_JAR"] = str(checker())
    except (OSError, urllib.error.URLError) as exc:
        raise SystemExit(f"TLC unavailable ({exc}). Set TLA2TOOLS_JAR to a local copy of {JAR}.")
    for step in ("gate", "controls"):
        result = subprocess.run([sys.executable, "verification/fv.py", step], cwd=ROOT)
        if result.returncode:
            raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
