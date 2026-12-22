"""Builds (once) and runs the Go analyzer in virlysentry/gosentry."""
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

from virlysentry.utils import logger

SOURCE_DIR = Path(__file__).resolve().parent.parent / "gosentry"


def _binary() -> Optional[str]:
    override = os.environ.get("VIRLYSENTRY_GO_BIN")
    if override:
        return override
    go = shutil.which("go")
    if not go:
        return None
    digest = hashlib.sha256()
    for src in sorted(SOURCE_DIR.glob("*.go")) + [SOURCE_DIR / "go.mod"]:
        digest.update(src.read_bytes())
    suffix = ".exe" if os.name == "nt" else ""
    cache = Path.home() / ".cache" / "virlysentry"
    target = cache / f"gosentry-{digest.hexdigest()[:12]}{suffix}"
    if not target.exists():
        cache.mkdir(parents=True, exist_ok=True)
        subprocess.run([go, "build", "-o", str(target), "."], cwd=SOURCE_DIR,
                       check=True, capture_output=True, timeout=180)
    return str(target)


def analyze_go(paths: List[str]) -> Optional[dict]:
    """Return {"findings": [...], "failed": [...]}, or None if Go analysis is unavailable."""
    try:
        binary = _binary()
        if not binary:
            logger.warn("Go toolchain not found: .go files use regex rules only (less accurate)")
            return None
        proc = subprocess.run([binary], input="\n".join(paths), capture_output=True,
                              text=True, encoding="utf-8", check=True, timeout=600)
        return json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warn(f"Go analyzer failed, falling back to regex rules: {exc}")
        return None
