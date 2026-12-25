"""Secret scanner: looks for passwords and keys left in source files.

Usage: python secret_scanner.py FOLDER
Matches are masked in the output, so a report is safe to share.
"""
import math
import re
import sys
from collections import Counter
from pathlib import Path

PATTERNS = {
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
}
ASSIGNMENT = re.compile(
    r"""(?i)(password|passwd|secret|token|api_?key)["']?\s*[:=]\s*["']([^"'\s]{8,})["']""")
PLACEHOLDER = re.compile(r"(?i)example|changeme|your[_-]|<.*>|\$\{|xxxx")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}


def entropy(text):
    """Shannon entropy in bits per character. Random keys score high."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def mask(text):
    return text[:4] + "*" * 6


def scan_text(text):
    """Return a list of (line number, kind, masked match)."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in PATTERNS.items():
            for m in pattern.finditer(line):
                found.append((number, kind, mask(m.group())))
        for m in ASSIGNMENT.finditer(line):
            value = m.group(2)
            if not PLACEHOLDER.search(value) and entropy(value) > 2.5:
                found.append((number, f"hard-coded {m.group(1).lower()}", mask(value)))
    return found


def scan_folder(folder):
    for path in sorted(Path(folder).rglob("*")):
        if not path.is_file() or SKIP_DIRS & set(path.parts) or path.stat().st_size > 1_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, PermissionError):
            continue
        for number, kind, match in scan_text(text):
            yield path, number, kind, match


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    total = 0
    for path, number, kind, match in scan_folder(sys.argv[1]):
        total += 1
        print(f"{path}:{number}  {kind}  {match}")
    print(f"{total} possible secret(s)")
    sys.exit(1 if total else 0)
