"""Security headers checker: grades the protective HTTP headers of a website.

Usage: python security_headers_checker.py https://example.com
Only check sites that you own or have permission to test.
"""
import sys
from urllib.request import Request, urlopen

HEADERS = {
    "strict-transport-security": (25, "forces browsers to use HTTPS"),
    "content-security-policy": (30, "limits where scripts can load from"),
    "x-content-type-options": (15, "stops browsers from guessing file types"),
    "x-frame-options": (15, "stops other sites from framing the page"),
    "referrer-policy": (15, "limits what is shared with other sites"),
}


def grade(headers):
    """headers: a dict of response headers. Return (score, letter, missing names)."""
    present = {k.lower(): v for k, v in headers.items()}
    # A frame-ancestors rule in the CSP does the same job as X-Frame-Options.
    if "frame-ancestors" in present.get("content-security-policy", ""):
        present.setdefault("x-frame-options", "covered by CSP")
    missing = [h for h in HEADERS if h not in present]
    score = 100 - sum(HEADERS[h][0] for h in missing)
    letter = next(l for floor, l in [(90, "A"), (75, "B"), (55, "C"), (30, "D"), (0, "F")] if score >= floor)
    return score, letter, missing


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].startswith("https://"):
        sys.exit(__doc__)
    request = Request(sys.argv[1], headers={"User-Agent": "security-headers-checker"})
    with urlopen(request, timeout=10) as response:
        score, letter, missing = grade(dict(response.headers))
    print(f"Grade {letter} ({score}/100)")
    for h in missing:
        print(f"  missing {h}: {HEADERS[h][1]}")
