"""Storage bucket auditor: scores cloud buckets against a security baseline.

Input is a JSON list of buckets, for example:
[{"name": "reports", "public": false, "encrypted": true,
  "versioning": true, "logging": false, "data": "confidential"}]

Usage: python storage_bucket_auditor.py buckets.json
"""
import json
import sys

# check name, points lost, test for a problem, advice
CHECKS = [
    ("public access", 50, lambda b: b.get("public", True), "block public access"),
    ("encryption", 25, lambda b: not b.get("encrypted"), "turn on encryption at rest"),
    ("versioning", 15, lambda b: not b.get("versioning"), "turn on versioning to recover from deletion"),
    ("logging", 10, lambda b: not b.get("logging"), "turn on access logging"),
]


def audit(bucket):
    """Return (score out of 100, list of advice). Unknown settings count as unsafe."""
    problems = [(points, advice) for _, points, bad, advice in CHECKS if bad(bucket)]
    score = 100 - sum(points for points, _ in problems)
    if bucket.get("public", True) and bucket.get("data") == "confidential":
        return 0, ["URGENT: confidential data is public"] + [a for _, a in problems]
    return score, [a for _, a in problems]


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        buckets = json.load(f)
    for score, name, advice in sorted((audit(b)[0], b["name"], audit(b)[1]) for b in buckets):
        print(f"{score:>3}/100  {name}")
        for item in advice:
            print(f"         - {item}")
