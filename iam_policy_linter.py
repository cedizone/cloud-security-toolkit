"""IAM policy linter: finds risky statements in AWS-style JSON policies.

Usage: python iam_policy_linter.py policy.json
"""
import json
import sys

SENSITIVE = ("iam:", "kms:", "sts:", "organizations:")


def as_list(value):
    return value if isinstance(value, list) else [value]


def lint(policy):
    """Return a list of (severity, statement id, message)."""
    findings = []
    for i, st in enumerate(as_list(policy.get("Statement", []))):
        if st.get("Effect") != "Allow":
            continue
        sid = st.get("Sid", f"statement {i + 1}")
        actions = [a.lower() for a in as_list(st.get("Action", []))]
        resources = as_list(st.get("Resource", []))
        if "*" in actions and "*" in resources:
            findings.append(("CRITICAL", sid, "allows every action on every resource"))
        elif "*" in actions:
            findings.append(("HIGH", sid, "allows every action"))
        for a in actions:
            if a != "*" and a.endswith(":*"):
                findings.append(("MEDIUM", sid, f"allows the whole service: {a}"))
            if a.startswith(SENSITIVE) and "*" in resources:
                findings.append(("HIGH", sid, f"sensitive action on every resource: {a}"))
        if "NotAction" in st:
            findings.append(("HIGH", sid, "NotAction with Allow grants everything not listed"))
        principal = st.get("Principal")
        if principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS", []))):
            if not st.get("Condition"):
                findings.append(("CRITICAL", sid, "open to anyone, with no condition"))
    return findings


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1]) as f:
        results = lint(json.load(f))
    for severity, sid, message in results:
        print(f"{severity:<9}{sid}: {message}")
    print(f"{len(results)} finding(s)")
    sys.exit(1 if results else 0)
