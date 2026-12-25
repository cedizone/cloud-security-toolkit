"""Risk register: scores risks and writes a ranked Markdown report.

Input is CSV with the columns: risk, likelihood (1-5), impact (1-5), control (0-100), owner
"control" is how effective the current safeguards are, in percent.
Usage: python risk_register.py risks.csv > report.md
"""
import csv
import sys

LEVELS = [(15, "Critical"), (10, "High"), (5, "Medium"), (0, "Low")]


def score(likelihood, impact, control):
    """Return (inherent score, residual score, level of the residual score)."""
    if not (1 <= likelihood <= 5 and 1 <= impact <= 5 and 0 <= control <= 100):
        raise ValueError("likelihood and impact must be 1-5, and control 0-100")
    inherent = likelihood * impact
    residual = round(inherent * (1 - control / 100), 1)
    return inherent, residual, next(name for floor, name in LEVELS if residual >= floor)


def report(rows):
    scored = []
    for r in rows:
        inherent, residual, level = score(int(r["likelihood"]), int(r["impact"]), int(r["control"]))
        scored.append((residual, inherent, level, r["risk"], r["owner"]))
    lines = ["# Risk report", "", "| Level | Risk | Before controls | After controls | Owner |",
             "|---|---|---|---|---|"]
    for residual, inherent, level, risk, owner in sorted(scored, reverse=True):
        lines.append(f"| {level} | {risk} | {inherent} | {residual} | {owner} |")
    return "\n".join(lines)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], newline="") as f:
        print(report(csv.DictReader(f)))
