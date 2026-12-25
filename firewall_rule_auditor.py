"""Firewall rule auditor: finds inbound rules that expose services to the internet.

Input is CSV with the columns: name, direction, protocol, from_port, to_port, source
Usage: python firewall_rule_auditor.py rules.csv
"""
import csv
import ipaddress
import sys

RISKY = {22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 3306: "MySQL",
         3389: "Remote Desktop", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
EXPECTED_PUBLIC = {80, 443}


def audit_rule(rule):
    """Return (severity, message) or None when the rule is fine."""
    if rule["direction"].lower() != "inbound":
        return None
    network = ipaddress.ip_network(rule["source"], strict=False)
    low, high = int(rule["from_port"]), int(rule["to_port"])
    exposed = [name for port, name in RISKY.items() if low <= port <= high]
    if network.prefixlen == 0:
        if low == 0 and high == 65535:
            return "CRITICAL", "every port is open to the internet"
        if exposed:
            return "CRITICAL", f"{', '.join(exposed)} open to the internet"
        if not all(p in EXPECTED_PUBLIC for p in {low, high}) or high - low > 1 and low != high:
            return "MEDIUM", f"ports {low}-{high} open to the internet"
        return None
    if exposed and not network.is_private and network.num_addresses > 256:
        return "HIGH", f"{', '.join(exposed)} open to {network.num_addresses:,} public addresses"
    return None


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    problems = 0
    with open(sys.argv[1], newline="") as f:
        for rule in csv.DictReader(f):
            result = audit_rule(rule)
            if result:
                problems += 1
                print(f"{result[0]:<9}{rule['name']}: {result[1]}")
    print(f"{problems} risky rule(s)")
    sys.exit(1 if problems else 0)
