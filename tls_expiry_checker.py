"""TLS expiry checker: warns before website certificates run out.

Usage: python tls_expiry_checker.py example.com another.com
"""
import socket
import ssl
import sys
from datetime import datetime, timezone


def days_left(not_after, now=None):
    """not_after: text from a certificate, such as 'Jun  1 12:00:00 2027 GMT'."""
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)
    return (expires - (now or datetime.now(timezone.utc))).days


def status(days):
    if days < 0:
        return "EXPIRED"
    if days <= 7:
        return "URGENT"
    return "RENEW SOON" if days <= 30 else "OK"


def fetch_expiry(host, port=443):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert()["notAfter"]


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for host in sys.argv[1:]:
        try:
            days = days_left(fetch_expiry(host))
            print(f"{status(days):<11}{host}: {days} days left")
        except (OSError, ssl.SSLError) as error:
            print(f"{'ERROR':<11}{host}: {error}")
