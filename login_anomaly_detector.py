"""Login anomaly detector: spots password guessing and impossible travel.

Input is CSV with the columns: time (ISO 8601), user, success (true/false), lat, lon
Usage: python login_anomaly_detector.py logins.csv
"""
import csv
import sys
from collections import defaultdict
from datetime import datetime, timedelta
from math import asin, cos, radians, sin, sqrt

MAX_FAILURES = 5
WINDOW = timedelta(minutes=10)
MAX_SPEED_KMH = 900  # about the speed of a passenger jet
MIN_DISTANCE_KM = 100  # ignore small errors in IP location


def distance_km(a, b):
    """Great-circle distance between two (lat, lon) points."""
    lat1, lon1, lat2, lon2 = map(radians, (*a, *b))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(h))


def detect(events):
    """events: dicts with time (datetime), user, success (bool), place (lat, lon)."""
    alerts = []
    failures = defaultdict(list)
    last_ok = {}
    for e in sorted(events, key=lambda e: e["time"]):
        user = e["user"]
        if not e["success"]:
            recent = [t for t in failures[user] if e["time"] - t <= WINDOW] + [e["time"]]
            failures[user] = recent
            if len(recent) == MAX_FAILURES:
                alerts.append((e["time"], user, f"{MAX_FAILURES} failed logins in 10 minutes"))
            continue
        if len([t for t in failures[user] if e["time"] - t <= WINDOW]) >= MAX_FAILURES:
            alerts.append((e["time"], user, "login succeeded right after repeated failures"))
        failures[user] = []
        if user in last_ok:
            before = last_ok[user]
            km = distance_km(before["place"], e["place"])
            hours = max((e["time"] - before["time"]).total_seconds() / 3600, 1 / 60)
            if km > MIN_DISTANCE_KM and km / hours > MAX_SPEED_KMH:
                alerts.append((e["time"], user, f"impossible travel: {km:,.0f} km in {hours:.1f} h"))
        last_ok[user] = e
    return alerts


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    with open(sys.argv[1], newline="") as f:
        rows = [{"time": datetime.fromisoformat(r["time"]), "user": r["user"],
                 "success": r["success"].lower() == "true",
                 "place": (float(r["lat"]), float(r["lon"]))} for r in csv.DictReader(f)]
    for when, user, message in detect(rows):
        print(f"{when:%Y-%m-%d %H:%M}  {user}: {message}")
