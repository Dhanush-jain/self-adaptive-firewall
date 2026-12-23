import argparse
import os
from urllib.error import HTTPError
from cti.abuseipdb import fetch_reputation, public_ipv4

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", help="Authorized public IPv4 address to check")
    args = parser.parse_args()
    ip = public_ipv4(args.ip)
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not ip:
        parser.error("Public IPv4 address required")
    if not key:
        parser.error("Set ABUSEIPDB_API_KEY in the current terminal")
    try:
        result = fetch_reputation(ip, key)
    except HTTPError as exc:
        parser.exit(1, f"AbuseIPDB returned HTTP {exc.code}; check key, quota, and plan.\n")
    except Exception:
        parser.exit(1, "Lookup failed: check HTTPS connectivity and provider response.\n")
    print(f"IP: {ip}\nAbuse confidence: {result['score']}/100\nReports (30d): {result['reports']}")
    print("Reputation only; no firewall rules were changed.")

if __name__ == "__main__":
    main()
