"""CLI for Egress DNS Rebinding Shield."""
import argparse
import json
from typing import List, Optional
from .core import DnsAnswer, EgressPolicy, EgressShield


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit outbound agent URLs and DNS chains for SSRF/rebinding")
    parser.add_argument("--target", default="https://api.github.com/repos", help="Outbound URL or hostname")
    parser.add_argument("--ips", nargs="*", default=["140.82.121.6"], help="Resolved IPv4/IPv6 addresses")
    parser.add_argument("--ttl", type=int, default=300, help="Observed DNS TTL in seconds")
    parser.add_argument("--min-ttl", type=int, default=60, help="Minimum DNS TTL pin in seconds")
    parser.add_argument("--reject-low-ttl", action="store_true", help="Block answers with TTL < min-ttl")
    args = parser.parse_args(argv)

    shield = EgressShield(EgressPolicy(min_ttl_s=args.min_ttl, reject_low_ttl=args.reject_low_ttl))
    ans = DnsAnswer(hostname=args.target, ips=list(args.ips), ttl_s=args.ttl)
    verdict = shield.audit_resolution(args.target, ans)
    print(json.dumps(verdict.to_dict(), indent=2))
    return 0 if verdict.allowed else 1


if __name__ == "__main__":
    raise SystemExit(main())
