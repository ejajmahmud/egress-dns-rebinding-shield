"""Egress DNS Rebinding Shield: SSRF CIDR, metadata, and DNS rebinding auditor."""
from .core import (
    BLOCKED_CIDR_GROUPS,
    CLOUD_METADATA_HOSTS,
    DnsAnswer,
    DnsPinCache,
    EgressFinding,
    EgressPolicy,
    EgressSecurityError,
    EgressShield,
    EgressVerdict,
    Severity,
    parse_obfuscated_ip,
)

__version__ = "0.1.0"
__all__ = [
    "BLOCKED_CIDR_GROUPS",
    "CLOUD_METADATA_HOSTS",
    "DnsAnswer",
    "DnsPinCache",
    "EgressFinding",
    "EgressPolicy",
    "EgressSecurityError",
    "EgressShield",
    "EgressVerdict",
    "Severity",
    "parse_obfuscated_ip",
]
