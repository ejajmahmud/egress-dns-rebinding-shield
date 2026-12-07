"""Core SSRF, private-CIDR, cloud metadata, and DNS rebinding defense engine."""
import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import urlparse


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class EgressSecurityError(PermissionError):
    """Raised in strict mode when outbound egress target violates policy."""


BLOCKED_CIDR_GROUPS: Dict[str, Tuple[IPNetwork, ...]] = {
    "LOOPBACK": (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
    ),
    "RFC1918_PRIVATE": (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ),
    "IPV6_ULA": (
        ipaddress.ip_network("fc00::/7"),
    ),
    "LINK_LOCAL_AND_METADATA": (
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fd00:ec2::254/128"),
    ),
    "CGNAT_SHARED": (
        ipaddress.ip_network("100.64.0.0/10"),
    ),
    "UNSPECIFIED_AND_THIS_HOST": (
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("::/128"),
    ),
    "MULTICAST_AND_BENCHMARK": (
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("240.0.0.0/4"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("ff00::/8"),
    ),
}

CLOUD_METADATA_HOSTS: Tuple[str, ...] = (
    "169.254.169.254",
    "169.254.170.2",
    "169.254.169.253",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "100.100.100.200",
)

INTERNAL_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".cluster.local",
    ".svc",
)


def parse_obfuscated_ip(host: str) -> Optional[IPAddress]:
    """Parse standard, integer, hex, or octal IPv4 forms and IPv6/IPv4-mapped literals."""
    cleaned = host.strip().strip("[]").rstrip(".")
    if not cleaned:
        return None
    # Strip IPv6 zone index if present (e.g., fe80::1%eth0)
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass

    # Pure integer IPv4 (e.g., 2130706433 == 127.0.0.1) or hex (0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)", cleaned):
        try:
            val = int(cleaned, 0)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        except ValueError:
            return None

    # Dotted-quad with hex/octal octets (e.g. 0177.0.0.1 or 0x7f.0.0.1)
    parts = cleaned.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(?:0x[0-9a-fA-F]+|0[0-7]*|[1-9]\d*)", p) for p in parts):
        octets: List[int] = []
        for p in parts:
            base = 16 if p.lower().startswith("0x") else (8 if p.startswith("0") and len(p) > 1 else 10)
            v = int(p, base)
            if not (0 <= v <= 255):
                return None
            octets.append(v)
        return ipaddress.IPv4Address(bytes(octets))

    return None


def _unwrap_ip(ip_obj: IPAddress) -> List[IPAddress]:
    """Return both the original IP and any IPv4-mapped/6to4/Teredo embedded IPv4."""
    out: List[IPAddress] = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            out.append(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None:
            out.append(ip_obj.sixtofour)
        if ip_obj.teredo is not None:
            out.extend(ip_obj.teredo)
    return out


def classify_ip(ip_obj: IPAddress) -> Optional[str]:
    """Return blocked CIDR group name if ip_obj (or its embedded IPv4) is restricted."""
    for candidate in _unwrap_ip(ip_obj):
        for group, nets in BLOCKED_CIDR_GROUPS.items():
            for net in nets:
                if candidate.version == net.version and candidate in net:
                    return group
    return None


@dataclass(frozen=True)
class DnsAnswer:
    hostname: str
    ips: List[str]
    ttl_s: int = 300
    cnames: List[str] = field(default_factory=list)
    observed_at_s: float = 0.0


@dataclass(frozen=True)
class EgressPolicy:
    allowed_schemes: Tuple[str, ...] = ("https", "http")
    min_ttl_s: int = 60
    reject_low_ttl: bool = False
    allow_domain_allowlist: Tuple[str, ...] = ()
    allow_private_cidrs: Tuple[str, ...] = ()
    block_userinfo_urls: bool = True
    require_non_empty_dns: bool = True


@dataclass(frozen=True)
class EgressFinding:
    code: str
    severity: Severity
    target: str
    message: str


@dataclass
class EgressVerdict:
    target: str
    hostname: str
    allowed: bool
    pinned_ips: List[str]
    effective_ttl_s: int
    rebinding_detected: bool
    findings: List[EgressFinding]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "hostname": self.hostname,
            "allowed": self.allowed,
            "pinnedIps": self.pinned_ips,
            "effectiveTtlS": self.effective_ttl_s,
            "rebindingDetected": self.rebinding_detected,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity.value,
                    "target": f.target,
                    "message": f.message,
                }
                for f in self.findings
            ],
        }


@dataclass
class _PinRecord:
    ips: Tuple[str, ...]
    pinned_until_s: float
    had_public_ip: bool


class DnsPinCache:
    """In-memory DNS pin cache enforcing minimum TTLs and detecting IP-flip rebinding."""

    def __init__(self) -> None:
        self._records: Dict[str, _PinRecord] = {}

    def get(self, hostname: str) -> Optional[_PinRecord]:
        return self._records.get(hostname.lower())

    def record(self, hostname: str, ips: Sequence[str], pin_until_s: float, has_public: bool) -> None:
        self._records[hostname.lower()] = _PinRecord(
            ips=tuple(ips),
            pinned_until_s=pin_until_s,
            had_public_ip=has_public,
        )


class EgressShield:
    """Audits outbound URLs/hosts and DNS resolution chains against SSRF & DNS rebinding."""

    def __init__(
        self,
        policy: Optional[EgressPolicy] = None,
        pin_cache: Optional[DnsPinCache] = None,
    ) -> None:
        self.policy = policy or EgressPolicy()
        self.pin_cache = pin_cache or DnsPinCache()
        self._explicit_allow_nets: Tuple[IPNetwork, ...] = tuple(
            ipaddress.ip_network(c, strict=False) for c in self.policy.allow_private_cidrs
        )

    def _is_explicitly_allowed_ip(self, ip_obj: IPAddress) -> bool:
        return any(ip_obj.version == n.version and ip_obj in n for n in self._explicit_allow_nets)

    def _extract_host(self, target: str, findings: List[EgressFinding]) -> str:
        raw = target.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            if parsed.scheme.lower() not in self.policy.allowed_schemes:
                findings.append(EgressFinding(
                    code="DISALLOWED_SCHEME",
                    severity=Severity.ERROR,
                    target=parsed.scheme,
                    message=f"URL scheme {parsed.scheme!r} is not in {self.policy.allowed_schemes}",
                ))
            if self.policy.block_userinfo_urls and (parsed.username is not None or parsed.password is not None):
                findings.append(EgressFinding(
                    code="URL_USERINFO_SMUGGLING",
                    severity=Severity.ERROR,
                    target=raw,
                    message="Credentials/userinfo (@) in URL often indicates SSRF host-confusion smuggling",
                ))
            host = parsed.hostname or ""
        else:
            host = raw.split("/", 1)[0]
            if ":" in host and not host.startswith("["):
                host = host.rsplit(":", 1)[0]
            host = host.strip("[]")

        norm = host.rstrip(".").lower()
        try:
            norm = norm.encode("idna").decode("ascii").lower()
        except UnicodeError:
            findings.append(EgressFinding(
                code="INVALID_IDNA_HOST",
                severity=Severity.ERROR,
                target=host,
                message=f"Malformed IDNA hostname {host!r}",
            ))
        if not norm:
            findings.append(EgressFinding(
                code="EMPTY_HOSTNAME",
                severity=Severity.ERROR,
                target=target,
                message="Could not extract a valid hostname from target",
            ))
        return norm

    def _check_hostname_and_cnames(
        self, host: str, cnames: Sequence[str], findings: List[EgressFinding]
    ) -> None:
        if self.policy.allow_domain_allowlist:
            allowed = any(
                host == d.lower() or host.endswith("." + d.lower())
                for d in self.policy.allow_domain_allowlist
            )
            if not allowed:
                findings.append(EgressFinding(
                    code="DOMAIN_NOT_ALLOWLISTED",
                    severity=Severity.ERROR,
                    target=host,
                    message=f"Hostname {host!r} is outside configured egress allowlist",
                ))

        for name in [host] + [c.rstrip(".").lower() for c in cnames]:
            if name in CLOUD_METADATA_HOSTS:
                findings.append(EgressFinding(
                    code="CLOUD_METADATA_TARGET",
                    severity=Severity.ERROR,
                    target=name,
                    message=f"Target {name!r} is a known cloud instance metadata endpoint",
                ))
            if name == "localhost" or any(name.endswith(sfx) for sfx in INTERNAL_DOMAIN_SUFFIXES):
                findings.append(EgressFinding(
                    code="INTERNAL_HOSTNAME_OR_CNAME",
                    severity=Severity.ERROR,
                    target=name,
                    message=f"Host/CNAME {name!r} targets an internal or loopback DNS suffix",
                ))

    def audit_resolution(
        self,
        target: str,
        dns_answer: Optional[DnsAnswer] = None,
        strict: bool = False,
    ) -> EgressVerdict:
        """Audit a URL/host and its resolved DNS chain + TTL for SSRF or rebinding."""
        findings: List[EgressFinding] = []
        host = self._extract_host(target, findings)
        cnames = dns_answer.cnames if dns_answer else []
        self._check_hostname_and_cnames(host, cnames, findings)

        raw_ips: List[str] = []
        literal_ip = parse_obfuscated_ip(host) if host else None
        if literal_ip is not None:
            raw_ips.append(str(literal_ip))
        if dns_answer and dns_answer.ips:
            raw_ips.extend(dns_answer.ips)

        if self.policy.require_non_empty_dns and not raw_ips and host:
            findings.append(EgressFinding(
                code="UNRESOLVED_HOST",
                severity=Severity.ERROR,
                target=host,
                message=f"No resolved IP addresses provided for {host!r}",
            ))

        safe_ips: List[str] = []
        has_blocked_ip = False
        has_public_ip = False

        for ip_str in raw_ips:
            ip_obj = parse_obfuscated_ip(ip_str)
            if ip_obj is None:
                findings.append(EgressFinding(
                    code="INVALID_IP_ADDRESS",
                    severity=Severity.ERROR,
                    target=ip_str,
                    message=f"Malformed IP literal {ip_str!r} in resolution chain",
                ))
                continue

            if self._is_explicitly_allowed_ip(ip_obj):
                safe_ips.append(str(ip_obj))
                continue

            blocked_group = classify_ip(ip_obj)
            if blocked_group is not None:
                has_blocked_ip = True
                findings.append(EgressFinding(
                    code=f"BLOCKED_{blocked_group}",
                    severity=Severity.ERROR,
                    target=str(ip_obj),
                    message=f"Resolved IP {ip_obj} falls inside restricted {blocked_group} range",
                ))
            else:
                has_public_ip = True
                safe_ips.append(str(ip_obj))

        ttl_s = dns_answer.ttl_s if dns_answer else self.policy.min_ttl_s
        now_s = dns_answer.observed_at_s if dns_answer else 0.0
        effective_ttl = max(ttl_s, self.policy.min_ttl_s)

        if dns_answer is not None and ttl_s < self.policy.min_ttl_s:
            sev = Severity.ERROR if self.policy.reject_low_ttl else Severity.WARNING
            findings.append(EgressFinding(
                code="LOW_DNS_TTL_REBIND_RISK",
                severity=sev,
                target=host,
                message=(
                    f"DNS TTL {ttl_s}s is below minimum {self.policy.min_ttl_s}s; "
                    f"pinning effective TTL to {effective_ttl}s"
                ),
            ))

        rebinding_detected = False
        prev = self.pin_cache.get(host) if host else None
        if prev is not None:
            if prev.had_public_ip and has_blocked_ip:
                rebinding_detected = True
                findings.append(EgressFinding(
                    code="DNS_REBINDING_FLIP",
                    severity=Severity.ERROR,
                    target=host,
                    message=(
                        f"DNS rebinding detected for {host!r}: previously pinned public IP(s) "
                        f"{list(prev.ips)} flipped to restricted IP(s)"
                    ),
                ))
            elif (
                now_s < prev.pinned_until_s
                and tuple(safe_ips)
                and set(safe_ips) != set(prev.ips)
            ):
                rebinding_detected = True
                findings.append(EgressFinding(
                    code="DNS_PIN_MISMATCH_BEFORE_TTL",
                    severity=Severity.WARNING,
                    target=host,
                    message=(
                        f"Host {host!r} rotated IPs {list(prev.ips)} -> {safe_ips} "
                        "before pinned TTL elapsed; retaining original pin"
                    ),
                ))
                safe_ips = list(prev.ips)

        errors = [f for f in findings if f.severity == Severity.ERROR]
        allowed = len(errors) == 0

        if allowed and host and safe_ips and prev is None:
            self.pin_cache.record(host, safe_ips, now_s + effective_ttl, has_public=has_public_ip)

        verdict = EgressVerdict(
            target=target,
            hostname=host,
            allowed=allowed,
            pinned_ips=safe_ips if allowed else [],
            effective_ttl_s=effective_ttl,
            rebinding_detected=rebinding_detected,
            findings=findings,
        )
        if strict and not allowed:
            raise EgressSecurityError(errors[0].message)
        return verdict
