"""Stack-agnostic outbound HTTP egress policy engine & anti-SSRF IP validation."""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import unquote, urlsplit


if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


NetworkPolicyMode = Literal["scoped", "offline", "open"]

DEFAULT_REGISTRY_DOMAINS: tuple[str, ...] = (
    "pypi.org",
    "files.pythonhosted.org",
    "*.pypi.org",
    "registry.npmjs.org",
    "*.npmjs.org",
    "registry.yarnpkg.com",
    "proxy.golang.org",
    "sum.golang.org",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "plugins.gradle.org",
    "rubygems.org",
    "index.crates.io",
    "static.crates.io",
    "repo.packagist.org",
    "packagist.org",
    "deb.debian.org",
    "security.debian.org",
    "http.kali.org",
    "kali.download",
)

DEFAULT_OOB_DOMAINS: tuple[str, ...] = (
    "*.oast.fun",
    "*.oast.live",
    "*.oast.pro",
    "*.oast.site",
    "*.oast.online",
    "*.oast.me",
    "*.interact.sh",
    "oast.fun",
    "oast.live",
    "oast.pro",
    "interact.sh",
)

_ALWAYS_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure IMDS & link-local
    ipaddress.ip_network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified source net
)

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_HOST_CONTROL_RE = re.compile(r"[\s\x00-\x1f\x7f/@\\]")
_SCP_GIT_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9._-]+):.+$")


def normalize_host(raw_host: str) -> str:
    """Normalize a hostname/domain safely to lowercase ASCII without brackets or trailing dot."""
    text = str(raw_host or "").strip()
    if not text or _HOST_CONTROL_RE.search(text):
        return ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if "%" in text:
        return ""
    text = text.rstrip(".").lower()
    if not text:
        return ""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        try:
            return text.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return ""
    else:
        return text


def normalize_domain_pattern(raw_pattern: str) -> str:
    """Normalize an allow/deny domain glob pattern safely."""
    text = str(raw_pattern or "").strip().lower().rstrip(".")
    if not text or _HOST_CONTROL_RE.search(text):
        return ""
    if "://" in text:
        parsed = urlsplit(text)
        text = parsed.hostname or ""
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.rstrip(".")


def _domain_matches(host: str, pattern: str) -> bool:
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return bool(suffix) and (host.endswith(f".{suffix}") and len(host) > len(suffix) + 1)
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(host, pattern)
    return host == pattern


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Any:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def _ip_matches_allowed_cidrs(ip_obj: Any, allowed_cidrs: Sequence[str]) -> bool:
    for raw_cidr in allowed_cidrs:
        with_slash = raw_cidr.strip()
        if not with_slash:
            continue
        try:
            net = ipaddress.ip_network(with_slash, strict=False)
        except ValueError:
            continue
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


_IP_BLOCK_ATTRS: tuple[tuple[str, str], ...] = (
    ("is_loopback", "loopback_blocked"),
    ("is_private", "private_network_blocked"),
    ("is_link_local", "link_local_blocked"),
    ("is_multicast", "multicast_blocked"),
)


def _special_ip_block_reason(ip_obj: Any) -> str | None:
    for attr_name, reason in _IP_BLOCK_ATTRS:
        if getattr(ip_obj, attr_name, False):
            return reason
    if ip_obj.is_reserved or ip_obj.is_unspecified:
        return "reserved_or_unspecified_blocked"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return "cgnat_blocked"
    if isinstance(ip_obj, ipaddress.IPv6Address) and (
        ip_obj in _NAT64_NETWORK or ip_obj.sixtofour is not None or ip_obj.teredo is not None
    ):
        return "ipv6_transition_blocked"
    return None if ip_obj.is_global else "non_global_ip_blocked"


def is_blocked_ip(
    ip_str: str,
    *,
    allowed_cidrs: Sequence[str] = (),
) -> tuple[bool, str | None]:
    """Return ``(True, reason)`` if *ip_str* resolves to a forbidden SSRF/IMDS/private range."""
    cleaned = str(ip_str or "").strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        return True, "ipv6_zone_id_rejected"
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        return True, "invalid_ip_address"

    ip_obj = _unwrap_ip(parsed)
    for blocked_net in _ALWAYS_BLOCKED_NETWORKS:
        if ip_obj.version == blocked_net.version and ip_obj in blocked_net:
            return True, f"forbidden_metadata_or_link_local:{ip_obj}"
    if _ip_matches_allowed_cidrs(ip_obj, allowed_cidrs):
        return False, None
    special_reason = _special_ip_block_reason(ip_obj)
    return (True, special_reason) if special_reason else (False, None)


@dataclass
class EgressPolicy:
    """Active outbound egress allowlist enforced by ``EgressGatewayServer``."""

    mode: NetworkPolicyMode = "scoped"
    allowed_domains: list[str] = field(default_factory=list)
    allowed_host_ports: list[str] = field(default_factory=list)
    allowed_cidrs: list[str] = field(default_factory=list)
    denied_domains: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    max_rps: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy cleanly to a JSON dictionary."""
        return {
            "mode": self.mode,
            "allowed_domains": list(self.allowed_domains),
            "allowed_host_ports": list(self.allowed_host_ports),
            "allowed_cidrs": list(self.allowed_cidrs),
            "denied_domains": list(self.denied_domains),
            "excluded_paths": list(self.excluded_paths),
            "max_rps": self.max_rps,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EgressPolicy:
        """Deserialize policy dictionary safely with strict string normalization."""
        raw_mode = str(raw.get("mode") or "scoped").strip().lower()
        mode: NetworkPolicyMode = (
            raw_mode if raw_mode in ("scoped", "offline", "open") else "scoped"  # type: ignore[assignment]
        )
        raw_rps = raw.get("max_rps")
        parsed_rps: float | None = None
        if raw_rps is not None and raw_rps != "":
            val = float(raw_rps)
            if val > 0:
                parsed_rps = val
        return cls(
            mode=mode,
            allowed_domains=[
                pat
                for pat in (normalize_domain_pattern(x) for x in (raw.get("allowed_domains") or ()))
                if pat
            ],
            allowed_host_ports=[
                str(x).strip().lower()
                for x in (raw.get("allowed_host_ports") or ())
                if str(x).strip()
            ],
            allowed_cidrs=[
                str(x).strip()
                for x in (raw.get("allowed_cidrs") or ())
                if str(x).strip()
            ],
            denied_domains=[
                pat
                for pat in (normalize_domain_pattern(x) for x in (raw.get("denied_domains") or ()))
                if pat
            ],
            excluded_paths=[
                str(x).strip()
                for x in (raw.get("excluded_paths") or ())
                if str(x).strip()
            ],
            max_rps=parsed_rps,
        )


def offline_policy() -> EgressPolicy:
    """Return a strict deny-all outbound egress policy (used for offline mode & GATE audits)."""
    return EgressPolicy(mode="offline")


def _matches_domain_list(host: str, patterns: Sequence[str]) -> bool:
    return any(
        _domain_matches(host, normalize_domain_pattern(p))
        for p in patterns
        if str(p or "").strip()
    )


def is_authorized_target_destination(host: str, port: int, policy: EgressPolicy) -> bool:
    """Return True when ``host:port`` is a scoped target rather than a registry or OOB host."""
    allowed, _ = check_destination(host, port, policy)
    if not allowed or policy.mode != "scoped":
        return False
    norm = normalize_host(host)
    if not norm:
        return False
    host_port = f"{norm}:{port}"
    if host_port in policy.allowed_host_ports:
        return True
    return not (
        _matches_domain_list(norm, DEFAULT_REGISTRY_DOMAINS)
        or _matches_domain_list(norm, DEFAULT_OOB_DOMAINS)
    )


def _check_scoped_destination(norm_host: str, port: int, policy: EgressPolicy) -> tuple[bool, str]:
    for deny_pat in policy.denied_domains:
        if _domain_matches(norm_host, deny_pat):
            return False, f"denied_domain:{deny_pat}"

    host_port = f"{norm_host}:{port}"
    if host_port in policy.allowed_host_ports:
        return True, f"allowed_host_port:{host_port}"

    # Host-gateway aliases must match an exact host:port entry, never a domain wildcard.
    if norm_host == "host.docker.internal":
        return False, f"host_gateway_port_not_allowlisted:{port}"

    for allow_pat in policy.allowed_domains:
        if _domain_matches(norm_host, allow_pat):
            return True, f"allowed_domain:{allow_pat}"

    if policy.allowed_cidrs:
        cleaned_ip = norm_host.strip("[]")
        try:
            ip_obj = _unwrap_ip(ipaddress.ip_address(cleaned_ip))
        except ValueError:
            ip_obj = None
        if ip_obj is not None and not is_blocked_ip(
            cleaned_ip, allowed_cidrs=policy.allowed_cidrs
        )[0] and _ip_matches_allowed_cidrs(ip_obj, policy.allowed_cidrs):
            return True, f"allowed_cidr:{cleaned_ip}"

    return False, f"domain_not_in_allowlist:{norm_host}"


_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


def _normalize_http_path(raw_path: str) -> str:
    raw = str(raw_path or "/").strip() or "/"
    if _URL_SCHEME_RE.match(raw):
        path = urlsplit(raw).path or "/"
    else:
        path = raw.split("#", 1)[0].split("?", 1)[0] or "/"
    for _ in range(2):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    collapsed = re.sub(r"/+", "/", path.replace("\\", "/"))
    norm = posixpath.normpath(collapsed)
    if norm in ("", ".", "/"):
        return "/"
    return "/" + norm.lstrip("/")


def check_request_path(method: str, raw_path: str, policy: EgressPolicy) -> tuple[bool, str]:
    """Check HTTP *method* and *raw_path* against ``policy.excluded_paths``."""
    if not policy.excluded_paths:
        return True, "path_allowed"
    norm_method = str(method or "GET").strip().upper()
    norm_path = _normalize_http_path(raw_path)
    for raw_rule in policy.excluded_paths:
        rule = str(raw_rule or "").strip()
        if not rule:
            continue
        parts = rule.split(None, 1)
        if len(parts) == 2 and parts[0].isalpha():
            rule_method, rule_glob = parts[0].upper(), parts[1].strip()
            if rule_method not in ("*", norm_method):
                continue
        else:
            rule_glob = rule
        if any(ch in rule_glob for ch in "*?["):
            matched = fnmatch.fnmatchcase(norm_path, rule_glob)
        else:
            norm_rule = _normalize_http_path(rule_glob)
            prefix = norm_rule.rstrip("/")
            matched = norm_path == norm_rule or (
                bool(prefix) and norm_path.startswith(prefix + "/")
            )
        if matched:
            return False, f"excluded_path:{rule}"
    return True, "path_allowed"


def check_destination(host: str, port: int, policy: EgressPolicy) -> tuple[bool, str]:
    """Return ``(allowed, reason)`` for connecting to ``host:port`` under *policy*."""
    if port < 1 or port > 65535:
        return False, "invalid_port"
    norm_host = normalize_host(host)
    if not norm_host:
        return False, "invalid_hostname"
    if policy.mode == "offline":
        return False, "offline_mode"
    if policy.mode == "open":
        return True, "open_mode"
    return _check_scoped_destination(norm_host, port, policy)


def _extract_host_port_candidates(
    raw_value: str,
) -> list[tuple[str, int | None]]:
    text = str(raw_value or "").strip()
    if not text:
        return []
    scp_match = _SCP_GIT_HOST_RE.match(text)
    if "://" not in text and scp_match:
        return [(scp_match.group(1), None)]
    candidate = text if "://" in text else f"http://{text}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return []
    if not parsed.hostname:
        return []
    port: int | None = None
    with_port = parsed.port
    if with_port is not None:
        port = with_port
    elif "://" in text:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return [(parsed.hostname, port)]


def _iter_target_raw_urls(entry: Mapping[str, Any]) -> list[str]:
    t_type = str(entry.get("type") or "")
    if t_type == "local_code":
        return []
    details = entry.get("details")
    raw_urls: list[str] = []
    if isinstance(details, Mapping):
        for key in ("target_url", "target_ip", "target_repo", "original"):
            val = details.get(key)
            if isinstance(val, str) and val.strip():
                raw_urls.append(val.strip())
    orig = entry.get("original")
    if isinstance(orig, str) and orig.strip():
        raw_urls.append(orig.strip())
    if t_type == "api_spec":
        return [u for u in raw_urls if u.startswith(("http://", "https://"))]
    return raw_urls


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _record_host_gateway_ports(host_ports: list[str], port: int | None) -> None:
    if port is not None:
        _append_unique(host_ports, f"host.docker.internal:{port}")
    else:
        _append_unique(host_ports, "host.docker.internal:80")
        _append_unique(host_ports, "host.docker.internal:443")


def _record_target_candidate(
    host: str,
    port: int | None,
    *,
    domains: list[str],
    host_ports: list[str],
    cidrs: list[str],
    allow_subdomains: bool = False,
) -> None:
    norm = normalize_host(host)
    if not norm:
        return
    if norm in ("host.docker.internal", "localhost"):
        _record_host_gateway_ports(host_ports, port)
        return
    try:
        ip_obj = _unwrap_ip(ipaddress.ip_address(norm))
    except ValueError:
        if "." in norm:
            _append_unique(domains, norm)
            if allow_subdomains and not norm.startswith("*."):
                _append_unique(domains, f"*.{norm}")
        elif port is not None:
            _append_unique(host_ports, f"{norm}:{port}")
        else:
            _append_unique(domains, norm)
        return
    if ip_obj.is_loopback:
        _record_host_gateway_ports(host_ports, port)
        return
    if not any(ip_obj.version == net.version and ip_obj in net for net in _ALWAYS_BLOCKED_NETWORKS):
        _append_unique(cidrs, f"{ip_obj}/{ip_obj.max_prefixlen}")
    if port is not None:
        _append_unique(host_ports, f"{ip_obj}:{port}")
    else:
        _append_unique(domains, str(ip_obj))


def _apply_extra_allow_domains(
    allow_domains: Iterable[str],
    *,
    domains: list[str],
    host_ports: list[str],
) -> None:
    for extra_dom in allow_domains:
        cleaned = str(extra_dom or "").strip()
        if not cleaned:
            continue
        if ":" in cleaned and not cleaned.startswith("["):
            h_part, _, p_part = cleaned.rpartition(":")
            norm_h = normalize_host(h_part)
            if p_part.isdigit() and norm_h:
                _append_unique(host_ports, f"{norm_h}:{int(p_part)}")
                continue
        _append_unique(domains, normalize_domain_pattern(cleaned))


def _apply_extra_allow_cidrs(
    allow_cidrs: Iterable[str],
    *,
    cidrs: list[str],
) -> None:
    for raw_cidr in allow_cidrs:
        cleaned = str(raw_cidr or "").strip()
        if not cleaned:
            continue
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid --allow-cidr value {cleaned!r}: {exc}") from exc
        if any(
            (
                isinstance(net, ipaddress.IPv4Network)
                and isinstance(blocked, ipaddress.IPv4Network)
                and net.overlaps(blocked)
            )
            or (
                isinstance(net, ipaddress.IPv6Network)
                and isinstance(blocked, ipaddress.IPv6Network)
                and net.overlaps(blocked)
            )
            for blocked in _ALWAYS_BLOCKED_NETWORKS
        ):
            raise ValueError(
                f"CIDR {cleaned!r} overlaps mandatory blocked metadata/link-local range."
            )
        _append_unique(cidrs, str(net))


def build_egress_policy_for_targets(
    targets: Sequence[Mapping[str, Any]],
    *,
    mode: NetworkPolicyMode = "scoped",
    allow_registries: bool = True,
    allow_domains: Iterable[str] = (),
    allow_cidrs: Iterable[str] = (),
    allow_subdomains: bool = False,
    allow_oob: bool = False,
    excluded_paths: Iterable[str] = (),
    max_rps: float | None = None,
) -> EgressPolicy:
    """Derive a least-privilege outbound ``EgressPolicy`` from mission targets & flags."""
    clean_excluded = [str(p).strip() for p in excluded_paths if str(p).strip()]
    clean_rps = float(max_rps) if (max_rps is not None and float(max_rps) > 0) else None
    if mode == "offline":
        return offline_policy()
    if mode == "open":
        return EgressPolicy(mode="open", excluded_paths=clean_excluded, max_rps=clean_rps)

    domains: list[str] = []
    host_ports: list[str] = []
    cidrs: list[str] = []

    for entry in targets:
        for item in _iter_target_raw_urls(entry):
            for host, port in _extract_host_port_candidates(item):
                _record_target_candidate(
                    host,
                    port,
                    domains=domains,
                    host_ports=host_ports,
                    cidrs=cidrs,
                    allow_subdomains=allow_subdomains,
                )

    for pat in DEFAULT_REGISTRY_DOMAINS if allow_registries else ():
        _append_unique(domains, normalize_domain_pattern(pat))
    for pat in DEFAULT_OOB_DOMAINS if allow_oob else ():
        _append_unique(domains, normalize_domain_pattern(pat))

    _apply_extra_allow_domains(allow_domains, domains=domains, host_ports=host_ports)
    _apply_extra_allow_cidrs(allow_cidrs, cidrs=cidrs)

    return EgressPolicy(
        mode="scoped",
        allowed_domains=domains,
        allowed_host_ports=host_ports,
        allowed_cidrs=cidrs,
        excluded_paths=clean_excluded,
        max_rps=clean_rps,
    )


__all__ = [
    "DEFAULT_OOB_DOMAINS",
    "DEFAULT_REGISTRY_DOMAINS",
    "EgressPolicy",
    "NetworkPolicyMode",
    "build_egress_policy_for_targets",
    "check_destination",
    "check_request_path",
    "is_authorized_target_destination",
    "is_blocked_ip",
    "normalize_domain_pattern",
    "normalize_host",
    "offline_policy",
]
