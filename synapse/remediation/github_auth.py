"""Repository governance checks, GitHub/GHES remote parsing, and App RS256 JWT auth."""

from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from synapse.config.loader import load_settings


if TYPE_CHECKING:
    from synapse.config.settings import Settings


GITHUB_API_VERSION = "2022-11-28"
_PRIVATE_DISCLOSURE_RE = re.compile(
    r"(?is)("
    r"private(?:ly)?\s+(?:vulnerability\s+)?(?:report|disclosure)"
    r"|(?:report|disclose|submit)\s+(?:security\s+)?(?:vulnerabilit(?:y|ies)|flaws?|issues?)\s+privately"
    r"|do\s+not\s+(?:open|create|file|submit|report|post|raise)\b[^.\n]{0,80}\b"
    r"(?:public\s+(?:issue|pull\s*request|pr)|public\s+github\s+issues?|github\s+issues?)"
    r"|github\s+security\s+advisor"
    r"|coordinated\s+(?:vulnerability\s+)?disclosure"
    r"|security@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r")"
)
_SECURITY_CANDIDATES = (
    "SECURITY.md",
    ".github/SECURITY.md",
    "docs/SECURITY.md",
)
_CONTRIBUTING_CANDIDATES = (
    "CONTRIBUTING.md",
    ".github/CONTRIBUTING.md",
    "docs/CONTRIBUTING.md",
)
_DCO_SIGNOFF_RE = re.compile(
    r"(?is)(?:developer\s+certificate\s+of\s+origin|\bDCO\b"
    r"|git\s+commit\b[^\n]{0,40}(?:-s\b|--signoff\b)|\bsigned[\s-]+off\b)"
)
_PR_TEMPLATE_CANDIDATES = (
    ".github/pull_request_template.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "pull_request_template.md",
    "docs/pull_request_template.md",
)
_APP_TOKEN_CACHE: dict[tuple[str, str, str], tuple[str, float]] = {}


@dataclass(frozen=True)
class GovernanceReport:
    """Repository ``SECURITY.md`` disclosure posture, contributing guide & PR template."""

    advises_private_disclosure: bool
    security_policy_path: Path | None
    advisory_excerpt: str
    pr_template_path: Path | None
    pr_template_content: str
    contributing_path: Path | None = None
    contributing_content: str = ""
    requires_dco_signoff: bool = False


@dataclass(frozen=True)
class GitHubRepoRef:
    """Normalized GitHub / GHES repository coordinates and API base URL."""

    owner: str
    repo: str
    host: str
    api_base: str


def scrub_secrets(text: str, *secrets: str | None) -> str:
    """Scrub raw tokens and Basic-auth headers from command outputs and exceptions."""
    cleaned = str(text or "")
    for secret in secrets:
        if not secret:
            continue
        cleaned = cleaned.replace(secret, "***")
        basic = base64.b64encode(f"x-access-token:{secret}".encode()).decode("ascii")
        cleaned = cleaned.replace(basic, "***")
    return cleaned


def git_auth_env(remote_url: str, token: str | None) -> dict[str, str]:
    """Build ``GIT_CONFIG_*`` env vars for HTTPS Basic auth without leaking tokens in ``argv``."""
    cleaned_token = str(token or "").strip()
    raw_url = str(remote_url or "").strip()
    if not cleaned_token or not raw_url.startswith(("https://", "http://")):
        return {}
    parsed = urlsplit(raw_url)
    if not parsed.netloc:
        return {}
    hostname = parsed.hostname or ""
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    host_port = f"{hostname}:{parsed.port}" if parsed.port is not None else hostname
    origin = f"{parsed.scheme}://{host_port}/"
    basic = base64.b64encode(f"x-access-token:{cleaned_token}".encode()).decode("ascii")
    try:
        base_count = max(0, int(os.environ.get("GIT_CONFIG_COUNT", "0") or "0"))
    except ValueError:
        base_count = 0
    cfg_key = f"http.{origin}.extraheader"
    return {
        "GIT_CONFIG_COUNT": str(base_count + 2),
        f"GIT_CONFIG_KEY_{base_count}": cfg_key,
        f"GIT_CONFIG_VALUE_{base_count}": "",
        f"GIT_CONFIG_KEY_{base_count + 1}": cfg_key,
        f"GIT_CONFIG_VALUE_{base_count + 1}": f"AUTHORIZATION: Basic {basic}",
    }


def _find_case_insensitive(base: Path, rel_path: str) -> Path | None:
    cur = base
    for part in Path(rel_path).parts:
        exact = cur / part
        if exact.exists():
            cur = exact
            continue
        if not cur.is_dir():
            return None
        match = next((p for p in cur.iterdir() if p.name.lower() == part.lower()), None)
        if match is None:
            return None
        cur = match
    return cur if cur.is_file() else None


def inspect_repo_governance(repo_path: Path) -> GovernanceReport:
    """Inspect ``SECURITY.md`` private-disclosure rules and PR templates in *repo_path*."""
    sec_path: Path | None = None
    advises_private = False
    excerpt = ""
    for rel in _SECURITY_CANDIDATES:
        found = _find_case_insensitive(repo_path, rel)
        if found is None:
            continue
        sec_path = found
        text = found.read_text(encoding="utf-8", errors="replace")
        match = _PRIVATE_DISCLOSURE_RE.search(text)
        if match:
            advises_private = True
            start = max(0, match.start() - 60)
            end = min(len(text), match.end() + 120)
            excerpt = text[start:end].replace("\n", " ").strip()
        break

    tpl_path: Path | None = None
    tpl_body = ""
    for rel in _PR_TEMPLATE_CANDIDATES:
        found = _find_case_insensitive(repo_path, rel)
        if found is not None:
            tpl_path = found
            tpl_body = found.read_text(encoding="utf-8", errors="replace").strip()
            break
    if tpl_path is None:
        tpl_dir = repo_path / ".github" / "PULL_REQUEST_TEMPLATE"
        if tpl_dir.is_dir():
            first_md = next(iter(sorted(tpl_dir.glob("*.md"))), None)
            if first_md is not None:
                tpl_path = first_md
                tpl_body = first_md.read_text(encoding="utf-8", errors="replace").strip()

    contrib_path: Path | None = None
    contrib_body = ""
    for rel in _CONTRIBUTING_CANDIDATES:
        found = _find_case_insensitive(repo_path, rel)
        if found is not None:
            contrib_path = found
            contrib_body = found.read_text(encoding="utf-8", errors="replace").strip()
            break

    return GovernanceReport(
        advises_private_disclosure=advises_private,
        security_policy_path=sec_path,
        advisory_excerpt=excerpt,
        pr_template_path=tpl_path,
        pr_template_content=tpl_body,
        contributing_path=contrib_path,
        contributing_content=contrib_body,
        requires_dco_signoff=bool(contrib_body and _DCO_SIGNOFF_RE.search(contrib_body)),
    )


def parse_github_remote(
    remote_url: str,
    *,
    server_url: str = "https://github.com",
) -> GitHubRepoRef:
    """Parse SSH or HTTPS GitHub/GHES remote URLs into owner, repo, and REST API base."""
    raw = remote_url.strip()
    if not raw:
        raise ValueError("Git remote URL cannot be empty.")

    host = ""
    scheme = "https"
    path_part = ""
    if raw.startswith("git@") and ":" in raw and "://" not in raw:
        host_part, path_part = raw.split(":", 1)
        host = host_part.split("@", 1)[-1]
        server_parts = urlsplit(server_url or "https://github.com")
        if server_parts.scheme in ("http", "https"):
            scheme = server_parts.scheme
    else:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
        if not host:
            raise ValueError(f"Git remote URL has no GitHub/GHES hostname: {remote_url!r}.")
        if parsed.port is not None and parsed.scheme in ("http", "https"):
            host = f"{host}:{parsed.port}"
        scheme = parsed.scheme if parsed.scheme in ("http", "https") else "https"
        path_part = parsed.path

    parts = [p for p in path_part.strip("/").split("/") if p]
    if len(parts) < 2:
        raise ValueError(f"Could not extract owner/repo from Git remote URL {remote_url!r}.")
    owner = parts[-2]
    repo = parts[-1][:-4] if parts[-1].endswith(".git") else parts[-1]
    clean_host = host.lower().split(":", 1)[0]
    api_base = "https://api.github.com" if clean_host == "github.com" else f"{scheme}://{host}/api/v3"
    return GitHubRepoRef(owner=owner, repo=repo, host=host, api_base=api_base)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_pem_text(raw_key: str) -> bytes:
    cleaned = raw_key.strip()
    if "-----BEGIN " in cleaned:
        return cleaned.replace("\\n", "\n").encode("utf-8")
    key_path = Path(cleaned).expanduser()
    if key_path.is_file():
        return key_path.read_bytes()
    raise ValueError("GITHUB_APP_PRIVATE_KEY is neither a PEM block nor a readable file path.")


def build_github_app_jwt(
    app_id: str,
    private_key_pem: str,
    *,
    now: int | None = None,
) -> str:
    """Sign a short-lived RS256 GitHub App JWT using ``cryptography`` (zero PyJWT dep)."""
    issued_at = (int(time.time()) if now is None else int(now)) - 60
    expires_at = issued_at + 600
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(
        json.dumps(
            {"iat": issued_at, "exp": expires_at, "iss": str(app_id).strip()},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    private_key = serialization.load_pem_private_key(_load_pem_text(private_key_pem), password=None)
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("GitHub App private key must be an RSA private key.")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(signature)}"


async def resolve_github_access_token(
    settings: Settings | None = None,
    *,
    api_base: str = "https://api.github.com",
    http_client: httpx.AsyncClient | None = None,
) -> str:
    """Resolve PAT or cached/fresh GitHub App installation access token."""
    cfg = settings or load_settings()
    gh = cfg.github
    if gh.app_id and gh.app_installation_id and gh.app_private_key:
        cache_key = (api_base.rstrip("/"), str(gh.app_id), str(gh.app_installation_id))
        cached = _APP_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] - time.time() > 60.0:
            return cached[0]
        jwt_token = build_github_app_jwt(gh.app_id, gh.app_private_key)
        url = f"{api_base.rstrip('/')}/app/installations/{gh.app_installation_id}/access_tokens"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {jwt_token}",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        }
        if http_client is not None:
            resp = await http_client.post(url, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(url, headers=headers)
        if resp.status_code >= 400:
            raise RuntimeError(
                scrub_secrets(
                    f"GitHub App token exchange failed ({resp.status_code}): {resp.text[:300]}",
                    jwt_token,
                )
            )
        data = resp.json()
        token = str(data.get("token") or "").strip()
        if not token:
            raise RuntimeError("GitHub App access_tokens response omitted token.")
        exp_raw = str(data.get("expires_at") or "").strip()
        expires_epoch = time.time() + 3000.0
        if exp_raw:
            try:
                expires_epoch = datetime.fromisoformat(exp_raw.replace("Z", "+00:00")).timestamp()
            except ValueError:
                expires_epoch = time.time() + 3000.0
        _APP_TOKEN_CACHE[cache_key] = (token, expires_epoch)
        return token

    pat = (gh.token or "").strip()
    if pat:
        return pat
    raise RuntimeError(
        "No GitHub credentials configured (set GITHUB_TOKEN or GITHUB_APP_ID / "
        "GITHUB_APP_INSTALLATION_ID / GITHUB_APP_PRIVATE_KEY)."
    )


__all__ = [
    "GITHUB_API_VERSION",
    "GitHubRepoRef",
    "GovernanceReport",
    "build_github_app_jwt",
    "git_auth_env",
    "inspect_repo_governance",
    "parse_github_remote",
    "resolve_github_access_token",
    "scrub_secrets",
]
