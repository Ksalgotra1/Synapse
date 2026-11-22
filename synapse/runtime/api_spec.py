"""Recognize OpenAPI/Swagger/Postman specs and extract declared base hosts."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
import yaml


logger = logging.getLogger(__name__)


SPEC_EXTENSIONS = frozenset({".json", ".yaml", ".yml"})

_MAX_POSTMAN_DEPTH = 25


class SpecParseError(ValueError):
    """Raised when an API spec cannot be read, recognized, or fetched."""


def load_spec(path: str | Path) -> dict[str, Any]:
    """Load an API spec file as a dict, raising SpecParseError on invalid input."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise SpecParseError(f"Cannot read spec {p}: {exc}") from exc
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise SpecParseError(f"{p} is not valid JSON or YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise SpecParseError(f"{p} does not contain a mapping at the top level")
    return data


def classify_spec(raw: dict[str, Any]) -> str | None:
    """Return ``openapi``, ``swagger``, ``postman``, or ``None`` if unrecognized."""
    if isinstance(raw.get("openapi"), str):
        return "openapi"
    if str(raw.get("swagger", "")).startswith("2"):
        return "swagger"
    info = raw.get("info")
    if isinstance(info, dict) and ("_postman_id" in info or "item" in raw):
        return "postman"
    return None


def detect_spec_format(path: Path) -> str | None:
    """Return the spec format of *path*, or ``None`` if unrecognized."""
    if path.suffix.lower() not in SPEC_EXTENSIONS:
        return None
    try:
        raw = load_spec(path)
    except SpecParseError:
        return None
    return classify_spec(raw)


def spec_title(raw: dict[str, Any]) -> str:
    """Return the spec's declared title or fallback ``API``."""
    info = raw.get("info")
    if not isinstance(info, dict):
        return "API"
    name = info.get("title") or info.get("name") or "API"
    return str(name).strip() or "API"


def _absolute_urls(candidates: list[str]) -> list[str]:
    urls: list[str] = []
    for candidate in candidates:
        split = urlsplit(candidate.strip())
        if split.scheme in ("http", "https") and split.netloc:
            urls.append(candidate.strip().rstrip("/"))
    return list(dict.fromkeys(urls))


_SERVER_VAR_PATTERN = re.compile(r"\{([^{}/]+)\}")


def _resolve_server_url(url: str, variables: Any) -> str:
    if "{" not in url or not isinstance(variables, dict):
        return url
    defaults: dict[str, str] = {}
    for name, spec in variables.items():
        if isinstance(spec, dict) and spec.get("default") is not None:
            defaults[str(name)] = str(spec["default"])
    return _SERVER_VAR_PATTERN.sub(lambda m: defaults.get(m.group(1), m.group(0)), url)


def _openapi_base_urls(raw: dict[str, Any]) -> list[str]:
    servers = raw.get("servers")
    if not isinstance(servers, list):
        return []
    return _absolute_urls(
        [
            _resolve_server_url(str(server["url"]), server.get("variables"))
            for server in servers
            if isinstance(server, dict) and server.get("url")
        ],
    )


def _swagger_base_urls(raw: dict[str, Any]) -> list[str]:
    host = str(raw.get("host", "")).strip()
    if not host:
        return []
    base_path = str(raw.get("basePath", "")).strip()
    schemes = [s for s in (raw.get("schemes") or ["https"]) if isinstance(s, str)]
    return _absolute_urls([f"{scheme}://{host}{base_path}" for scheme in schemes])


_POSTMAN_VAR_PATTERN = re.compile(r"\{\{\s*([^}]+?)\s*\}\}")


def postman_variables(raw: dict[str, Any]) -> dict[str, str]:
    """Extract ``{name: value}`` pairs from a Postman collection ``variable`` block."""
    variables: dict[str, str] = {}
    entries = raw.get("variable")
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict) and entry.get("key") is not None:
                variables[str(entry["key"])] = str(entry.get("value", ""))
    return variables


def _resolve_postman_vars(text: str, variables: dict[str, str]) -> str:
    if not variables or "{{" not in text:
        return text
    return _POSTMAN_VAR_PATTERN.sub(lambda m: variables.get(m.group(1), m.group(0)), text)


def _postman_request_url(url: Any, variables: dict[str, str]) -> str:
    if isinstance(url, str):
        raw = url
    elif isinstance(url, dict):
        raw = str(url.get("raw", ""))
        if not raw:
            host = url.get("host")
            raw = ".".join(str(h) for h in host) if isinstance(host, list) else str(host or "")
    else:
        return ""
    return _resolve_postman_vars(raw, variables)


def _walk_postman_hosts(
    items: Any,
    variables: dict[str, str],
    hosts: list[str],
    depth: int = 0,
) -> None:
    if depth > _MAX_POSTMAN_DEPTH or not isinstance(items, list):
        return
    for node in items:
        if not isinstance(node, dict):
            continue
        if isinstance(node.get("item"), list):
            _walk_postman_hosts(node["item"], variables, hosts, depth + 1)
            continue
        request = node.get("request")
        if not isinstance(request, dict):
            continue
        url = _postman_request_url(request.get("url"), variables)
        split = urlsplit(url)
        if split.scheme and split.netloc:
            hosts.append(f"{split.scheme}://{split.netloc}")


def _postman_base_urls(raw: dict[str, Any], extra_variables: dict[str, str] | None) -> list[str]:
    variables = postman_variables(raw)
    if extra_variables:
        variables.update(extra_variables)
    hosts: list[str] = []
    _walk_postman_hosts(raw.get("item"), variables, hosts)
    return _absolute_urls(sorted(set(hosts)))


def spec_base_urls(
    raw: dict[str, Any],
    *,
    extra_variables: dict[str, str] | None = None,
) -> list[str]:
    """Return absolute http(s) base URLs declared by the spec."""
    spec_format = classify_spec(raw)
    if spec_format == "openapi":
        return _openapi_base_urls(raw)
    if spec_format == "swagger":
        return _swagger_base_urls(raw)
    if spec_format == "postman":
        return _postman_base_urls(raw, extra_variables)
    raise SpecParseError("File is not a recognized OpenAPI, Swagger, or Postman spec")


POSTMAN_API_BASE = "https://api.getpostman.com"
_POSTMAN_FETCH_TIMEOUT = 30


def _postman_api_json(url: str, api_key: str, label: str) -> dict[str, Any]:
    if not api_key:
        raise SpecParseError(
            "POSTMAN_API_KEY is not set. Export a Postman API key or pass a local collection file.",
        )
    try:
        response = requests.get(
            url,
            headers={"X-Api-Key": api_key, "Accept": "application/json"},
            timeout=_POSTMAN_FETCH_TIMEOUT,
        )
    except requests.RequestException as exc:
        raise SpecParseError(f"Failed to reach the Postman API: {exc}") from exc

    if response.status_code == 401:
        raise SpecParseError("Postman API rejected the key (401). Check POSTMAN_API_KEY.")
    if response.status_code == 404:
        raise SpecParseError(f"Postman {label} not found (404).")
    if response.status_code != 200:
        raise SpecParseError(f"Postman API returned HTTP {response.status_code} for {label}.")
    try:
        payload = response.json()
    except ValueError as exc:
        raise SpecParseError(f"Postman API returned non-JSON for {label}") from exc
    if not isinstance(payload, dict):
        raise SpecParseError(f"Unexpected Postman API response shape for {label}")
    return payload


def fetch_postman_collection(collection_uid: str, api_key: str) -> dict[str, Any]:
    """Fetch a Postman collection by UID via the Postman API."""
    payload = _postman_api_json(
        f"{POSTMAN_API_BASE}/collections/{collection_uid}",
        api_key,
        f"collection {collection_uid}",
    )
    collection = payload.get("collection", payload)
    if not isinstance(collection, dict) or not collection:
        raise SpecParseError(f"Postman collection {collection_uid} came back empty")
    return collection


def fetch_postman_environment(environment_uid: str, api_key: str) -> dict[str, str]:
    """Fetch enabled ``{key: value}`` pairs for a Postman environment UID."""
    payload = _postman_api_json(
        f"{POSTMAN_API_BASE}/environments/{environment_uid}",
        api_key,
        f"environment {environment_uid}",
    )
    environment = payload.get("environment", payload)
    values = environment.get("values") if isinstance(environment, dict) else None
    if not isinstance(values, list):
        return {}
    return {
        str(value["key"]): str(value.get("value", ""))
        for value in values
        if isinstance(value, dict) and value.get("key") and value.get("enabled", True)
    }
