"""SYNAPSE Caido HTTP proxy integration and @function_tool wrappers."""

from synapse.tools.proxy.tools import (
    PROXY_TOOLS,
    READONLY_PROXY_TOOLS,
    existing_request_ids,
    inspect_request_evidence,
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    send_request,
    view_request,
    view_sitemap_entry,
)


__all__ = [
    "PROXY_TOOLS",
    "READONLY_PROXY_TOOLS",
    "existing_request_ids",
    "inspect_request_evidence",
    "list_requests",
    "list_sitemap",
    "repeat_request",
    "scope_rules",
    "send_request",
    "view_request",
    "view_sitemap_entry",
]
