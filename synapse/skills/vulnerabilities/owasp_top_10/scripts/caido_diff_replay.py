# ruff: noqa: INP001
"""Differential multi-principal Caido Replay helper (async caido_api template)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from caido_api import (  # type: ignore[import-not-found]
    close_client,
    parse_raw_response,
    repeat_request,
    view_request,
)


def _out(line: str) -> None:
    sys.stdout.write(f"{line}\n")


async def run_differential_replay(
    request_id: str,
    *,
    peer_auth: str | None = None,
    header_name: str = "Authorization",
    include_anonymous: bool = True,
) -> None:
    """Replay a captured Caido request_id across peer and anonymous auth headers."""
    try:
        baseline = await view_request(request_id, part="response")
        req = baseline.request
        base_resp = parse_raw_response(baseline.response.raw if baseline.response else None)
        base_code = base_resp["status_code"] if base_resp else None
        base_len = base_resp["length"] if base_resp else 0
        _out(f"[BASELINE #{request_id}] {req.method} {req.path} -> HTTP {base_code} ({base_len}B)")

        if peer_auth:
            peer_res = await repeat_request(
                request_id,
                modifications={"headers": {header_name: peer_auth}},
            )
            peer_parsed = parse_raw_response(peer_res.get("response_raw"))
            p_code = peer_parsed["status_code"] if peer_parsed else None
            p_len = peer_parsed["length"] if peer_parsed else 0
            _out(f"[PEER     #{request_id}] status={peer_res['status']} HTTP {p_code} ({p_len}B)")
            if peer_parsed and peer_parsed["body"]:
                preview = peer_parsed["body"][:200].replace("\n", " ")
                _out(f"  body preview: {preview}")

        if include_anonymous:
            anon_res = await repeat_request(
                request_id,
                modifications={"headers": {header_name: "", "Cookie": ""}},
            )
            anon_parsed = parse_raw_response(anon_res.get("response_raw"))
            a_code = anon_parsed["status_code"] if anon_parsed else None
            a_len = anon_parsed["length"] if anon_parsed else 0
            _out(f"[ANON     #{request_id}] status={anon_res['status']} HTTP {a_code} ({a_len}B)")
    finally:
        await close_client()


def main() -> None:
    parser = argparse.ArgumentParser(description="Differential Caido Replay check for BOLA/BFLA.")
    parser.add_argument("--request-id", required=True, help="Captured Caido baseline request ID")
    parser.add_argument("--peer-auth", default="", help="Peer header value, e.g. 'Bearer <JWT>'")
    parser.add_argument("--header", default="Authorization", help="Auth header name to override")
    parser.add_argument(
        "--skip-anon",
        action="store_true",
        help="Skip anonymous unauthenticated probe",
    )
    args = parser.parse_args()
    asyncio.run(
        run_differential_replay(
            args.request_id,
            peer_auth=args.peer_auth or None,
            header_name=args.header,
            include_anonymous=not args.skip_anon,
        )
    )


if __name__ == "__main__":
    main()
