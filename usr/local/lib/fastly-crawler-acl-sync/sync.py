#!/usr/bin/env python3
# /usr/local/lib/fastly-crawler-acl-sync/sync.py
# Yves Jeanrenaud
# Licensed under AGPL-3
# https://github.com/yjeanrenaud/yj_fastlyCrawlerACL/

from __future__ import annotations

import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
import hashlib
from collections.abc import Iterator
from typing import Any


FASTLY_API = "https://api.fastly.com"

# ACLs currently have a documented limit of 1,000 entries.
MAX_ACL_ENTRIES = 1000

# Use smaller batches even though the API may accept larger requests.
BATCH_SIZE = 500
PAGE_SIZE = 100

# The dashboard bootstrap entry. It will be deleted because it is not
# present in any desired feed.
BOOTSTRAP_CIDRS = {"192.0.2.0/24"}

FEED_GROUPS = (
    {
        "name": "Google common crawlers",
        "acl_env": "GOOGLE_COMMON_ACL_ID",
        "urls": (
            "https://developers.google.com/crawling/ipranges/common-crawlers.json",
        ),
    },
    {
        "name": "Google special crawlers",
        "acl_env": "GOOGLE_SPECIAL_ACL_ID",
        "urls": (
            "https://developers.google.com/crawling/ipranges/special-crawlers.json",
        ),
    },
    {
         "name": "Google user-triggered fetchers shard 1/2",
         "acl_env": "GOOGLE_USER_TRIGGERED_ACL_ID_1",
         "urls": (
             "https://developers.google.com/crawling/ipranges/user-triggered-fetchers.json",
        ),
        "shard_index": 0,
        "shard_count": 2,
    },
    {
        "name": "Google user-triggered fetchers shard 2/2",
        "acl_env": "GOOGLE_USER_TRIGGERED_ACL_ID_2",
        "urls": (
            "https://developers.google.com/crawling/ipranges/user-triggered-fetchers.json",
        ),
        "shard_index": 1,
        "shard_count": 2,
    },
    {
        "name": "Google user-triggered fetchers (Google)",
        "acl_env": "GOOGLE_USER_TRIGGERED_GOOGLE_ACL_ID",
        "urls": (
            "https://developers.google.com/crawling/ipranges/user-triggered-fetchers-google.json",
        ),
    },
    {
        "name": "Google user-triggered agents",
        "acl_env": "GOOGLE_USER_TRIGGERED_AGENTS_ACL_ID",
        "urls": (
            "https://developers.google.com/crawling/ipranges/user-triggered-agents.json",
        ),
    },
    {
        "name": "Microsoft Bing crawlers",
        "acl_env": "BING_ACL_ID",
        "urls": (
            "https://www.bing.com/toolbox/bingbot.json",
        ),
    },
    {
        "name": "DuckDuckGo crawlers",
        "acl_env": "DUCKDUCKGO_ACL_ID",
        "urls": (
            "https://duckduckgo.com/duckduckbot.json",
            "https://duckduckgo.com/duckassistbot.json",
        ),
    },
)

def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def is_dry_run() -> bool:
    value = os.environ.get("DRY_RUN", "1").strip().lower()
    return value not in {"0", "false", "no", "off"}


def fetch_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "fastly-crawler-acl-sync/2.0",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            document = json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Unable to download {url}: HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Unable to download {url}: {exc}") from exc

    if not isinstance(document, dict):
        raise RuntimeError(f"Unexpected JSON document from {url}")

    return document


def fastly_request(
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> Any:
    token = required_env("FASTLY_API_TOKEN")
    url = f"{FASTLY_API}{path}"

    encoded_body: bytes | None = None
    headers = {
        "Accept": "application/json",
        "Fastly-Key": token,
    }

    if body is not None:
        encoded_body = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        url,
        data=encoded_body,
        headers=headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            data = response.read()
            return json.loads(data) if data else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Fastly API {method} {path} returned "
            f"HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(
            f"Fastly API {method} {path} failed: {exc}"
        ) from exc

def read_desired_prefixes(
    urls: tuple[str, ...],
    shard_index: int = 0,
    shard_count: int = 1,
) -> set[str]:
    desired: set[str] = set()

    for url in urls:
        document = fetch_json(url)
        prefixes = document.get("prefixes")

        if not isinstance(prefixes, list):
            raise RuntimeError(f"No valid prefixes array in {url}")

        feed_count = 0

        for item in prefixes:
            if not isinstance(item, dict):
                continue

            cidr = item.get("ipv4Prefix") or item.get("ipv6Prefix")
            if not cidr:
                continue

            network = ipaddress.ip_network(str(cidr), strict=True)
            normalized = str(network)

            feed_count += 1

            # Deterministically distribute entries between ACL shards.
            digest = hashlib.sha256(normalized.encode("ascii")).digest()
            shard = int.from_bytes(digest[:8], "big") % shard_count

            if shard == shard_index:
                desired.add(normalized)

        if feed_count == 0:
            raise RuntimeError(f"Feed contained no usable prefixes: {url}")

        creation_time = document.get("creationTime", "unknown")
        print(
            f"  feed={url}, creationTime={creation_time}, "
            f"prefixes={feed_count}, "
            f"shard={shard_index + 1}/{shard_count}"
        )

    if not desired:
        raise RuntimeError("Shard contained no usable prefixes")

    if len(desired) > MAX_ACL_ENTRIES:
        raise RuntimeError(
            f"ACL shard contains {len(desired)} entries, exceeding "
            f"the configured ACL safety limit of {MAX_ACL_ENTRIES}"
        )

    return desired


def list_acl_entries(
    service_id: str,
    acl_id: str,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    page = 1

    encoded_service = urllib.parse.quote(service_id, safe="")
    encoded_acl = urllib.parse.quote(acl_id, safe="")

    while True:
        query = urllib.parse.urlencode(
            {
                "page": page,
                "per_page": PAGE_SIZE,
                "sort": "created",
                "direction": "ascend",
            }
        )

        response = fastly_request(
            "GET",
            f"/service/{encoded_service}/acl/{encoded_acl}/entries?{query}",
        )

        if not isinstance(response, list):
            raise RuntimeError(
                f"Unexpected ACL-entry response for ACL {acl_id}"
            )

        entries.extend(response)

        if len(response) < PAGE_SIZE:
            break

        page += 1

    return entries


def entry_cidr(entry: dict[str, Any]) -> str:
    address = ipaddress.ip_address(str(entry["ip"]))
    subnet = entry.get("subnet")

    if subnet is None:
        subnet = 32 if address.version == 4 else 128

    network = ipaddress.ip_network(
        f"{address}/{int(subnet)}",
        strict=False,
    )
    return str(network)


def chunks(
    operations: list[dict[str, Any]],
    size: int,
) -> Iterator[list[dict[str, Any]]]:
    for offset in range(0, len(operations), size):
        yield operations[offset : offset + size]

def sync_acl(
    service_id: str,
    acl_id: str,
    name: str,
    urls: tuple[str, ...],
    dry_run: bool,
    shard_index: int = 0,
    shard_count: int = 1,
) -> None:
    print(f"\n{name}:")

    desired = read_desired_prefixes(
        urls,
        shard_index=shard_index,
        shard_count=shard_count,
    )

    current_entries = list_acl_entries(service_id, acl_id)

    # Store lists so accidental duplicate ACL entries can also be removed.
    entries_by_cidr: dict[str, list[dict[str, Any]]] = {}

    for entry in current_entries:
        cidr = entry_cidr(entry)
        entries_by_cidr.setdefault(cidr, []).append(entry)

    current_cidrs = set(entries_by_cidr)
    current_without_bootstrap = current_cidrs - BOOTSTRAP_CIDRS

    # Refuse a suspiciously large feed reduction. This prevents a temporary
    # empty or incomplete upstream response from wiping a populated ACL.
    if (
        current_without_bootstrap
        and len(desired) < len(current_without_bootstrap) / 2
    ):
        raise RuntimeError(
            f"{name}: refusing update because desired entries dropped "
            f"from {len(current_without_bootstrap)} to {len(desired)}"
        )

    to_create = sorted(desired - current_cidrs)

    delete_entries: list[dict[str, Any]] = []

    for cidr, entries in entries_by_cidr.items():
        if cidr not in desired:
            delete_entries.extend(entries)
        elif len(entries) > 1:
            # Keep one matching entry and remove duplicates.
            delete_entries.extend(entries[1:])

    operations: list[dict[str, Any]] = []

    # Create first so the ACL does not temporarily lose verified crawlers.
    for cidr in to_create:
        network = ipaddress.ip_network(cidr)
        operations.append(
            {
                "op": "create",
                "ip": str(network.network_address),
                "subnet": network.prefixlen,
            }
        )

    for entry in delete_entries:
        operations.append(
            {
                "op": "delete",
                "id": entry["id"],
            }
        )

    print(
        f"  desired={len(desired)}, "
        f"current={len(current_entries)}, "
        f"create={len(to_create)}, "
        f"delete={len(delete_entries)}"
    )

    if not operations:
        print("  already up to date")
        return

    if dry_run:
        print("  dry run: no Fastly changes made")
        return

    encoded_service = urllib.parse.quote(service_id, safe="")
    encoded_acl = urllib.parse.quote(acl_id, safe="")
    path = f"/service/{encoded_service}/acl/{encoded_acl}/entries"

    for batch in chunks(operations, BATCH_SIZE):
        fastly_request(
            "PATCH",
            path,
            {"entries": batch},
        )

    print("  synchronization completed")


def main() -> int:
    try:
        service_id = required_env("FASTLY_SERVICE_ID")
        required_env("FASTLY_API_TOKEN")
        dry_run = is_dry_run()

        print(
            "Fastly crawler ACL synchronization "
            f"({'DRY RUN' if dry_run else 'APPLY MODE'})"
        )

        for group in FEED_GROUPS:
            acl_id = required_env(str(group["acl_env"]))

            sync_acl(
               service_id=service_id,
               acl_id=acl_id,
               name=str(group["name"]),
               urls=tuple(group["urls"]),
               dry_run=dry_run,
               shard_index=int(group.get("shard_index", 0)),
               shard_count=int(group.get("shard_count", 1)),
           )

        return 0
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
