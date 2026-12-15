#!/usr/bin/env python3
"""Build a Happ text subscription from explicitly approved public feeds.

This only checks feed retrieval, URI syntax, duplicates, and TCP port reachability.
TCP reachability is not proof that a VPN handshake or tunnel works.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "authorized-sources.json"
SUBSCRIPTION = ROOT / "happ-subscription.txt"
ALL_CONFIGS = ROOT / "happ-configs.txt"
REPORT = ROOT / "status.json"
SUPPORTED = {"vless", "vmess", "ss", "trojan", "socks", "socks5"}
TIMEOUT = 3.0


def decode_feed(raw: bytes) -> str:
    text = raw.decode("utf-8-sig", errors="replace")
    if any(line.strip().lower().startswith(tuple(p + "://" for p in SUPPORTED))
           for line in text.splitlines()):
        return text
    compact = "".join(text.split())
    try:
        decoded = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        candidate = decoded.decode("utf-8-sig")
        if "://" in candidate:
            return candidate
    except (ValueError, UnicodeDecodeError):
        pass
    return text


def parse_profile(line: str):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        parsed = urllib.parse.urlsplit(line)
        scheme = parsed.scheme.lower()
        if scheme not in SUPPORTED:
            return None
        if scheme == "vmess" and not parsed.hostname:
            payload = line.split("://", 1)[1].split("#", 1)[0]
            data = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4)))
            host, port = str(data.get("add", "")), int(data.get("port", 0))
        elif scheme == "ss" and not parsed.hostname:
            payload = line.split("://", 1)[1].split("#", 1)[0].split("?", 1)[0]
            decoded = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode()
            match = re.search(r"@\[?([^\]]+?)\]?(?::(\d+))$", decoded)
            if not match:
                return None
            host, port = match.group(1), int(match.group(2))
        else:
            host, port = parsed.hostname, parsed.port
        if not host or not port or not 1 <= port <= 65535:
            return None
        return scheme, host, port, line
    except ValueError:
        return None


def reachable(host: str, port: int):
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return True, round((time.monotonic() - start) * 1000)
    except OSError:
        return False, None


def fetch_source(source: dict) -> str:
    url = source["url"]
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("source URL must use HTTPS")
    request = urllib.request.Request(url, headers={"User-Agent": "HappAuthorizedFeedBuilder/1.0"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return decode_feed(response.read())


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    profiles, seen, report = [], set(), {"checked_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                        "sources": [], "counts": {"reachable_tcp": 0, "unreachable_tcp": 0,
                                        "invalid_or_duplicate": 0}}
    for source in manifest.get("sources", []):
        # A human must verify that this evidence grants both use and redistribution.
        if not source.get("permission_evidence"):
            report["sources"].append({"url": source.get("url"), "error": "missing permission_evidence"})
            continue
        try:
            content = fetch_source(source)
        except Exception as exc:
            report["sources"].append({"url": source.get("url"), "error": str(exc)})
            continue
        added = 0
        for raw_line in content.splitlines():
            item = parse_profile(raw_line)
            if not item:
                continue
            scheme, host, port, uri = item
            key = hashlib.sha256(uri.split("#", 1)[0].encode()).hexdigest()
            if key in seen:
                report["counts"]["invalid_or_duplicate"] += 1
                continue
            seen.add(key)
            ok, ping_ms = reachable(host, port)
            if not ok:
                report["counts"]["unreachable_tcp"] += 1
                continue
            report["counts"]["reachable_tcp"] += 1
            country = source.get("country", "Страна неизвестна")
            label = urllib.parse.unquote(urllib.parse.urlsplit(uri).fragment)
            if not label:
                label = f"{scheme.upper()} {host}:{port}"
            if country.lower() not in label.lower():
                label = f"{country} | {label}"
            # Preserve URI parameters and credentials; only replace its display fragment.
            uri = uri.split("#", 1)[0] + "#" + urllib.parse.quote(label, safe=" |,:-_.()")
            profiles.append((country.casefold(), country, label.casefold(), uri))
            added += 1
        report["sources"].append({"url": source["url"], "accepted": added})

    profiles.sort(key=lambda row: (row[0], row[2]))
    body = "\n".join(row[3] for row in profiles)
    header = ("# Generated from sources whose owners' redistribution permission was reviewed.\n"
              "# TCP connect check only; Happ's own latency/connection test is still required.\n")
    SUBSCRIPTION.write_text(header + body + ("\n" if body else ""), encoding="utf-8")
    ALL_CONFIGS.write_text(header + body + ("\n" if body else ""), encoding="utf-8")
    report["counts"]["published"] = len(profiles)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["counts"], ensure_ascii=False))


if __name__ == "__main__":
    main()
