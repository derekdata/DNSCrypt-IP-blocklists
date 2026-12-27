#!/usr/bin/env python3
"""Build DNSCrypt resolver + relay blocklists using only Python's standard library."""

import argparse
import base64
import binascii
from collections import defaultdict
from dataclasses import dataclass
import hashlib
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError

BASE = "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/"
MAX_BYTES = 4 * 1024 * 1024
DOWNLOAD_ATTEMPTS = 3
RETRY_DELAY = 60


@dataclass(frozen=True, order=True)
class Endpoint:
    role: str
    name: str
    ip: str
    port: int
    provider: str = ""


def lp(data, offset):
    if offset >= len(data):
        raise ValueError("missing length-prefixed field")
    end = offset + 1 + data[offset]
    if end > len(data):
        raise ValueError("truncated length-prefixed field")
    return data[offset + 1:end], end


def address(value):
    """Return a canonical public literal IP and port; never resolve a hostname."""
    if value.startswith("["):
        match = re.fullmatch(r"\[([^\]]+)\](?::([0-9]+))?", value)
    else:
        match = re.fullmatch(r"([^:]+)(?::([0-9]+))?", value)
    if not match:
        raise ValueError("invalid endpoint address")
    host, port = match.groups()
    if "%" in host:
        raise ValueError("scoped address cannot be used in a public blocklist")
    ip = ipaddress.ip_address(host)
    if (ip.version == 6) != value.startswith("["):
        raise ValueError("IPv6 requires brackets; IPv4 must not have brackets")
    if not ip.is_global or ip.is_multicast:
        raise ValueError("endpoint must be a public unicast IP")
    number = int(port) if port is not None else 443
    if not 1 <= number <= 65535:
        raise ValueError("port out of range")
    return str(ip), number


def decode(stamp, name, role):
    if not re.fullmatch(r"sdns://[A-Za-z0-9_-]+={0,2}", stamp):
        raise ValueError("invalid stamp encoding")
    encoded = stamp[7:]
    try:
        data = base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                                altchars=b"-_", validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid base64") from exc
    protocol = data[0]
    expected = 0x01 if role == "resolver" else 0x81
    if protocol != expected:
        if protocol in (0, 1, 2, 3, 4, 5, 0x81, 0x85):
            return None  # DoH/DoT/ODoH etc. are outside this feed's scope.
        raise ValueError(f"unknown stamp protocol {protocol:#x}")
    offset = 9 if protocol == 1 else 1
    raw_address, offset = lp(data, offset)
    ip, port = address(raw_address.decode("ascii"))
    provider = ""
    if protocol == 1:
        key, offset = lp(data, offset)
        if len(key) != 32:
            raise ValueError("DNSCrypt public key must contain 32 bytes")
        raw_provider, offset = lp(data, offset)
        provider = raw_provider.decode("ascii").lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", provider):
            raise ValueError("invalid provider name")
    if offset != len(data):
        raise ValueError("unexpected trailing stamp bytes")
    return Endpoint(role, name, ip, port, provider)


def parse(text, role):
    result = set()
    name = None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("## "):
            name = line[3:].strip()
            if not name or any(ord(c) < 32 for c in name):
                raise ValueError(f"{role}:{number}: invalid entry name")
        elif line.startswith("sdns://"):
            try:
                if name is None:
                    raise ValueError("stamp has no entry heading")
                endpoint = decode(line, name, role)
                if endpoint is not None:
                    result.add(endpoint)
            except (ValueError, UnicodeError) as exc:
                raise ValueError(f"{role}:{number} ({name}): {exc}") from exc
    if not result:
        raise ValueError(f"no DNSCrypt {role} endpoints found")
    return result


def read_source(source):
    if source.startswith("https://"):
        request = Request(source, headers={"User-Agent": "dnscrypt-ip-blocklists/1"})
        for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
            try:
                with urlopen(request, timeout=30) as response:
                    if not response.geturl().startswith("https://"):
                        raise ValueError("refusing non-HTTPS redirect")
                    raw = response.read(MAX_BYTES + 1)
                break
            except (OSError, HTTPException) as exc:
                if isinstance(exc, HTTPError):
                    exc.close()
                if attempt == DOWNLOAD_ATTEMPTS:
                    raise OSError(
                        f"download failed after {DOWNLOAD_ATTEMPTS} attempts: {source}: {exc}"
                    ) from exc
                print(f"download attempt {attempt}/{DOWNLOAD_ATTEMPTS} failed: {source}: "
                      f"{exc}; retrying in {RETRY_DELAY} seconds", file=sys.stderr)
                time.sleep(RETRY_DELAY)
    else:
        if "://" in source:
            raise ValueError("only HTTPS URLs or local paths are supported")
        with open(source, "rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("source exceeds 4 MiB limit")
    return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()


def json_text(value):
    return json.dumps(value, indent=2, ensure_ascii=True) + "\n"


def render(endpoints, sources):
    files = {}
    ports = sorted({entry.port for entry in endpoints})
    files["dnscrypt-ports.txt"] = "".join(f"{port}\n" for port in ports)
    files["dnscrypt-ports.json"] = json_text(ports)
    for version in (4, 6):
        labels = defaultdict(set)
        for entry in endpoints:
            if ipaddress.ip_address(entry.ip).version == version:
                labels[entry.ip].add(entry.name)
        # Match DoH-IP-blocklists: numeric IPv4, lexical canonical IPv6.
        ips = sorted(labels, key=lambda ip: int(ipaddress.ip_address(ip))) if version == 4 else sorted(labels)
        width = 20 if version == 4 else 40
        stem = f"dnscrypt-ipv{version}"
        files[stem + ".txt"] = "".join(
            f"{ip:<{width}}# {', '.join(sorted(labels[ip]))}\n" for ip in ips)
        files[stem + ".json"] = json_text(ips)
    providers = sorted({entry.provider for entry in endpoints if entry.provider})
    files["dnscrypt-domains_overall.txt"] = "".join(p + "\n" for p in providers)
    files["dnscrypt-domains.txt"] = "".join(p + "\n" for p in providers)
    files["dnscrypt-domains.json"] = json_text(providers)
    files["dnscrypt-endpoints.json"] = json_text([
        {"role": e.role, "name": e.name, "ip": e.ip, "port": e.port,
         "provider": e.provider or None} for e in sorted(endpoints)])
    files["dnscrypt-sources.json"] = json_text({
        "sources": sources,
        "availability_checked": False,
        "signature_verified": False,
        "counts": {
            "resolver_endpoints": sum(e.role == "resolver" for e in endpoints),
            "relay_endpoints": sum(e.role == "relay" for e in endpoints),
            "ipv4": len(json.loads(files["dnscrypt-ipv4.json"])),
            "ipv6": len(json.loads(files["dnscrypt-ipv6.json"])),
        },
    })
    return files


def rebuild(resolvers, relays, output):
    endpoints = set()
    sources = []
    for role, source in (("resolver", resolvers), ("relay", relays)):
        text, digest = read_source(source)
        endpoints.update(parse(text, role))
        sources.append({"role": role, "source": source, "sha256": digest})
    files = render(endpoints, sources)
    # Fetch/validate BOTH sources and stage ALL files before publishing anything.
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    changed = 0
    with tempfile.TemporaryDirectory(prefix=".dnscrypt-", dir=output) as stage:
        for name, content in files.items():
            Path(stage, name).write_text(content, encoding="utf-8")
        for name, content in files.items():
            target = output / name
            if target.exists() and target.read_text(encoding="utf-8") == content:
                continue
            os.replace(Path(stage, name), target)
            changed += 1
    counts = json.loads(files["dnscrypt-sources.json"])["counts"]
    return counts, changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resolvers", default=BASE + "public-resolvers.md",
                        help="HTTPS URL or local Markdown path")
    parser.add_argument("--relays", default=BASE + "relays.md",
                        help="HTTPS URL or local Markdown path")
    parser.add_argument("--output-dir", default=".")
    args = parser.parse_args()
    try:
        counts, changed = rebuild(args.resolvers, args.relays, args.output_dir)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({**counts, "changed_files": changed}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
