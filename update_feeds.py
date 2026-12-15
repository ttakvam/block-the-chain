#!/usr/bin/env python3
"""Generate PAN-OS and FortiGate blocklists from Chainlist blockchain RPC endpoints.

Data extraction is modeled on ForensicITGuy's etherhiding-list ``update_domains.py``
(https://github.com/ForensicITGuy/etherhiding-list).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator
from urllib.parse import urlparse

import idna

DEFAULT_URL = "https://chainlist.org/rpcs.json"
USER_AGENT = "block-the-chain-updater/1.0 (+https://github.com/ttakvam/block-the-chain)"
REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_ALLOWLIST = REPO_ROOT / "allowlist.txt"

VENDOR_PALOALTO = "Palo Alto Networks"
VENDOR_FORTIGATE = "Fortinet FortiGate"
TYPE_IPS = "IPs"
TYPE_DOMAINS = "Domains"

# Abort when a domain feed would shrink by more than this fraction.
MAX_DOMAIN_DROP_RATIO = 0.5

PAN_MAX_DOMAIN_LENGTH = 255
PAN_MAX_LABEL_LENGTH = 63
# FortiGate entries must be shorter than this. Not verified against Fortinet docs.
FORTIGATE_MAX_LINE_LENGTH = 511

EMPTY_IP_PLACEHOLDER = "0.0.0.0/32"

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Invisible characters occasionally found in Chainlist data (e.g. "\u200bhttps://...").
_INVISIBLE_CHARS = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")


class FeedError(Exception):
    """Raised when feeds cannot be generated safely."""


@dataclass(frozen=True)
class FeedSpec:
    path: Path
    vendor: str
    feed_type: str
    chain_name: str | None = None
    chain_id: int | None = None


@dataclass(frozen=True)
class ChainSpec:
    chain_id: int
    prefix: str
    name: str


CHAINS = (
    ChainSpec(137, "polygon", "Polygon"),
    ChainSpec(11155111, "ethereum_sepolia", "Ethereum Sepolia"),
    ChainSpec(97, "bnb_testnet", "BNB Smart Chain testnet"),
    ChainSpec(56, "bnb", "BNB Smart Chain"),
    ChainSpec(1, "ethereum", "Ethereum"),
    ChainSpec(8453, "base", "Base"),
    ChainSpec(42161, "arbitrum_one", "Arbitrum One"),
)


@dataclass(frozen=True)
class Allowlist:
    domains: frozenset[str] = frozenset()
    networks: tuple[IPNetwork, ...] = ()


# --------------------------------------------------------------------------- #
# Fetching and extraction
# --------------------------------------------------------------------------- #


def fetch_chainlist_data(url: str = DEFAULT_URL, timeout: int = 60) -> list[Any]:
    """Download and decode Chainlist ``rpcs.json``."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, list):
        raise FeedError("Expected Chainlist data to be a JSON list of chain objects.")
    return data


def iter_rpc_urls(data: Iterable[Any]) -> Iterator[str]:
    """Yield raw RPC URL strings from Chainlist chain objects."""
    for chain in data:
        if not isinstance(chain, dict):
            continue
        rpcs = chain.get("rpc")
        if not isinstance(rpcs, list):
            continue
        for entry in rpcs:
            if isinstance(entry, str):
                yield entry
            elif isinstance(entry, dict) and isinstance(entry.get("url"), str):
                yield entry["url"]


def parse_ip_indicator(value: str) -> list[IPNetwork] | None:
    """Parse an IP, CIDR or ``start-end`` range. Returns None if not an IP indicator."""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        if "-" in text:
            start_s, end_s = (part.strip() for part in text.split("-", 1))
            start = ipaddress.ip_address(start_s)
            end = ipaddress.ip_address(end_s)
            if start.version != end.version or start > end:
                return None
            return list(ipaddress.summarize_address_range(start, end))
        return [ipaddress.ip_network(text, strict=False)]
    except ValueError:
        return None


def extract_host(raw: str) -> str | None:
    """Return the lowercase host (domain or IP) from a URL or bare indicator.

    Schemes, credentials, ports and paths are stripped. Localhost and templated
    hosts (e.g. ``${API_KEY}.example.com``) are skipped.
    """
    if not isinstance(raw, str):
        return None
    cleaned = raw.translate(_INVISIBLE_CHARS).strip()
    if not cleaned:
        return None

    if parse_ip_indicator(cleaned) is not None:
        return cleaned.strip("[]").lower()

    if "://" not in cleaned:
        cleaned = "https://" + cleaned
    try:
        host = urlparse(cleaned).hostname
    except ValueError:
        return None
    if not host:
        return None

    host = host.lower().rstrip(".")
    if not host or host == "localhost" or any(c in host for c in "${}"):
        return None
    return host


def normalize_domain(value: str) -> str | None:
    """Normalize a hostname: lowercase, strip ``*.``/trailing dot, IDNA (2008) to punycode.

    Returns None if the result is not a plausible hostname. Underscores are allowed
    here; vendor-specific filters decide whether to keep them.
    """
    host = value.strip().lower()
    while host.startswith("*."):
        host = host[2:]
    host = host.rstrip("./")
    if not host or "." not in host:
        return None

    labels = []
    for label in host.split("."):
        if not label:
            return None
        if not label.isascii():
            try:
                label = idna.alabel(label).decode("ascii")
            except idna.IDNAError:
                return None
        if not _LABEL_RE.match(label):
            return None
        labels.append(label)

    if not _TLD_RE.match(labels[-1]):
        return None
    return ".".join(labels)


def classify_indicators(raw_items: Iterable[str]) -> tuple[list[IPNetwork], list[str]]:
    """Route raw URLs/indicators to IP networks and normalized domains (unfiltered)."""
    networks: list[IPNetwork] = []
    domains: set[str] = set()
    for raw in raw_items:
        host = extract_host(raw)
        if host is None:
            continue
        parsed = parse_ip_indicator(host)
        if parsed is not None:
            networks.extend(parsed)
            continue
        domain = normalize_domain(host)
        if domain:
            domains.add(domain)
    return networks, sorted(domains)


# --------------------------------------------------------------------------- #
# Allowlist
# --------------------------------------------------------------------------- #


def parse_allowlist(lines: Iterable[str]) -> Allowlist:
    domains: set[str] = set()
    networks: list[IPNetwork] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = parse_ip_indicator(line)
        if parsed is not None:
            networks.extend(parsed)
            continue
        domain = normalize_domain(line)
        if domain:
            domains.add(domain)
    return Allowlist(frozenset(domains), tuple(networks))


def load_allowlist(path: Path) -> Allowlist:
    if not path.is_file():
        return Allowlist()
    return parse_allowlist(path.read_text(encoding="utf-8").splitlines())


# --------------------------------------------------------------------------- #
# IP processing
# --------------------------------------------------------------------------- #


def is_public_network(net: IPNetwork) -> bool:
    """True if the network is globally routable unicast space."""
    addr = net.network_address
    return (
        net.is_global
        and addr.is_global
        and not net.is_multicast
        and not net.is_reserved
        and not net.is_loopback
        and not net.is_link_local
        and not net.is_unspecified
        and not net.is_private
    )


def apply_ip_allowlist(
    networks: Iterable[IPNetwork], allowed: Iterable[IPNetwork]
) -> list[IPNetwork]:
    """Remove allowlisted space, carving allowed subnets out of larger blocks."""
    allowed = list(allowed)
    result: list[IPNetwork] = []
    pending = list(networks)
    while pending:
        net = pending.pop()
        for allow in allowed:
            if allow.version != net.version or not net.overlaps(allow):
                continue
            if net.subnet_of(allow):
                break
            pending.extend(net.address_exclude(allow))
            break
        else:
            result.append(net)
    return result


def collapse_ip_networks(networks: Iterable[IPNetwork]) -> list[IPNetwork]:
    """Collapse adjacent/overlapping networks per IP version, IPv4 first."""
    nets = list(networks)
    v4 = [n for n in nets if n.version == 4]
    v6 = [n for n in nets if n.version == 6]
    return list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))


def format_network(net: IPNetwork) -> str:
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def build_ip_entries(
    networks: Iterable[IPNetwork], allowlist: Allowlist | None = None
) -> list[str]:
    """Filter to public space, apply allowlist, collapse and format.

    Returns ``[EMPTY_IP_PLACEHOLDER]`` if nothing remains.
    """
    public = [n for n in networks if is_public_network(n)]
    if allowlist is not None:
        public = apply_ip_allowlist(public, allowlist.networks)
    entries = [format_network(n) for n in collapse_ip_networks(public)]
    return entries or [EMPTY_IP_PLACEHOLDER]


# --------------------------------------------------------------------------- #
# Domain processing
# --------------------------------------------------------------------------- #


def is_valid_paloalto_domain(domain: str) -> bool:
    return (
        "_" not in domain
        and len(domain) <= PAN_MAX_DOMAIN_LENGTH
        and all(len(label) <= PAN_MAX_LABEL_LENGTH for label in domain.split("."))
        and not domain.endswith((".", "/"))
    )


def is_valid_fortigate_domain(domain: str) -> bool:
    return len(domain) < FORTIGATE_MAX_LINE_LENGTH and not domain.endswith("/")


VENDOR_DOMAIN_FILTERS = {
    VENDOR_PALOALTO: is_valid_paloalto_domain,
    VENDOR_FORTIGATE: is_valid_fortigate_domain,
}


def build_domain_entries(
    domains: Iterable[str], vendor: str, allowlist: Allowlist | None = None
) -> list[str]:
    """Normalize, dedupe, allowlist and vendor-filter domains (exact hosts only).

    Raises FeedError if no domains remain.
    """
    allowed = allowlist.domains if allowlist else frozenset()
    is_valid = VENDOR_DOMAIN_FILTERS[vendor]
    result = set()
    for raw in domains:
        domain = normalize_domain(raw)
        if domain and domain not in allowed and is_valid(domain):
            result.add(domain)
    if not result:
        raise FeedError(f"No valid domains for {vendor}; refusing to write an empty feed.")
    return sorted(result)


# --------------------------------------------------------------------------- #
# Rendering and file updates
# --------------------------------------------------------------------------- #


def utc_timestamp(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    return now.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def render_feed(
    vendor: str, feed_type: str, entries: list[str], source: str, timestamp: str,
    chain_name: str | None = None, chain_id: int | None = None,
) -> str:
    header = [
        f"# Vendor: {vendor}",
        f"# Type: {feed_type}",
        f"# Source: {source}",
        f"# Last updated: {timestamp}",
    ]
    if chain_name is not None:
        header.append(f"# Chain: {chain_name} (ChainID: {chain_id})")
    return "\n".join(header + entries) + "\n"


def read_feed_entries(path: Path) -> list[str] | None:
    """Return indicator lines of an existing feed, or None if it does not exist."""
    if not path.is_file():
        return None
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def update_feed_file(
    spec: FeedSpec,
    entries: list[str],
    source: str = DEFAULT_URL,
    now: datetime | None = None,
) -> bool:
    """Write the feed only if its indicators changed. Returns True if written."""
    if read_feed_entries(spec.path) == entries:
        return False
    content = render_feed(
        spec.vendor, spec.feed_type, entries, source, utc_timestamp(now),
        spec.chain_name, spec.chain_id,
    )
    _atomic_write(spec.path, content)
    return True


def check_domain_drop(path: Path, new_count: int, max_drop_ratio: float) -> None:
    """Raise FeedError if the domain count shrinks by more than ``max_drop_ratio``."""
    existing = read_feed_entries(path)
    if not existing:
        return
    drop = (len(existing) - new_count) / len(existing)
    if drop > max_drop_ratio:
        raise FeedError(
            f"{path}: domain count would drop from {len(existing)} to {new_count} "
            f"({drop:.0%} > {max_drop_ratio:.0%}); aborting."
        )


def feed_specs(output_dir: Path) -> dict[str, FeedSpec]:
    return {
        "paloalto_ips": FeedSpec(output_dir / "paloalto" / "ips.txt", VENDOR_PALOALTO, TYPE_IPS),
        "paloalto_domains": FeedSpec(
            output_dir / "paloalto" / "domains.txt", VENDOR_PALOALTO, TYPE_DOMAINS
        ),
        "fortigate_ips": FeedSpec(output_dir / "fortigate" / "ips.txt", VENDOR_FORTIGATE, TYPE_IPS),
        "fortigate_domains": FeedSpec(
            output_dir / "fortigate" / "domains.txt", VENDOR_FORTIGATE, TYPE_DOMAINS
        ),
    }


def chain_feed_specs(output_dir: Path) -> dict[str, FeedSpec]:
    specs = feed_specs(output_dir)
    for chain in CHAINS:
        for folder, vendor in (("paloalto", VENDOR_PALOALTO), ("fortigate", VENDOR_FORTIGATE)):
            for suffix, feed_type in (("ip", TYPE_IPS), ("domain", TYPE_DOMAINS)):
                key = f"{folder}_{chain.prefix}_{suffix}"
                specs[key] = FeedSpec(
                    output_dir / folder / f"{chain.prefix}_{suffix}.txt",
                    vendor, feed_type, chain.name, chain.chain_id,
                )
    return specs


def generate_feed_entries(
    raw_items: Iterable[str], allowlist: Allowlist | None = None
) -> dict[str, list[str]]:
    """Build entries for all four feeds. Raises FeedError if no domains are found."""
    networks, domains = classify_indicators(raw_items)
    if not domains:
        raise FeedError("No domains extracted from source data; aborting.")
    ip_entries = build_ip_entries(networks, allowlist)
    return {
        "paloalto_ips": ip_entries,
        "paloalto_domains": build_domain_entries(domains, VENDOR_PALOALTO, allowlist),
        "fortigate_ips": ip_entries,
        "fortigate_domains": build_domain_entries(domains, VENDOR_FORTIGATE, allowlist),
    }


def update_feeds(
    raw_items: Iterable[str],
    output_dir: Path = REPO_ROOT,
    allowlist: Allowlist | None = None,
    source: str = DEFAULT_URL,
    max_drop_ratio: float = MAX_DOMAIN_DROP_RATIO,
    now: datetime | None = None,
) -> dict[str, bool]:
    """Generate and write all feeds. Nothing is written if any safety check fails."""
    entries = generate_feed_entries(raw_items, allowlist)
    specs = feed_specs(output_dir)
    return write_prepared_feeds(specs, entries, source, max_drop_ratio, now)


def write_prepared_feeds(
    specs: dict[str, FeedSpec],
    entries: dict[str, list[str]],
    source: str,
    max_drop_ratio: float,
    now: datetime | None,
) -> dict[str, bool]:
    """Run all drop checks before replacing any file."""
    for key, spec in specs.items():
        if spec.feed_type == TYPE_DOMAINS:
            check_domain_drop(spec.path, len(entries[key]), max_drop_ratio)
    return {
        key: update_feed_file(spec, entries[key], source, now) for key, spec in specs.items()
    }


def update_chainlist_feeds(
    data: list[Any],
    output_dir: Path = REPO_ROOT,
    allowlist: Allowlist | None = None,
    source: str = DEFAULT_URL,
    max_drop_ratio: float = MAX_DOMAIN_DROP_RATIO,
    now: datetime | None = None,
) -> dict[str, bool]:
    """Prepare and validate all aggregate and per-chain feeds before writing."""
    entries = generate_feed_entries(iter_rpc_urls(data), allowlist)
    for chain in CHAINS:
        records = [
            record for record in data
            if isinstance(record, dict)
            and type(record.get("chainId")) is int
            and record["chainId"] == chain.chain_id
        ]
        if not records:
            raise FeedError(f"Missing {chain.name} (ChainID {chain.chain_id}); aborting.")
        try:
            scoped = generate_feed_entries(iter_rpc_urls(records), allowlist)
        except FeedError as exc:
            raise FeedError(f"{chain.name} (ChainID {chain.chain_id}): {exc}") from exc
        for folder in ("paloalto", "fortigate"):
            for suffix, aggregate_suffix in (("ip", "ips"), ("domain", "domains")):
                entries[f"{folder}_{chain.prefix}_{suffix}"] = scoped[f"{folder}_{aggregate_suffix}"]
    return write_prepared_feeds(
        chain_feed_specs(output_dir), entries, source, max_drop_ratio, now
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=DEFAULT_URL, help="Chainlist rpcs.json URL")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT, help="Repository root")
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    parser.add_argument("--timeout", type=int, default=60, help="HTTP timeout in seconds")
    parser.add_argument(
        "--max-drop-ratio",
        type=float,
        default=MAX_DOMAIN_DROP_RATIO,
        help="Abort if a domain feed shrinks by more than this fraction (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    try:
        data = fetch_chainlist_data(args.url, args.timeout)
        changed = update_chainlist_feeds(
            data,
            output_dir=args.output_dir,
            allowlist=load_allowlist(args.allowlist),
            source=args.url,
            max_drop_ratio=args.max_drop_ratio,
        )
    except Exception as exc:  # noqa: BLE001 - any failure must leave feeds untouched
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    specs = chain_feed_specs(args.output_dir)
    for key, was_changed in changed.items():
        count = len(read_feed_entries(specs[key].path) or [])
        status = "updated" if was_changed else "unchanged"
        print(f"{specs[key].path.relative_to(args.output_dir)}: {count} entries ({status})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
