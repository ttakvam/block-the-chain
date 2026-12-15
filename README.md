# block-the-chain

Firewall blocklists of public blockchain JSON-RPC endpoints. They help block
"EtherHiding"-style malware that fetches payloads or C2 configuration from smart
contracts via public RPC nodes.

Feeds are generated from [Chainlist](https://chainlist.org) (`https://chainlist.org/rpcs.json`)
and published in formats for:

| Vendor | IPs | Domains |
| --- | --- | --- |
| Palo Alto Networks PAN-OS (External Dynamic Lists) | [`paloalto/ips.txt`](paloalto/ips.txt) | [`paloalto/domains.txt`](paloalto/domains.txt) |
| Fortinet FortiGate (External Connector threat feeds) | [`fortigate/ips.txt`](fortigate/ips.txt) | [`fortigate/domains.txt`](fortigate/domains.txt) |

A GitHub Actions workflow regenerates the feeds daily (00:00 UTC) after the unit
tests pass. It commits only when the indicators change.

> **Before blocking:** these lists include popular, legitimate RPC providers. Blocking
> them breaks wallets, dApps and developer tooling that use those endpoints. Use
> [`allowlist.txt`](allowlist.txt) or firewall exceptions where needed.

## Feed URLs

Point the firewall at these raw GitHub URLs:

```text
https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/ips.txt
https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/domains.txt
https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/ips.txt
https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/domains.txt
```

Firewalls fetch these URLs without authentication, so they work only while the repository is
public.

The four URLs above cover **all chains**. The following additional feeds select
RPCs by numeric ChainID; each link points to a raw feed on `main`.

| Chain | ChainID | Palo Alto Networks | FortiGate |
| --- | ---: | --- | --- |
| Polygon | 137 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/polygon_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/polygon_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/polygon_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/polygon_ip.txt) |
| Ethereum Sepolia | 11155111 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/ethereum_sepolia_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/ethereum_sepolia_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/ethereum_sepolia_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/ethereum_sepolia_ip.txt) |
| BNB Smart Chain testnet | 97 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/bnb_testnet_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/bnb_testnet_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/bnb_testnet_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/bnb_testnet_ip.txt) |
| BNB Smart Chain | 56 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/bnb_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/bnb_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/bnb_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/bnb_ip.txt) |
| Ethereum | 1 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/ethereum_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/ethereum_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/ethereum_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/ethereum_ip.txt) |
| Base | 8453 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/base_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/base_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/base_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/base_ip.txt) |
| Arbitrum One | 42161 | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/arbitrum_one_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/paloalto/arbitrum_one_ip.txt) | [Domains](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/arbitrum_one_domain.txt), [IPs](https://raw.githubusercontent.com/ttakvam/block-the-chain/main/fortigate/arbitrum_one_ip.txt) |

Endpoints can be shared across chains; a chain-specific feed does not guarantee
chain-exclusive blocking. Blocking a shared endpoint can affect other chains.

## Feed format

All feeds use UTF-8 and LF line endings, with one indicator per line. Comments appear only
in the header, start at column 0 with `#`, and are never inline:

```text
# Vendor: Palo Alto Networks
# Type: Domains
# Source: https://chainlist.org/rpcs.json
# Last updated: 2026-01-01 00:00:00 UTC
example-rpc.com
rpc.example.org
```

### Common processing

- The pipeline reads every `rpc` entry, whether it's a plain string or `{"url": ...}`. It strips schemes,
  credentials, ports, paths, query strings and trailing dots. Hostnames are lowercased and IDNs
  are converted to punycode (IDNA 2008).
- It skips `localhost` and templated hosts such as `${API_KEY}.example.com`.
- IP addresses go to `ips.txt`, and hostnames go to `domains.txt`.
- Domains are exact hosts. A leading `*.` is stripped. The pipeline sorts and dedupes them but
  **does not collapse subdomains**, so `sub.evil.com` and `evil.com` are both listed.
- Only globally routable IPs are kept. Private, loopback, link-local, multicast, reserved,
  unspecified, shared (CGNAT) and documentation ranges are dropped. IPv4 and IPv6 addresses,
  CIDRs and `start-end` ranges are accepted. Ranges are summarized to CIDRs, and the
  result is collapsed per IP version.
- [`allowlist.txt`](allowlist.txt) entries (exact domains, IPs, CIDRs or ranges) are removed
  from all feeds.

### Vendor-specific rules

| Rule | PAN-OS | FortiGate |
| --- | --- | --- |
| Underscores (`_`) in hostnames | dropped | kept |
| Max length | 255 chars total, 63 per label | entry must be < 511 chars (`FORTIGATE_MAX_LINE_LENGTH`) |
| Trailing `.` or `/` | never emitted | never emitted |

The FortiGate 511-character limit is a conservative assumption. **It has not been verified**
against Fortinet documentation.

### Safety checks

The pipeline validates every feed before it writes any file. If a check fails,
`update_feeds.py` exits non-zero and **leaves all existing feeds untouched**:

- The Chainlist download fails or returns invalid JSON.
- No domains can be extracted.
- A selected chain is missing or has no usable domains for either vendor.
- Any full or chain-specific domain feed would shrink by more than 50% compared with its existing file.
  Override this with `--max-drop-ratio`, for example `--max-drop-ratio 1.0` to disable the check.

These checks prevent any feed from being written on validation failure. Replacement is
atomic per file, but a disk error during writing can leave a partially updated set.

An IP list may be empty. In that case it contains the placeholder `0.0.0.0/32`, so the
firewall still has a valid list to import.

A feed file, including its `Last updated` timestamp, is rewritten only when its indicators
change.

## Firewall configuration

### Palo Alto Networks PAN-OS

1. **Objects > External Dynamic Lists > Add**
   - `paloalto/domains.txt`: Type **Domain List**. Reference the EDL in an
     **Anti-Spyware** profile under **DNS Policies** (action `sinkhole` or `block`), and attach
     the profile to the relevant security rules.
     - Entries are exact hosts. Enabling **Automatically expand to include subdomains** is
       optional. It also matches subdomains, but it doubles the entry count toward platform limits.
   - `paloalto/ips.txt`: Type **IP List**. Use the EDL as a source or destination address in a
     security policy rule with action `deny`/`drop`.
2. Set the repeat interval to **Daily** or **Hourly**, and use the raw GitHub URL as the source.

PAN-OS documents only inline IP-list comments (`<ip> <comment>`). Full-line `#` header
comments are generally ignored or reported as invalid entries. **This was not verified on a
live firewall.** Check **List Entries and Exceptions** after the first import.

### Fortinet FortiGate

1. **Security Fabric > External Connectors > Create New > Threat Feeds**
   - `fortigate/domains.txt`: **Domain Name**. The feed appears as a **Remote Category** in a
     **DNS Filter** profile. Set it to `Block` or `Redirect to Block Portal`.
   - `fortigate/ips.txt`: **IP Address**. Use it as a source or destination address in a firewall
     policy with action `DENY`.
2. Use the raw GitHub URL as the URI and set the refresh rate.

FortiGate domain threat feeds match **exact entries only**. To match subdomains,
an entry needs an explicit `*.domain` wildcard, which this project intentionally does not emit.

## Development

Requires Python 3.11 or later.

```bash
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt

# Run tests (no network access needed)
.venv/bin/python -m unittest discover -s tests -v

# Regenerate feeds
.venv/bin/python update_feeds.py [--max-drop-ratio 0.5] [--allowlist allowlist.txt]
```

On macOS, the python.org installers ship without a CA bundle. If the download fails with
`CERTIFICATE_VERIFY_FAILED`, either run `Install Certificates.command` from the Python
folder, or set `SSL_CERT_FILE=/etc/ssl/cert.pem` for the run.

The `.github/workflows/update-feeds.yml` workflow behaves as follows:

- **`test`** runs on every trigger: daily schedule, manual dispatch, and push or pull request to `main`
  that touches Python, requirements, allowlist or workflow files.
- **`update`** runs after `test` only on schedule or manual dispatch. It regenerates all 32 feeds,
  commits `chore(feeds): update PAN-OS and FortiGate blocklists` if `paloalto/` or
  `fortigate/` changed, and pushes to `main`.

## Credits

- RPC endpoint data: [Chainlist](https://chainlist.org) (`https://chainlist.org/rpcs.json`).
- Extraction approach modeled on ForensicITGuy's
  [etherhiding-list](https://github.com/ForensicITGuy/etherhiding-list)
  ([`update_domains.py`](https://raw.githubusercontent.com/ForensicITGuy/etherhiding-list/refs/heads/main/update_domains.py)).
