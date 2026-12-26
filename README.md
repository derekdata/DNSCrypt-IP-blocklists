# DNSCrypt IP blocklists

Generate IPv4/IPv6 blocklists for public DNSCrypt resolvers **and anonymized
DNSCrypt relays**. Python 3.10+ and its standard library are the only runtime
and test dependencies. No pip installs, dig, jq, DNS lookups, endpoint probes,
or subprocesses are needed. Two HTTPS requests download the v3 Markdown lists;
stamp decoding and deduplication happen in one process.

Inspired by the output conventions of
[dibdot/DoH-IP-blocklists](https://github.com/dibdot/DoH-IP-blocklists).
This is an independent implementation, not a copy of its lookup script.

## Run

From this directory:

```sh
python3 dnscrypt_lookup.py
python3 -m unittest discover -s tests -v
```

Write elsewhere with `--output-dir /path/to/lists`. For an offline build or a
pinned upstream snapshot:

```sh
python3 dnscrypt_lookup.py \
  --resolvers /path/to/public-resolvers.md \
  --relays /path/to/relays.md \
  --output-dir /path/to/lists
```

The source flags also accept HTTPS URLs, including raw URLs pinned to a Git
commit. Defaults track these two files:

- [v3/public-resolvers.md](https://github.com/DNSCrypt/dnscrypt-resolvers/blob/master/v3/public-resolvers.md)
- [v3/relays.md](https://github.com/DNSCrypt/dnscrypt-resolvers/blob/master/v3/relays.md)

The generator selects DNSCrypt resolver stamps (`0x01`) and DNSCrypt relay
stamps (`0x81`). Other known protocols, including DoH and ODoH, are excluded.
Every stamp under each heading is processed, not just the first. Omitted
ports default to 443 for both roles, matching upstream clients and deployed
relay stamps. See the [stamp specification](https://dnscrypt.info/stamps-specifications/)
and [upstream decoder](https://github.com/jedisct1/go-dnsstamps/blob/master/dnsstamps.go).

## Outputs

The primary IP lists combine both roles. All filenames use `dnscrypt-` in place
of `doh-`; their text/JSON shapes match the DoH repository's conventions.

| Files | Content |
| --- | --- |
| `dnscrypt-ipv4.txt`, `dnscrypt-ipv6.txt` | One canonical IP per line, followed by `#` and sorted, aggregated upstream entry names |
| `dnscrypt-ipv4.json`, `dnscrypt-ipv6.json` | Arrays of IP strings, without comments or ports |
| `dnscrypt-domains_overall.txt` | Sorted unique DNSCrypt provider names from resolver stamps |
| `dnscrypt-domains.txt`, `dnscrypt-domains.json` | The same provider names, as lines / a JSON array |
| `dnscrypt-domains_abandoned.txt`, `.json` | Empty compatibility outputs; availability is not measured |
| `dnscrypt-ipv4_confirmed.txt`, `.json`, `dnscrypt-ipv6_confirmed.txt`, `.json` | Empty compatibility subsets; no service has been actively confirmed |
| `dnscrypt-endpoints.json` | Inventory with role, upstream name, IP, port, and provider (null for relays) |
| `dnscrypt-ports.txt`, `dnscrypt-ports.json` | Numerically sorted unique ports across resolvers and relays, one per line / a JSON array of integers; refreshed on every rebuild |
| `dnscrypt-sources.json` | Source URLs/paths, SHA-256 hashes, counts, and explicit availability/signature verification flags |

**Domain semantics differ from DoH:** a DNSCrypt provider name is a protocol
identity, often starting with `2.dnscrypt-cert.`. It is not necessarily a
resolvable A/AAAA hostname or a website, and must not be used to discover
additional blocklist addresses. Relays have no provider/hostname field in
their stamps; no domains are invented from their descriptions or names.
The domain lists reflect listed providers, not tested active providers.
Empty abandoned/confirmed files mean **not measured**, not healthy/unhealthy.

IPv4 is sorted numerically; canonical IPv6 is sorted lexically, following the
reference repository. Duplicate IPs across names, ports, and roles appear only
once in the IP lists; the companion inventory preserves those distinctions.
Exact duplicate inventory records are removed.

## Validation and publication behavior

- Both sources must contain at least one selected endpoint. Malformed selected
  stamps, unknown protocol identifiers, truncated fields, invalid key lengths,
  invalid ports, hostnames in place of literal IPs, and nonpublic/scoped
  addresses fail the rebuild with a nonzero exit.
- Each download has a 30-second socket timeout and a 4 MiB size limit. HTTPS is
  required for remote sources. There are no automatic retries or parallel probes.
- Both sources are downloaded and validated, and every output is staged, before
  any published file is replaced. Fetch/parse failures preserve previous lists.
- Files are individually replaced atomically, and byte-identical files are not
  rewritten. The entire directory is not a single atomic transaction: an I/O
  failure during replacement can leave mixed local files. GitHub publishes all
  successful changes together in one commit; a failed step does not commit.
- Output contains no build timestamp, so unchanged inputs produce no daily diff.
  Source hashes record exact content identity, not authenticity. Downloads use
  HTTPS; Minisign verification is not implemented and is marked false in metadata.

These lists cover advertised public endpoints, not private servers or every
possible DNSCrypt service. An upstream listing does not establish liveness.
The generator intentionally avoids reachability filtering so a transient probe
failure cannot remove a listed endpoint from the blocklist.

For banIP, the first text column is suitable for a `feed 1` rule. Choose the
outbound direction. IP-only blocking applies to other services sharing an IP;
restricting ports needs deliberate policy, since DNSCrypt uses more than 443.
Use the inventory for exact IP/port combinations rather than assuming that a
single global port list represents every endpoint accurately.

If the banIP maintainer prefers a protocol/port restriction, the current port
union can be expressed as:

```json
"flag": "tcp udp 443 1443 4343 5353 5443 8443 50443"
```

The generated `dnscrypt-ports.txt` and `dnscrypt-ports.json` files track the
current unique ports across both roles. A static banIP flag must be updated
if that list changes; banIP does not automatically import it. This flag applies
the port union to every listed IP rather than individual endpoint combinations.

## Daily GitHub Actions rebuild

Place this directory's contents at the root of a GitHub repository, including
`.github/workflows/rebuild.yml`. The workflow runs daily at **04:23 UTC** and
can be started manually. GitHub schedules are best effort and run on the
default branch; they may be delayed.

The job uses the runner's Python via setup-python, installs no packages, runs
tests, rebuilds the lists, verifies the generated files, and commits only changed
`dnscrypt-*.txt` / `dnscrypt-*.json` files on the default branch. Pull requests
run tests only. The job has a five-minute limit and serializes runs per branch.
Repository settings and branch rules must allow the workflow token to push;
otherwise the commit/push step fails visibly without bypassing branch rules.

## Verification

Tests exercise known upstream stamp vectors, multiple stamps per entry,
IPv6 normalization, default and nonstandard ports, mixed-protocol filtering,
deduplication, deterministic ordering, exact text/JSON formats, failure
preservation, bounded input, and byte-identical repeat builds. If published
lists are present, tests also check every generated list against the inventory.

The included live rebuild produced 357 resolver inventory records and 281 relay
inventory records, with 193 unique IPv4 and 172 unique IPv6 addresses. Counts
can change upstream. The companion source metadata records the downloaded hashes.
