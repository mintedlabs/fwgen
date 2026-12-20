# fwgen

fwgen renders one host's complete nftables ruleset from a small TOML data file. The data
file says what the host accepts, forwards and translates; fwgen writes the rest (the chain
skeleton, connection tracking, ICMP, logging, per-source rate limits) the same way on every
host, and validates the file strictly so a typo cannot silently widen a rule.

The output is written as `nft list ruleset` prints it (tabs, quoted interface names, sorted
set elements, a range that is exactly a prefix written as the prefix), so the rendered file
and the loaded ruleset can be compared line for line.

## Install

```sh
go install github.com/mintedlabs/fwgen/cmd/fwgen@latest
```

Or download a release archive (`fwgen_<version>_<os>_<arch>.tar.gz`, linux and darwin,
amd64 and arm64) from the GitHub releases page and check it against `SHA256SUMS`.

## Usage

```sh
fwgen [-o FILE] HOST.toml   # print the ruleset, or write it to FILE (mode 0600)
fwgen -version
```

Load the result with `nft -f FILE`. A load replaces fwgen's table whole and touches no
other table. fwgen exits with status 2 and a message naming the file and the offending
entry when the data is invalid.

## The ruleset

Every rendered ruleset has the same shape. These parts are fixed by design and have no
configuration:

- **One table of its own, `inet host`.** The ruleset starts with `destroy table inet host`
  and never flushes the whole ruleset, because other tools (podman/netavark, Incus,
  libvirt, Tailscale, ...) keep tables of their own that must survive a reload. A drop in
  this table cannot be overridden by another table's accept: every base chain on a hook
  runs. The output carries no comments; the reasons for each rule belong in the data
  file.
- **`chain input`, policy drop:** loopback, established and related traffic, `ct state
  invalid` dropped, ICMP (per `icmp`), DHCP/DHCPv6 replies when `dhcp = true`, then
  `jump allow`, which holds the `[[input]]` rules in file order. Anything not accepted is
  logged (`nft host drop: `, at most 3/minute, burst 10) and dropped.
- **`chain forward`, default drop:** forwarded packets pass only as replies (established,
  related), as the IPv4 ICMP errors and echo requests ufw forwarded, or by a `[[route]]`
  in `chain route_allow`. Everything else is logged (`nft host forward drop: `) and
  dropped. This holds on every host, including ones that do not forward today, so a host
  that later turns forwarding on (a container bridge, a VPN client, a hypervisor) does not
  silently become a router. Routes match addresses after DNAT, whether fwgen's own
  `prerouting` chain or another table applied it. With `clamp_mss = true` the forward
  chain first sets the MSS of every forwarded TCP SYN to its route's MTU.
- **Automatic SSH rate limit.** Every `[[input]]` rule that accepts TCP port 22 from any
  source (no `from`) and states no `limit` gets SSH's own limit, as ufw's `limit` did: a
  per-source bucket of 5 new connections refilled at 10 per minute, in the dynamic sets
  `ssh_v4` and `ssh_v6`, which all such rules share. Such a rule must be `proto = "tcp"`
  with `ports = [22]` alone, or state a `limit`. SSH restricted to listed sources is not
  limited unless its rule states a `limit`.
- **Per-source limits.** A rule with a `limit` gets one token bucket per source address,
  in dynamic sets of its own named `input_<n>_v4`/`_v6` or `route_<n>_v4`/`_v6` (`n` is
  the rule's position in the file, from 1), only for the address families the rule can
  match. Packets over the limit are dropped ahead of the rule's accept. The meter sits
  after the accept of established traffic, so it counts each new TCP connection's SYN and
  every packet of a UDP flow until its first reply. A source quiet for as long as its
  bucket takes to refill (rounded up to whole units of the rate) is forgotten.
- **NAT chains only when used:** `chain prerouting` (dstnat) when there are `[[dnat]]`
  entries, `chain postrouting` (srcnat) when there are `[[masquerade]]` entries, and
  `chain postrouting_keep` (priority srcnat - 10) when there are `[[keep_source]]` entries.
  DNAT and keep_source are IPv4 only.

## Data file reference

A key fwgen does not know is an error, as is a value of the wrong type. Validation
reports the first problem with its position, e.g. `input rule 2: from: 10.0.0.1/24 has
host bits set: write 10.0.0.0/24`.

### Top-level keys

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `icmp` | string | none, **required** | `"all"` or `"ufw"` (below) |
| `dhcp` | bool | `false` | accept DHCP (UDP 67 → 68) and DHCPv6 (UDP 547 → 546, link-local to link-local) server replies, for a host that takes its address by DHCP |
| `clamp_mss` | bool | `false` | clamp the MSS of forwarded TCP SYNs to the route's MTU |
| `[[input]]` | array of rules | empty | what the host accepts, matched in file order |
| `[[route]]` | array of rules | empty | what the host forwards, matched in file order |
| `[[masquerade]]` | array | empty | source NAT to the outgoing interface's address |
| `[[dnat]]` | array | empty | destination NAT of IPv4 traffic arriving on an interface |
| `[[keep_source]]` | array | empty | keep an IPv4 source from being rewritten by another table's source NAT |

`icmp` values:

- `"all"`: accept every ICMP and ICMPv6 type.
- `"ufw"`: accept what ufw's `before.rules` and `before6.rules` accepted on input: ICMP
  destination-unreachable, source-quench, echo-request, time-exceeded,
  parameter-problem; ICMPv6 destination-unreachable, packet-too-big, time-exceeded,
  parameter-problem, echo-request; neighbour discovery (router and neighbour
  solicit/advert) only with hop limit 255; multicast listener discovery only from
  `fe80::/10`.

### `[[input]]` and `[[route]]` rules

Each rule is one accept. Every key it sets must match; a key left out matches anything.

| Key | Type | Meaning |
|-----|------|---------|
| `in` | string | interface the packet arrives on |
| `out` | string | interface a forwarded packet leaves by; `[[route]]` only |
| `from` | array of strings | source addresses; empty means any source |
| `to` | array of strings | destination addresses |
| `proto` | string | `"tcp"`, `"udp"`, `"tcp+udp"` or `"vrrp"` |
| `ports` | array of integers | destination ports, 1 to 65535 |
| `limit` | table | per-source rate limit on new connections: `{ rate = "...", burst = n }` |

Rules:

- A rule must match something: a rule with no keys is refused (it would accept
  everything).
- `proto` and `ports` are set together, except `"vrrp"` (IP protocol 112, keepalived's
  adverts), which takes no ports and is IPv4 only.
- A port may not be listed twice. Ports are rendered sorted.
- `out` on an `[[input]]` rule is refused: packets addressed to the host leave by no
  interface.
- Interface names: 1 to 15 characters from `A-Z a-z 0-9 _ . @ + -`.
- Addresses (`from`, `to`) are single addresses (`192.0.2.1`), prefixes (`192.0.2.0/24`,
  host bits must be zero) or ranges `"A-B"` (both ends included, first not above last).
  One list is all IPv4 or all IPv6, and `from` and `to` of one rule are in the same
  family. Entries may not overlap, and a range may not touch an adjacent entry (write
  them as one range), since nft would merge them. Zones (`%eth0`) and IPv4-mapped IPv6
  addresses are refused. A `/32` or `/128`, or a range that is exactly one address or
  prefix, is written the way nft lists it.
- `limit.rate` is `"<n>/second"`, `"<n>/minute"` or `"<n>/hour"` with `n` ≥ 1;
  `limit.burst` is required, 1 to 4294967295. On an input rule accepting SSH from any
  source, a `limit` replaces the automatic SSH limit.

### `[[masquerade]]`

| Key | Type | Meaning |
|-----|------|---------|
| `from` | array of strings | **required**: forwarded sources to rewrite |
| `to` | array of strings | optional: only traffic to these destinations, same family as `from` |
| `out` | string | **required**: interface whose address becomes the source |

### `[[dnat]]` (IPv4 only)

One rule per protocol is rendered, since nft rewrites a port only after a match on a
single transport protocol. A DNAT entry forwards nothing by itself: the rewritten packet
still needs a `[[route]]` naming its new destination, and its replies come back through
this host only if the destination routes them here or a `[[masquerade]]` rewrites their
source.

| Key | Type | Meaning |
|-----|------|---------|
| `in` | string | **required**: interface the packet arrives on |
| `to` | string | one IPv4 address the packet is sent to; empty means any of the host's own addresses on `in` (`fib daddr . iif type local`), so traffic routed through the host is never rewritten |
| `proto` | string | **required**: `"tcp"`, `"udp"` or `"tcp+udp"` |
| `port` | integer | **required**: destination port, 1 to 65535 |
| `dest` | string | **required**: IPv4 address to rewrite the destination to |
| `dest_port` | integer | port to rewrite to, 1 to 65535; `0` or unset keeps `port` |

### `[[keep_source]]` (IPv4 only)

Maps a source to itself at priority srcnat - 10, ahead of every other srcnat chain.
Netfilter sets a connection's source NAT once and the first mapping wins, so another
table's masquerade (for example a hypervisor's NAT bridge) leaves this source alone. It
forwards nothing by itself: the traffic still needs a `[[route]]`.

| Key | Type | Meaning |
|-----|------|---------|
| `from` | string | **required**: one IPv4 address whose source is kept |
| `to` | array of strings | **required**: IPv4 destinations |
| `out` | string | interface the traffic leaves by; empty means any |

## Example

A WireGuard gateway in front of a private network
(`firewall/testdata/router.toml`; more examples beside it):

```toml
# A WireGuard gateway in front of a private network: peers on wg0 (192.168.1.0/24) reach
# services on the LAN (eth1, 10.0.0.0/24), and the LAN reaches the Internet on eth0.
icmp = "all"
clamp_mss = true

# WireGuard from anywhere, limited per source.
[[input]]
in = "eth0"
proto = "udp"
ports = [51820]
limit = { rate = "10/second", burst = 20 }

# SSH from any source on the tunnel, under the automatic limit.
[[input]]
in = "wg0"
proto = "tcp"
ports = [22]

# keepalived's adverts from the LAN's routers.
[[input]]
in = "eth1"
from = ["10.0.0.3", "10.0.0.2"]
proto = "vrrp"

# The LAN goes out to the Internet.
[[route]]
in = "eth1"
out = "eth0"
from = ["10.0.0.0/24"]

# Tunnel peers reach the resolver and the LAN's web servers.
[[route]]
in = "wg0"
out = "eth1"
from = ["192.168.1.0/24"]
to = ["10.0.0.53"]
proto = "tcp+udp"
ports = [53]

[[route]]
in = "wg0"
out = "eth1"
from = ["192.168.1.0/24"]
to = ["10.0.0.10-10.0.0.19"]
proto = "tcp"
ports = [443, 80]

# A few peers reach the whole LAN, with a limit on their new connections.
[[route]]
in = "wg0"
out = "eth1"
from = ["192.168.1.10-192.168.1.20"]
limit = { rate = "100/second", burst = 200 }

# IPv6 from the tunnel to the Internet.
[[route]]
in = "wg0"
out = "eth0"
from = ["2001:db8:10::/64"]

# Port forwards on the public address: HTTPS to a LAN web server, and a second SSH port to
# the router behind it.
[[dnat]]
in = "eth0"
to = "203.0.113.1"
proto = "tcp"
port = 443
dest = "10.0.0.10"

[[dnat]]
in = "eth0"
to = "203.0.113.1"
proto = "tcp"
port = 2222
dest = "10.0.0.2"
dest_port = 22

# DNS sent to any of the gateway's addresses on wg0 goes to the resolver.
[[dnat]]
in = "wg0"
proto = "tcp+udp"
port = 53
dest = "10.0.0.53"

# The routes name the addresses after DNAT.
[[route]]
in = "eth0"
out = "eth1"
to = ["10.0.0.10"]
proto = "tcp"
ports = [443]

[[route]]
in = "eth0"
out = "eth1"
to = ["10.0.0.2"]
proto = "tcp"
ports = [22]

# The LAN leaves with the public address; tunnel peers reach the LAN with the gateway's,
# since the LAN does not route the tunnel back.
[[masquerade]]
from = ["10.0.0.0/24"]
out = "eth0"

[[masquerade]]
from = ["192.168.1.0/24"]
to = ["10.0.0.53", "10.0.0.10-10.0.0.19"]
out = "eth1"
```

`fwgen router.toml` prints:

```
destroy table inet host

table inet host {
	set input_1_v4 {
		type ipv4_addr
		size 65535
		flags dynamic,timeout
		timeout 2s
	}

	set input_1_v6 {
		type ipv6_addr
		size 65535
		flags dynamic,timeout
		timeout 2s
	}

	set ssh_v4 {
		type ipv4_addr
		size 65535
		flags dynamic,timeout
		timeout 1m
	}

	set ssh_v6 {
		type ipv6_addr
		size 65535
		flags dynamic,timeout
		timeout 1m
	}

	set route_4_v4 {
		type ipv4_addr
		size 65535
		flags dynamic,timeout
		timeout 2s
	}

	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		meta l4proto { icmp, ipv6-icmp } accept
		jump allow
		limit rate 3/minute burst 10 packets log prefix "nft host drop: " level info
	}

	chain allow {
		iifname "eth0" udp dport 51820 update @input_1_v4 { ip saddr limit rate over 10/second burst 20 packets } drop
		iifname "eth0" udp dport 51820 update @input_1_v6 { ip6 saddr limit rate over 10/second burst 20 packets } drop
		iifname "eth0" udp dport 51820 accept
		iifname "wg0" tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop
		iifname "wg0" tcp dport 22 update @ssh_v6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop
		iifname "wg0" tcp dport 22 accept
		iifname "eth1" ip saddr { 10.0.0.2, 10.0.0.3 } ip protocol 112 accept
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		tcp flags syn tcp option maxseg size set rt mtu
		jump forward_allow
	}

	chain forward_allow {
		ct state established,related accept
		icmp type { destination-unreachable, source-quench, echo-request, time-exceeded, parameter-problem } accept
		jump route_allow
		limit rate 3/minute burst 10 packets log prefix "nft host forward drop: " level info
		drop
	}

	chain route_allow {
		iifname "eth1" oifname "eth0" ip saddr 10.0.0.0/24 accept
		iifname "wg0" oifname "eth1" ip saddr 192.168.1.0/24 ip daddr 10.0.0.53 meta l4proto { tcp, udp } th dport 53 accept
		iifname "wg0" oifname "eth1" ip saddr 192.168.1.0/24 ip daddr 10.0.0.10-10.0.0.19 tcp dport { 80, 443 } accept
		iifname "wg0" oifname "eth1" ip saddr 192.168.1.10-192.168.1.20 update @route_4_v4 { ip saddr limit rate over 100/second burst 200 packets } drop
		iifname "wg0" oifname "eth1" ip saddr 192.168.1.10-192.168.1.20 accept
		iifname "wg0" oifname "eth0" ip6 saddr 2001:db8:10::/64 accept
		iifname "eth0" oifname "eth1" ip daddr 10.0.0.10 tcp dport 443 accept
		iifname "eth0" oifname "eth1" ip daddr 10.0.0.2 tcp dport 22 accept
	}

	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "eth0" ip daddr 203.0.113.1 tcp dport 443 dnat ip to 10.0.0.10
		iifname "eth0" ip daddr 203.0.113.1 tcp dport 2222 dnat ip to 10.0.0.2:22
		iifname "wg0" fib daddr . iif type local tcp dport 53 dnat ip to 10.0.0.53
		iifname "wg0" fib daddr . iif type local udp dport 53 dnat ip to 10.0.0.53
	}

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.0.0.0/24 oifname "eth0" masquerade
		ip saddr 192.168.1.0/24 ip daddr { 10.0.0.10-10.0.0.19, 10.0.0.53 } oifname "eth1" masquerade
	}
}
```

## Development

```sh
go test ./...
go test ./firewall -update   # regenerate testdata/*.nft after a deliberate change
```

## License

MIT, see [LICENSE](LICENSE).
