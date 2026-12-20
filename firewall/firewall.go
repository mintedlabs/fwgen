// Package firewall renders one host's complete nftables ruleset from a small data file,
// conventionally named firewall.toml.
//
// The ruleset is one table of our own, inet host, and nothing else. It starts with
// `destroy table inet host`, so a load replaces the previous version whole, and it never
// flushes the ruleset, because podman (netavark), Incus, libvirt and Tailscale keep tables
// of their own that must survive a reload. A drop in our table can't be overridden by
// another table's accept: every base chain on a hook runs.
//
// The rendered ruleset carries no comments. Why each host rule exists is written beside it
// in the host's data file, and why the fixed parts exist is written here.
//
// Every ruleset has the same skeleton:
//
//   - chain input, policy drop: loopback, established and related traffic, ICMP (see
//     [ICMP]), DHCP and DHCPv6 replies when the host takes its address by DHCP, then
//     chain allow, which holds the host's Input rules in data order. What none of them
//     accepts is logged at a limited rate and dropped.
//   - A rule (Input or Route) with a Limit is rate-limited per source: each source address
//     gets a token bucket of Burst packets refilled at Rate, and its packets over that are
//     dropped ahead of the rule's accept. The buckets live in dynamic sets of the rule's
//     own, input_<n>_v4 and input_<n>_v6 (route_<n>_... for a Route), only for the
//     families the rule can match, n being the rule's place in the data file. Naming them
//     by place costs nothing when rules move: every load replaces the table whole, so the
//     buckets start over then whatever their names. The meter sits behind its chain's
//     accept of established and related traffic, so it counts only packets conntrack has
//     seen no reply for: each new TCP connection's SYN, and every packet of a UDP flow
//     until its first reply. A source quiet for as long as its bucket takes to fill (in
//     whole units of the rate) is forgotten, which loses nothing: its bucket is full
//     again by then.
//   - Every Input rule that accepts SSH (TCP port 22) from any source and states no Limit
//     gets SSH's own, as ufw's `limit` did: a bucket of 5 new connections refilled at 10 a
//     minute, in the dynamic sets ssh_v4 and ssh_v6, which all such rules share. The
//     limit follows from the rule having no source, so a data file can't forget it; a
//     Limit on the rule replaces it. SSH restricted to listed sources is not limited
//     unless its rule states a Limit.
//   - chain forward drops every forwarded packet except replies, the ICMP errors and pings
//     ufw's before.rules forwarded, and the host's Routes, and logs what it drops at a
//     limited rate. This holds on every host, including those that don't forward today:
//     a host that someday turns forwarding on (a rootful container bridge, a VPN client, a
//     hypervisor) must not silently become a router for its neighbours; it adds explicit
//     routes in its data instead. Incus keeps its bridges' NAT and its own accepts in a
//     table of its own; since every base chain on the hook runs, this drop wins over
//     Incus's accept, and traffic routed into or out of an Incus NAT bridge passes only
//     where a route says. Routes match the addresses after DNAT, whether our own
//     prerouting chain or Incus's proxy devices (in its own table) applied it before the
//     forward hook. Instances bridged onto a host bridge are switched, not routed, and
//     never reach the forward hook while br_netfilter is unloaded. A host with ClampMSS
//     first rewrites the MSS option of every forwarded TCP SYN to the MTU of its route, so
//     a connection through a tunnel with a smaller MTU never sends a segment too big for it.
//   - chain prerouting, only when the host has DNAT entries: destination NAT in our own
//     table, one rule per entry and protocol. A DNAT entry forwards nothing by itself:
//     the rewritten packet still passes the forward chain only where a route names its
//     new destination, and its replies come back through this machine only if the
//     destination routes them here or a Masquerade entry rewrites their source.
//   - chain postrouting, only when the host has Masquerade entries: source NAT in our own
//     table, so a reload replaces it with the rest and never touches the NAT Incus keeps
//     for its bridges in its own table. It too matches the destination after DNAT.
//   - chain postrouting_keep, only when the host has KeepSource entries: an identity snat
//     at priority srcnat - 10, ahead of every srcnat chain. An accept in our table can't
//     stop another table's masquerade (every base chain on the hook runs), but netfilter
//     sets a connection's source NAT once and the first chain to set a mapping wins, so a
//     source mapped to itself here is left alone by Incus's masquerade of its bridge's
//     subnet, which also catches traffic the host routes back onto the bridge.
//
// The text is written as `nft list ruleset` prints it (tabs, quoted interface names, set
// elements sorted, a range that is exactly a prefix written as the prefix), so the
// rendered file and the loaded ruleset can be compared line for line.
package firewall

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Host is one host's firewall: everything Render needs to write its complete ruleset.
type Host struct {
	// DHCP accepts DHCP and DHCPv6 server replies, for a host that takes its address by
	// DHCP. A host with static addresses leaves it false, so it never accepts them.
	DHCP bool `toml:"dhcp"`
	// ICMP says which ICMP and ICMPv6 types the input chain accepts. It has no default:
	// a data file states it.
	ICMP ICMP `toml:"icmp"`
	// Input holds the host's inbound accepts, in the order they are matched.
	Input []Rule `toml:"input"`
	// Routes holds what the host forwards, in the order they are matched; everything else
	// forwarded is dropped.
	Routes []Rule `toml:"route"`
	// Masquerade rewrites the source of forwarded traffic leaving through an interface.
	Masquerade []Masquerade `toml:"masquerade"`
	// DNAT rewrites the destination of IPv4 traffic arriving on an interface, in data order.
	DNAT []DNAT `toml:"dnat"`
	// KeepSource keeps the source address of traffic that another table would masquerade.
	KeepSource []KeepSource `toml:"keep_source"`
	// ClampMSS clamps the MSS of forwarded TCP connections to the route's MTU.
	ClampMSS bool `toml:"clamp_mss"`
}

// ICMP names the set of ICMP and ICMPv6 types the input chain accepts.
type ICMP string

const (
	// ICMPAll accepts every ICMP and ICMPv6 type.
	ICMPAll ICMP = "all"
	// ICMPUFW accepts what ufw's before.rules and before6.rules accepted on input: the
	// errors and echo requests, neighbour discovery only with a hop limit of 255 (so it
	// can't have been routed), and multicast listener discovery only from link-local
	// sources. Narrowing a host to it is one line in its data file.
	ICMPUFW ICMP = "ufw"
)

// Rule is one accept. Every field it sets must match; an unset field matches anything.
type Rule struct {
	// In is the interface the packet arrives on.
	In string `toml:"in"`
	// Out is the interface a forwarded packet leaves by; Input rules can't set it, since a
	// packet addressed to this host leaves by no interface.
	Out string `toml:"out"`
	// From lists source addresses, prefixes or ranges ("A-B", both ends included), all
	// IPv4 or all IPv6. Empty means any source.
	From []string `toml:"from"`
	// To lists destination addresses, prefixes or ranges, in the same family as From.
	To []string `toml:"to"`
	// Proto is "tcp", "udp" or "tcp+udp", set exactly when Ports is, or "vrrp", IPv4's IP
	// protocol 112 (keepalived's adverts), which has no ports.
	Proto string `toml:"proto"`
	// Ports lists destination ports.
	Ports []int `toml:"ports"`
	// Limit, when set, rate-limits per source the new connections the rule accepts. On an
	// Input rule accepting SSH from any source it replaces SSH's default limit.
	Limit *Limit `toml:"limit"`
}

// Limit is a per-source token bucket on a rule's new connections; see the package comment.
type Limit struct {
	// Rate is how fast each source's bucket refills: "<n>/second", "<n>/minute" or
	// "<n>/hour".
	Rate string `toml:"rate"`
	// Burst is how many packets a full bucket admits at once. It has no default: the
	// kernel's (5) suits a rate of a few a minute, not one of many a second, and the bucket
	// is half of what the limit means.
	Burst int `toml:"burst"`
}

// Masquerade rewrites the source address of forwarded traffic from From that leaves by
// Out to Out's own address. To, when set, narrows it to traffic for those destinations,
// in From's family.
type Masquerade struct {
	From []string `toml:"from"`
	To   []string `toml:"to"`
	Out  string   `toml:"out"`
}

// DNAT rewrites the destination of IPv4 traffic arriving on In for To's Port to Dest and
// DestPort.
type DNAT struct {
	// In is the interface the packet arrives on.
	In string `toml:"in"`
	// To is the address the packet is sent to. Empty means any of this machine's own
	// addresses on In, so traffic routed through this machine is never rewritten.
	To string `toml:"to"`
	// Proto is "tcp", "udp" or "tcp+udp".
	Proto string `toml:"proto"`
	// Port is the destination port the packet is sent to.
	Port int `toml:"port"`
	// Dest is the address the destination is rewritten to.
	Dest string `toml:"dest"`
	// DestPort is the port the destination is rewritten to; 0 keeps Port.
	DestPort int `toml:"dest_port"`
}

// KeepSource maps the source From of IPv4 traffic to To, leaving by Out when set, to
// itself, so no later source NAT rewrites it. It forwards nothing by itself: the traffic
// still passes the forward chain only where a route names it.
type KeepSource struct {
	// From is the one IPv4 address whose source is kept.
	From string `toml:"from"`
	// To lists the destination addresses, prefixes or ranges, IPv4.
	To []string `toml:"to"`
	// Out is the interface the traffic leaves by; empty means any.
	Out string `toml:"out"`
}

// sshPort is the port whose accepts from any source are rate-limited per source.
const sshPort = 22

// sshLimit is what an SSH accept from any source gets when it states no Limit.
var sshLimit = Limit{Rate: "10/minute", Burst: 5}

// rateText admits a Limit's Rate; unitSeconds is the length of each of its units.
var (
	rateText    = regexp.MustCompile(`^([1-9][0-9]*)/(second|minute|hour)$`)
	unitSeconds = map[string]int64{"second": 1, "minute": 60, "hour": 3600}
)

// ifname admits Linux interface names (at most 15 bytes) made of characters that need no
// escaping inside nft's double quotes.
var ifname = regexp.MustCompile(`^[A-Za-z0-9_.@+-]{1,15}$`)

// Parse decodes a host's firewall.toml and validates it. A key Host doesn't define is an
// error, so a misspelt key can't silently drop a rule's restriction.
func Parse(data []byte) (Host, error) {
	var h Host
	md, err := toml.Decode(string(data), &h)
	if err != nil {
		return Host{}, err
	}
	if keys := md.Undecoded(); len(keys) > 0 {
		return Host{}, fmt.Errorf("unknown key %q", keys[0].String())
	}
	if err := h.Validate(); err != nil {
		return Host{}, err
	}
	return h, nil
}

// Validate reports the first thing in h that Render would refuse.
func (h Host) Validate() error {
	_, err := h.compile()
	return err
}

// compiled is a validated Host with each rule reduced to its rendered lines.
type compiled struct {
	host      Host
	sets      []meterSet // the limited rules' sets, each once, in data order
	input     []string   // the allow chain's lines
	routes    []string   // the route_allow chain's lines
	preroute  []string   // the prerouting chain's lines
	postroute []string   // the postrouting chain's lines
	keep      []string   // the postrouting_keep chain's lines
}

func (h Host) compile() (compiled, error) {
	c := compiled{host: h}
	switch h.ICMP {
	case ICMPAll, ICMPUFW:
	default:
		return c, fmt.Errorf("icmp %q: want %q or %q", h.ICMP, ICMPAll, ICMPUFW)
	}
	for i, r := range h.Input {
		lines, sets, err := r.compile(false, fmt.Sprintf("input_%d", i+1))
		if err != nil {
			return c, fmt.Errorf("input rule %d: %w", i+1, err)
		}
		c.input = append(c.input, lines...)
		c.addSets(sets)
	}
	for i, r := range h.Routes {
		lines, sets, err := r.compile(true, fmt.Sprintf("route_%d", i+1))
		if err != nil {
			return c, fmt.Errorf("route %d: %w", i+1, err)
		}
		c.routes = append(c.routes, lines...)
		c.addSets(sets)
	}
	for i, m := range h.Masquerade {
		line, err := m.compile()
		if err != nil {
			return c, fmt.Errorf("masquerade %d: %w", i+1, err)
		}
		c.postroute = append(c.postroute, line)
	}
	for i, d := range h.DNAT {
		lines, err := d.compile()
		if err != nil {
			return c, fmt.Errorf("dnat %d: %w", i+1, err)
		}
		c.preroute = append(c.preroute, lines...)
	}
	for i, k := range h.KeepSource {
		line, err := k.compile()
		if err != nil {
			return c, fmt.Errorf("keep_source %d: %w", i+1, err)
		}
		c.keep = append(c.keep, line)
	}
	return c, nil
}

// addSets adds the sets not yet declared: every SSH rule from any source shares ssh_v4
// and ssh_v6.
func (c *compiled) addSets(sets []meterSet) {
	for _, s := range sets {
		if !slices.Contains(c.sets, s) {
			c.sets = append(c.sets, s)
		}
	}
}

// meterSet is a dynamic set holding one address family's per-source buckets.
type meterSet struct {
	name    string
	typ     string // ipv4_addr or ipv6_addr
	timeout string // how long a quiet source is kept, as nft lists it
}

// compile checks r and returns its lines, with matchers in the order nft lists them, and
// the sets its limit keeps its buckets in, named after name unless it is SSH's default.
func (r Rule) compile(route bool, name string) ([]string, []meterSet, error) {
	var match []string
	if r.In != "" {
		if !ifname.MatchString(r.In) {
			return nil, nil, fmt.Errorf("in %q: not an interface name", r.In)
		}
		match = append(match, fmt.Sprintf("iifname %q", r.In))
	}
	if r.Out != "" {
		if !route {
			return nil, nil, errors.New("out: an input rule matches packets addressed to this host, which leave by no interface")
		}
		if !ifname.MatchString(r.Out) {
			return nil, nil, fmt.Errorf("out %q: not an interface name", r.Out)
		}
		match = append(match, fmt.Sprintf("oifname %q", r.Out))
	}
	fromFam, from, err := addrSet(r.From)
	if err != nil {
		return nil, nil, fmt.Errorf("from: %w", err)
	}
	toFam, to, err := addrSet(r.To)
	if err != nil {
		return nil, nil, fmt.Errorf("to: %w", err)
	}
	if fromFam != "" && toFam != "" && fromFam != toFam {
		return nil, nil, errors.New("from and to are in different address families, so the rule could never match")
	}
	if from != "" {
		match = append(match, fromFam+" saddr "+from)
	}
	if to != "" {
		match = append(match, toFam+" daddr "+to)
	}
	ports, err := portSet(r.Ports)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case r.Proto == "vrrp" && ports != "":
		return nil, nil, errors.New("ports: vrrp has no ports")
	case r.Proto != "vrrp" && (r.Proto == "") != (ports == ""):
		return nil, nil, errors.New("proto and ports are set together: a port means nothing without its protocol")
	}
	switch r.Proto {
	case "":
	case "tcp", "udp":
		match = append(match, r.Proto+" dport "+ports)
	case "tcp+udp":
		match = append(match, "meta l4proto { tcp, udp } th dport "+ports)
	case "vrrp":
		if fromFam == "ip6" || toFam == "ip6" {
			return nil, nil, errors.New("proto vrrp: matched as IPv4's IP protocol, so IPv6 addresses could never match")
		}
		// By number: musl has no name for it, so nft built against musl neither parses
		// vrrp nor lists it (on glibc it lists vrrp).
		match = append(match, "ip protocol 112")
	default:
		return nil, nil, fmt.Errorf("proto %q: want tcp, udp, tcp+udp or vrrp", r.Proto)
	}
	if len(match) == 0 {
		return nil, nil, errors.New("matches nothing, so it would accept everything")
	}
	prefix := strings.Join(match, " ")

	var limit Limit
	ssh := !route && len(r.From) == 0 && strings.Contains(r.Proto, "tcp") && slices.Contains(r.Ports, sshPort)
	switch {
	case r.Limit != nil:
		limit = *r.Limit
	case ssh:
		// SSH's default counts new connections to the SSH port alone, so SSH gets a rule of
		// its own.
		if r.Proto != "tcp" || len(r.Ports) != 1 {
			return nil, nil, fmt.Errorf("port %d from any source is rate-limited, so it needs a rule of its own with proto = \"tcp\", or a limit", sshPort)
		}
		limit, name = sshLimit, "ssh"
	default:
		return []string{prefix + " accept"}, nil, nil
	}
	stmt, timeout, err := limit.compile()
	if err != nil {
		return nil, nil, fmt.Errorf("limit: %w", err)
	}
	fam := cmp.Or(fromFam, toFam)
	if r.Proto == "vrrp" {
		fam = "ip"
	}
	var lines []string
	var sets []meterSet
	for _, f := range []struct{ fam, suffix, typ string }{{"ip", "v4", "ipv4_addr"}, {"ip6", "v6", "ipv6_addr"}} {
		if fam != "" && fam != f.fam {
			continue
		}
		set := meterSet{name: name + "_" + f.suffix, typ: f.typ, timeout: timeout}
		lines = append(lines, fmt.Sprintf("%s update @%s { %s saddr %s } drop", prefix, set.name, f.fam, stmt))
		sets = append(sets, set)
	}
	return append(lines, prefix+" accept"), sets, nil
}

// compile checks l and returns its nft limit statement and the timeout of its sets: as
// long as an empty bucket takes to fill, rounded up to whole units of the rate.
func (l Limit) compile() (string, string, error) {
	m := rateText.FindStringSubmatch(l.Rate)
	if m == nil {
		return "", "", fmt.Errorf("rate %q: want <n>/second, <n>/minute or <n>/hour", l.Rate)
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return "", "", fmt.Errorf("rate %q: %w", l.Rate, err)
	}
	if l.Burst < 1 || l.Burst > math.MaxUint32 {
		return "", "", fmt.Errorf("burst %d: want 1 to %d", l.Burst, uint32(math.MaxUint32))
	}
	units := (uint64(l.Burst) + n - 1) / n
	stmt := fmt.Sprintf("limit rate over %s burst %d packets", l.Rate, l.Burst)
	return stmt, duration(int64(units) * unitSeconds[m[2]]), nil
}

// duration writes secs as nft lists a timeout: days, hours, minutes and seconds, each
// left out when zero.
func duration(secs int64) string {
	var b strings.Builder
	for _, u := range []struct {
		secs int64
		sym  string
	}{{86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}} {
		if q := secs / u.secs; q > 0 {
			fmt.Fprintf(&b, "%d%s", q, u.sym)
			secs -= q * u.secs
		}
	}
	return b.String()
}

func (m Masquerade) compile() (string, error) {
	if len(m.From) == 0 {
		return "", errors.New("from: empty, which would masquerade every forwarded source")
	}
	fam, from, err := addrSet(m.From)
	if err != nil {
		return "", fmt.Errorf("from: %w", err)
	}
	match := fam + " saddr " + from
	toFam, to, err := addrSet(m.To)
	if err != nil {
		return "", fmt.Errorf("to: %w", err)
	}
	if to != "" {
		if toFam != fam {
			return "", errors.New("from and to are in different address families, so it could never match")
		}
		match += " " + fam + " daddr " + to
	}
	if !ifname.MatchString(m.Out) {
		return "", fmt.Errorf("out %q: not an interface name", m.Out)
	}
	return fmt.Sprintf("%s oifname %q masquerade", match, m.Out), nil
}

// compile checks d and returns its lines, one per protocol: nft rewrites a port only
// after a match on a single transport protocol.
func (d DNAT) compile() ([]string, error) {
	if !ifname.MatchString(d.In) {
		return nil, fmt.Errorf("in %q: not an interface name", d.In)
	}
	// With iif, fib matches only the addresses In itself holds, not every local address.
	match := fmt.Sprintf("iifname %q fib daddr . iif type local", d.In)
	if d.To != "" {
		to, err := ipv4(d.To)
		if err != nil {
			return nil, fmt.Errorf("to: %w", err)
		}
		match = fmt.Sprintf("iifname %q ip daddr %s", d.In, to)
	}
	var protos []string
	switch d.Proto {
	case "tcp", "udp":
		protos = []string{d.Proto}
	case "tcp+udp":
		protos = []string{"tcp", "udp"}
	default:
		return nil, fmt.Errorf("proto %q: want tcp, udp or tcp+udp", d.Proto)
	}
	if d.Port < 1 || d.Port > 65535 {
		return nil, fmt.Errorf("port %d: want 1 to 65535", d.Port)
	}
	if d.Dest == "" {
		return nil, errors.New("dest: empty, so there is nothing to rewrite to")
	}
	dest, err := ipv4(d.Dest)
	if err != nil {
		return nil, fmt.Errorf("dest: %w", err)
	}
	target := dest.String()
	switch {
	case d.DestPort == 0, d.DestPort == d.Port:
	case d.DestPort < 1 || d.DestPort > 65535:
		return nil, fmt.Errorf("dest_port %d: want 1 to 65535", d.DestPort)
	default:
		target += ":" + strconv.Itoa(d.DestPort)
	}
	lines := make([]string, len(protos))
	for i, p := range protos {
		lines[i] = fmt.Sprintf("%s %s dport %d dnat ip to %s", match, p, d.Port, target)
	}
	return lines, nil
}

func (k KeepSource) compile() (string, error) {
	if k.From == "" {
		return "", errors.New("from: empty, so there is no source to keep")
	}
	from, err := ipv4(k.From)
	if err != nil {
		return "", fmt.Errorf("from: %w", err)
	}
	if len(k.To) == 0 {
		return "", errors.New("to: empty, which would keep the source for every destination")
	}
	fam, to, err := addrSet(k.To)
	if err != nil {
		return "", fmt.Errorf("to: %w", err)
	}
	if fam != "ip" {
		return "", errors.New("to: IPv6, but from is IPv4, so it could never match")
	}
	match := "ip saddr " + from.String()
	if k.Out != "" {
		if !ifname.MatchString(k.Out) {
			return "", fmt.Errorf("out %q: not an interface name", k.Out)
		}
		match += fmt.Sprintf(" oifname %q", k.Out)
	}
	return fmt.Sprintf("%s ip daddr %s snat ip to %s", match, to, from), nil
}

// ipv4 parses one plain IPv4 address: DNAT and KeepSource are IPv4 only.
func ipv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%s: write one IPv4 address", s)
	}
	return a, nil
}

// addrSet parses addresses, prefixes and ranges and returns their family ("ip" or "ip6")
// and their nft text: one element bare, several sorted in braces, as nft lists them.
func addrSet(vals []string) (string, string, error) {
	if len(vals) == 0 {
		return "", "", nil
	}
	ss := make([]span, 0, len(vals))
	for _, v := range vals {
		s, err := parseSpan(v)
		if err != nil {
			return "", "", err
		}
		ss = append(ss, s)
	}
	fam := "ip"
	if ss[0].lo.Is6() {
		fam = "ip6"
	}
	for _, s := range ss {
		if s.lo.Is6() != (fam == "ip6") {
			return "", "", errors.New("mixes IPv4 and IPv6: write one rule per family")
		}
	}
	slices.SortFunc(ss, func(a, b span) int {
		return cmp.Or(a.lo.Compare(b.lo), a.hi.Compare(b.hi))
	})
	for i := range ss {
		for _, q := range ss[i+1:] {
			if ss[i].lo.Compare(q.hi) <= 0 && q.lo.Compare(ss[i].hi) <= 0 {
				return "", "", fmt.Errorf("%s and %s overlap", ss[i].text, q.text)
			}
		}
	}
	// nft merges a range with an element it touches into one range, so the set it lists
	// would differ from the one rendered.
	for i := 1; i < len(ss); i++ {
		a, b := ss[i-1], ss[i]
		if (a.isRange() || b.isRange()) && a.hi.Next() == b.lo {
			return "", "", fmt.Errorf("%s and %s are adjacent: write them as one range", a.text, b.text)
		}
	}
	strs := make([]string, len(ss))
	for i, s := range ss {
		strs[i] = s.text
	}
	return fam, braced(strs), nil
}

// span is one entry of an address list: the addresses lo to hi, and its text as nft lists
// it.
type span struct {
	lo, hi netip.Addr
	text   string
}

// isRange reports whether s is written as a range, being neither one address nor a prefix.
func (s span) isRange() bool { return strings.Contains(s.text, "-") }

// parseSpan parses an address, a prefix or a range "A-B". A range that is one address or
// exactly a prefix becomes it, since nft lists it so inside a set.
func parseSpan(s string) (span, error) {
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		p, err := parsePrefix(s)
		if err != nil {
			return span{}, err
		}
		return prefixSpan(p), nil
	}
	lo, err := parseAddr(first)
	if err != nil {
		return span{}, err
	}
	hi, err := parseAddr(last)
	if err != nil {
		return span{}, err
	}
	if lo.Is4() != hi.Is4() {
		return span{}, fmt.Errorf("%s: its ends are in different address families", s)
	}
	if lo.Compare(hi) > 0 {
		return span{}, fmt.Errorf("%s: its first address is above its last", s)
	}
	for bits := lo.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(lo, bits)
		if p.Masked().Addr() != lo {
			break
		}
		if ps := prefixSpan(p); ps.hi == hi {
			return ps, nil
		}
	}
	return span{lo: lo, hi: hi, text: lo.String() + "-" + hi.String()}, nil
}

// prefixSpan returns p's addresses, with a single address written bare.
func prefixSpan(p netip.Prefix) span {
	a := p.Addr().As16()
	off := 16 - p.Addr().BitLen()/8
	for i := off; i < 16; i++ {
		if keep := p.Bits() - (i-off)*8; keep < 8 {
			a[i] |= 0xff >> max(keep, 0)
		}
	}
	hi := netip.AddrFrom16(a)
	if p.Addr().Is4() {
		hi = hi.Unmap()
	}
	text := p.String()
	if p.IsSingleIP() {
		text = p.Addr().String()
	}
	return span{lo: p.Addr(), hi: hi, text: text}
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p != p.Masked() {
			return netip.Prefix{}, fmt.Errorf("%s has host bits set: write %s", s, p.Masked())
		}
		return p, nil
	}
	a, err := parseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%s: write a plain IPv4 or IPv6 address", s)
	}
	return a, nil
}

// portSet returns the ports' nft text, sorted as nft lists them.
func portSet(ports []int) (string, error) {
	if len(ports) == 0 {
		return "", nil
	}
	sorted := slices.Sorted(slices.Values(ports))
	strs := make([]string, len(sorted))
	for i, p := range sorted {
		if p < 1 || p > 65535 {
			return "", fmt.Errorf("port %d: want 1 to 65535", p)
		}
		if i > 0 && sorted[i-1] == p {
			return "", fmt.Errorf("port %d listed twice", p)
		}
		strs[i] = strconv.Itoa(p)
	}
	return braced(strs), nil
}

func braced(elems []string) string {
	if len(elems) == 1 {
		return elems[0]
	}
	return "{ " + strings.Join(elems, ", ") + " }"
}
