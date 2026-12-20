package firewall

import "strings"

// The ICMP types each [ICMP] value accepts on input, and the IPv4 types the forward chain
// passes, as ufw's before.rules forwarded them. Each set is listed in type-number order,
// as nft lists it.
var (
	icmpAll = []string{"meta l4proto { icmp, ipv6-icmp } accept"}
	icmpUFW = []string{
		"icmp type { destination-unreachable, source-quench, echo-request, time-exceeded, parameter-problem } accept",
		"icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept",
		"ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
		"ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept",
	}
	icmpForward = "icmp type { destination-unreachable, source-quench, echo-request, time-exceeded, parameter-problem } accept"
)

// clampMSS sets the MSS option of a forwarded TCP SYN to its route's MTU less the headers.
const clampMSS = "tcp flags syn tcp option maxseg size set rt mtu"

// dhcpReplies accepts the replies a DHCP client and a DHCPv6 client wait for: from the
// server port to the client port, and for DHCPv6 only between link-local addresses.
var dhcpReplies = []string{
	"udp sport 67 udp dport 68 accept",
	"ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept",
}

// Render returns h's complete ruleset, or the first reason h is invalid. The same Host
// always renders the same text.
func Render(h Host) (string, error) {
	c, err := h.compile()
	if err != nil {
		return "", err
	}
	var blocks [][]string
	for _, s := range c.sets {
		blocks = append(blocks, s.lines())
	}

	input := []string{
		"type filter hook input priority filter; policy drop;",
		`iif "lo" accept`,
		"ct state established,related accept",
		"ct state invalid drop",
	}
	if h.ICMP == ICMPUFW {
		input = append(input, icmpUFW...)
	} else {
		input = append(input, icmpAll...)
	}
	if h.DHCP {
		input = append(input, dhcpReplies...)
	}
	input = append(input, "jump allow", `limit rate 3/minute burst 10 packets log prefix "nft host drop: " level info`)

	forward := []string{"type filter hook forward priority filter; policy accept;"}
	if h.ClampMSS {
		forward = append(forward, clampMSS)
	}
	forward = append(forward, "jump forward_allow")

	blocks = append(blocks,
		chain("input", input),
		chain("allow", c.input),
		chain("forward", forward),
		chain("forward_allow", []string{
			"ct state established,related accept",
			icmpForward,
			"jump route_allow",
			`limit rate 3/minute burst 10 packets log prefix "nft host forward drop: " level info`,
			"drop",
		}),
		chain("route_allow", c.routes),
	)
	if len(c.preroute) > 0 {
		blocks = append(blocks, chain("prerouting",
			append([]string{"type nat hook prerouting priority dstnat; policy accept;"}, c.preroute...)))
	}
	if len(c.postroute) > 0 {
		blocks = append(blocks, chain("postrouting",
			append([]string{"type nat hook postrouting priority srcnat; policy accept;"}, c.postroute...)))
	}
	if len(c.keep) > 0 {
		blocks = append(blocks, chain("postrouting_keep",
			append([]string{"type nat hook postrouting priority srcnat - 10; policy accept;"}, c.keep...)))
	}

	var b strings.Builder
	b.WriteString("destroy table inet host\n\ntable inet host {\n")
	for i, block := range blocks {
		if i > 0 {
			b.WriteString("\n")
		}
		for _, line := range block {
			b.WriteString(line)
			b.WriteString("\n")
		}
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// chain returns a chain's lines, indented as inside the table.
func chain(name string, body []string) []string {
	lines := []string{"\tchain " + name + " {"}
	for _, l := range body {
		lines = append(lines, "\t\t"+l)
	}
	return append(lines, "\t}")
}

func (s meterSet) lines() []string {
	return []string{
		"\tset " + s.name + " {",
		"\t\ttype " + s.typ,
		"\t\tsize 65535",
		"\t\tflags dynamic,timeout",
		"\t\ttimeout " + s.timeout,
		"\t}",
	}
}
