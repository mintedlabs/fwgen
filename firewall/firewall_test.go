package firewall

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "rewrite testdata/<name>.nft from testdata/<name>.toml")

// exampleFiles returns every example data file in testdata, by name.
func exampleFiles(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "*.toml"))
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	files := map[string]string{}
	for _, p := range paths {
		files[strings.TrimSuffix(filepath.Base(p), ".toml")] = p
	}
	return files
}

func parseFile(t *testing.T, path string) Host {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	h, err := Parse(data)
	require.NoError(t, err)
	return h
}

// TestRenderGolden pins every example's ruleset: a change to a data file or to the renderer
// shows up as a diff of the rendered text, which a review reads. Regenerate with
// `go test ./firewall -update`.
func TestRenderGolden(t *testing.T) {
	for name, path := range exampleFiles(t) {
		t.Run(name, func(t *testing.T) {
			got, err := Render(parseFile(t, path))
			require.NoError(t, err)
			golden := filepath.Join("testdata", name+".nft")
			if *update {
				require.NoError(t, os.WriteFile(golden, []byte(got), 0o644))
			}
			want, err := os.ReadFile(golden)
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(string(want), got))
		})
	}
}

// synthetic hosts exercise the model beyond what the data files use.
var synthetic = map[string]Host{
	"empty": {ICMP: ICMPAll},
	"ufw icmp, dhcp, ipv6": {
		ICMP: ICMPUFW, DHCP: true,
		Input: []Rule{
			{From: []string{"2001:db8::/32", "fe80::/10"}, Proto: "tcp", Ports: []int{443, 80}},
			{In: "eth1", To: []string{"ff02::fb"}, Proto: "udp", Ports: []int{5353}},
		},
	},
	"limited ssh on one interface": {
		ICMP: ICMPAll,
		Input: []Rule{
			{In: "br0", Proto: "tcp", Ports: []int{22}},
			{To: []string{"10.0.0.1"}, Proto: "tcp", Ports: []int{22}},
		},
	},
	"router": {
		ICMP:  ICMPAll,
		Input: []Rule{{In: "wg0", Proto: "udp", Ports: []int{51820}}},
		Routes: []Rule{
			{In: "wg0", Out: "eth0"},
			{From: []string{"10.0.0.0/24"}, To: []string{"10.1.0.7", "10.1.0.5"}, Proto: "tcp+udp", Ports: []int{53}},
		},
		Masquerade: []Masquerade{{From: []string{"10.0.0.0/24", "10.0.1.0/24"}, Out: "eth0"}},
		KeepSource: []KeepSource{{From: "10.0.0.5", To: []string{"10.2.0.0/24"}}},
	},
	"limited input and route": {
		ICMP:  ICMPAll,
		Input: []Rule{{Proto: "tcp", Ports: []int{80}, Limit: &Limit{Rate: "10/minute", Burst: 20}}},
		Routes: []Rule{
			{In: "eth0", Out: "br0", To: []string{"10.0.0.5"}, Proto: "udp", Ports: []int{51820}, Limit: &Limit{Rate: "50/second", Burst: 100}},
		},
	},
	"vrrp, clamped": {
		ICMP:     ICMPUFW,
		ClampMSS: true,
		Input:    []Rule{{In: "eth0", From: []string{"10.0.0.12", "10.0.0.11"}, Proto: "vrrp"}},
		Routes:   []Rule{{In: "wg0", Out: "eth0"}},
	},
}

// allHosts is every example data file and every synthetic host, by name.
func allHosts(t *testing.T) map[string]Host {
	hosts := map[string]Host{}
	for name, path := range exampleFiles(t) {
		hosts[name] = parseFile(t, path)
	}
	for name, h := range synthetic {
		hosts["synthetic "+name] = h
	}
	return hosts
}

var tableRef = regexp.MustCompile(`\btable\s+(\S+)\s+(\S+)`)

// TestRenderOwnTableOnly checks the properties every rendered ruleset keeps: it replaces
// our own table whole and touches no other, it never flushes the ruleset (other tools'
// tables must survive a reload), and it carries no comments (the reasoning lives in the
// data files).
func TestRenderOwnTableOnly(t *testing.T) {
	for name, h := range allHosts(t) {
		t.Run(name, func(t *testing.T) {
			out, err := Render(h)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(out, "destroy table inet host\n"), "first line")
			assert.Equal(t, 1, strings.Count(out, "\ntable inet host {\n"), "exactly one table definition")
			assert.NotContains(t, out, "flush")
			assert.NotContains(t, out, "#")
			for _, m := range tableRef.FindAllStringSubmatch(out, -1) {
				assert.Equal(t, []string{"inet", "host"}, m[1:], "every table reference is inet host")
			}
		})
	}
}

// TestNATChainsOnlyWhenUsed checks the nat chains exist exactly when the data has entries
// for them, so a host without DNAT, Masquerade or KeepSource renders no empty nat chain.
func TestNATChainsOnlyWhenUsed(t *testing.T) {
	for name, h := range allHosts(t) {
		t.Run(name, func(t *testing.T) {
			out, err := Render(h)
			require.NoError(t, err)
			assert.Equal(t, len(h.DNAT) > 0, strings.Contains(out, "\tchain prerouting {\n"), "prerouting")
			assert.Equal(t, len(h.Masquerade) > 0, strings.Contains(out, "\tchain postrouting {\n"), "postrouting")
			assert.Equal(t, len(h.KeepSource) > 0, strings.Contains(out, "\tchain postrouting_keep {\n"), "postrouting_keep")
		})
	}
}

// chainBody returns the lines of the named chain in a rendered ruleset, unindented.
func chainBody(t *testing.T, out, name string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(out, "\tchain "+name+" {\n")
	require.True(t, ok, "chain %s", name)
	var body []string
	for _, line := range strings.Split(rest, "\n") {
		if line == "\t}" {
			return body
		}
		body = append(body, strings.TrimPrefix(line, "\t\t"))
	}
	require.Fail(t, "chain "+name+" never ends")
	return nil
}

// ruleTokens are the strings a rendered line of r must hold, written without the renderer:
// each interface quoted, each address and port as written in the data.
func ruleTokens(r Rule) []string {
	var toks []string
	if r.In != "" {
		toks = append(toks, `iifname "`+r.In+`"`)
	}
	if r.Out != "" {
		toks = append(toks, `oifname "`+r.Out+`"`)
	}
	toks = append(toks, r.From...)
	toks = append(toks, r.To...)
	for _, p := range r.Ports {
		toks = append(toks, strconv.Itoa(p))
	}
	return toks
}

// TestRenderKeepsEveryRule checks that every Input rule appears in chain allow and every
// Route in chain route_allow, as an accept, in data order.
func TestRenderKeepsEveryRule(t *testing.T) {
	for name, h := range allHosts(t) {
		t.Run(name, func(t *testing.T) {
			out, err := Render(h)
			require.NoError(t, err)
			for chain, rules := range map[string][]Rule{"allow": h.Input, "route_allow": h.Routes} {
				lines := chainBody(t, out, chain)
				next := 0
				for i, r := range rules {
					found := false
					for ; next < len(lines) && !found; next++ {
						found = strings.HasSuffix(lines[next], " accept") && containsAll(lines[next], ruleTokens(r))
					}
					assert.True(t, found, "%s rule %d %+v not found in order", chain, i+1, r)
				}
			}
		})
	}
}

func containsAll(s string, toks []string) bool {
	for _, tok := range toks {
		if !strings.Contains(s, tok) {
			return false
		}
	}
	return true
}

// TestSSHLimitFollowsSource checks that SSH from any source is always rate-limited per
// source, by its own limit when the rule states one, and SSH from listed sources is only
// when its rule states one, whatever else the rule says.
func TestSSHLimitFollowsSource(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rule  Rule
		lines []string
	}{
		{"any source", Rule{Proto: "tcp", Ports: []int{22}}, []string{
			"tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop",
			"tcp dport 22 update @ssh_v6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop",
			"tcp dport 22 accept",
		}},
		{"any source on an interface", Rule{In: "wg0", Proto: "tcp", Ports: []int{22}}, []string{
			`iifname "wg0" tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "wg0" tcp dport 22 update @ssh_v6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "wg0" tcp dport 22 accept`,
		}},
		{"any source to an IPv4 address", Rule{To: []string{"10.0.0.1"}, Proto: "tcp", Ports: []int{22}}, []string{
			"ip daddr 10.0.0.1 tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop",
			"ip daddr 10.0.0.1 tcp dport 22 accept",
		}},
		{"listed sources", Rule{From: []string{"10.0.0.0/8"}, Proto: "tcp", Ports: []int{22}}, []string{
			"ip saddr 10.0.0.0/8 tcp dport 22 accept",
		}},
		{"another port", Rule{Proto: "tcp", Ports: []int{2222}}, []string{
			"tcp dport 2222 accept",
		}},
		{"any source, its own limit", Rule{Proto: "tcp", Ports: []int{22}, Limit: &Limit{Rate: "1/minute", Burst: 3}}, []string{
			"tcp dport 22 update @input_1_v4 { ip saddr limit rate over 1/minute burst 3 packets } drop",
			"tcp dport 22 update @input_1_v6 { ip6 saddr limit rate over 1/minute burst 3 packets } drop",
			"tcp dport 22 accept",
		}},
		{"any source, its own limit, sharing its rule", Rule{Proto: "tcp+udp", Ports: []int{22, 80}, Limit: &Limit{Rate: "1/minute", Burst: 3}}, []string{
			"meta l4proto { tcp, udp } th dport { 22, 80 } update @input_1_v4 { ip saddr limit rate over 1/minute burst 3 packets } drop",
			"meta l4proto { tcp, udp } th dport { 22, 80 } update @input_1_v6 { ip6 saddr limit rate over 1/minute burst 3 packets } drop",
			"meta l4proto { tcp, udp } th dport { 22, 80 } accept",
		}},
		{"listed sources, a limit", Rule{From: []string{"10.0.0.0/8"}, Proto: "tcp", Ports: []int{22}, Limit: &Limit{Rate: "1/minute", Burst: 3}}, []string{
			"ip saddr 10.0.0.0/8 tcp dport 22 update @input_1_v4 { ip saddr limit rate over 1/minute burst 3 packets } drop",
			"ip saddr 10.0.0.0/8 tcp dport 22 accept",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Render(Host{ICMP: ICMPAll, Input: []Rule{tc.rule}})
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(tc.lines, chainBody(t, out, "allow")))
			uses := strings.Contains(strings.Join(tc.lines, "\n"), "@ssh_v4")
			assert.Equal(t, uses, strings.Contains(out, "\tset ssh_v4 {\n"), "the sets exist exactly when a rule uses them")
		})
	}
}

// setBlock matches a set as Render writes it, capturing its name, type and timeout.
var setBlock = regexp.MustCompile(`\tset (\S+) \{\n\t\ttype (\S+)\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\ttimeout (\S+)\n\t\}\n`)

// TestRenderLimit pins how a Limit renders: a meter line per family the rule can match
// ahead of its accept, and a set per meter, named by the rule's chain and place, whose
// timeout is the time an empty bucket takes to fill, in whole units of the rate.
func TestRenderLimit(t *testing.T) {
	limit := func(rate string, burst int) *Limit { return &Limit{Rate: rate, Burst: burst} }
	for _, tc := range []struct {
		name  string
		host  Host
		chain string
		lines []string
		sets  []string // name, type and timeout of each set, in order
	}{
		{"any family", Host{ICMP: ICMPAll, Input: []Rule{
			{Proto: "udp", Ports: []int{53}, Limit: limit("50/second", 100)},
		}}, "allow", []string{
			"udp dport 53 update @input_1_v4 { ip saddr limit rate over 50/second burst 100 packets } drop",
			"udp dport 53 update @input_1_v6 { ip6 saddr limit rate over 50/second burst 100 packets } drop",
			"udp dport 53 accept",
		}, []string{"input_1_v4 ipv4_addr 2s", "input_1_v6 ipv6_addr 2s"}},
		{"a route to IPv4, after another", Host{ICMP: ICMPAll, Routes: []Rule{
			{In: "wg0", Out: "eth0"},
			{In: "eth0", Out: "br0", To: []string{"10.0.0.5"}, Proto: "udp", Ports: []int{51820}, Limit: limit("10/minute", 15)},
		}}, "route_allow", []string{
			`iifname "wg0" oifname "eth0" accept`,
			`iifname "eth0" oifname "br0" ip daddr 10.0.0.5 udp dport 51820 update @route_2_v4 { ip saddr limit rate over 10/minute burst 15 packets } drop`,
			`iifname "eth0" oifname "br0" ip daddr 10.0.0.5 udp dport 51820 accept`,
		}, []string{"route_2_v4 ipv4_addr 2m"}},
		{"from IPv6, by the hour", Host{ICMP: ICMPAll, Input: []Rule{
			{From: []string{"2001:db8::/32"}, Proto: "tcp", Ports: []int{443}, Limit: limit("1/hour", 1)},
		}}, "allow", []string{
			"ip6 saddr 2001:db8::/32 tcp dport 443 update @input_1_v6 { ip6 saddr limit rate over 1/hour burst 1 packets } drop",
			"ip6 saddr 2001:db8::/32 tcp dport 443 accept",
		}, []string{"input_1_v6 ipv6_addr 1h"}},
		{"vrrp, IPv4 only", Host{ICMP: ICMPAll, Input: []Rule{
			{In: "eth0", Proto: "vrrp", Limit: limit("1/minute", 90)},
		}}, "allow", []string{
			`iifname "eth0" ip protocol 112 update @input_1_v4 { ip saddr limit rate over 1/minute burst 90 packets } drop`,
			`iifname "eth0" ip protocol 112 accept`,
		}, []string{"input_1_v4 ipv4_addr 1h30m"}},
		{"a day-long timeout", Host{ICMP: ICMPAll, Input: []Rule{
			{Proto: "tcp", Ports: []int{25}, To: []string{"10.0.0.1"}, Limit: limit("2/hour", 50)},
		}}, "allow", []string{
			"ip daddr 10.0.0.1 tcp dport 25 update @input_1_v4 { ip saddr limit rate over 2/hour burst 50 packets } drop",
			"ip daddr 10.0.0.1 tcp dport 25 accept",
		}, []string{"input_1_v4 ipv4_addr 1d1h"}},
		{"beside SSH's default, whose sets come once", Host{ICMP: ICMPAll, Input: []Rule{
			{In: "eth0", Proto: "tcp", Ports: []int{22}},
			{To: []string{"10.0.0.1"}, Proto: "tcp", Ports: []int{80}, Limit: limit("10/minute", 20)},
			{In: "wg0", Proto: "tcp", Ports: []int{22}},
		}}, "allow", []string{
			`iifname "eth0" tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "eth0" tcp dport 22 update @ssh_v6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "eth0" tcp dport 22 accept`,
			"ip daddr 10.0.0.1 tcp dport 80 update @input_2_v4 { ip saddr limit rate over 10/minute burst 20 packets } drop",
			"ip daddr 10.0.0.1 tcp dport 80 accept",
			`iifname "wg0" tcp dport 22 update @ssh_v4 { ip saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "wg0" tcp dport 22 update @ssh_v6 { ip6 saddr limit rate over 10/minute burst 5 packets } drop`,
			`iifname "wg0" tcp dport 22 accept`,
		}, []string{"ssh_v4 ipv4_addr 1m", "ssh_v6 ipv6_addr 1m", "input_2_v4 ipv4_addr 2m"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Render(tc.host)
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(tc.lines, chainBody(t, out, tc.chain)))
			var sets []string
			for _, m := range setBlock.FindAllStringSubmatch(out, -1) {
				sets = append(sets, strings.Join(m[1:], " "))
			}
			assert.Empty(t, cmp.Diff(tc.sets, sets))
			assert.Equal(t, len(tc.sets), strings.Count(out, "\tset "), "every set is one the case lists")
		})
	}
}

// TestForwardDefaultDrop pins the forward path of every ruleset: the forward hook jumps to
// forward_allow, which accepts replies, the ICMP ufw forwarded and what route_allow
// accepts, and logs and drops everything else. route_allow holds the host's routes alone,
// so a host forwards nothing its data doesn't name.
func TestForwardDefaultDrop(t *testing.T) {
	for name, h := range allHosts(t) {
		t.Run(name, func(t *testing.T) {
			out, err := Render(h)
			require.NoError(t, err)
			forward := []string{"type filter hook forward priority filter; policy accept;"}
			if h.ClampMSS {
				forward = append(forward, "tcp flags syn tcp option maxseg size set rt mtu")
			}
			forward = append(forward, "jump forward_allow")
			assert.Empty(t, cmp.Diff(forward, chainBody(t, out, "forward")))
			assert.Empty(t, cmp.Diff([]string{
				"ct state established,related accept",
				"icmp type { destination-unreachable, source-quench, echo-request, time-exceeded, parameter-problem } accept",
				"jump route_allow",
				`limit rate 3/minute burst 10 packets log prefix "nft host forward drop: " level info`,
				"drop",
			}, chainBody(t, out, "forward_allow")))
			c, err := h.compile()
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(c.routes, chainBody(t, out, "route_allow")))
		})
	}
}

// TestRenderLines pins how each field renders: sorted sets as nft lists them, /32 written
// as a bare address, the ICMP switch, DHCP, routes and masquerade.
func TestRenderLines(t *testing.T) {
	for _, tc := range []struct {
		name  string
		host  Host
		chain string
		lines []string
	}{
		{"sorted sets, bare /32", Host{ICMP: ICMPAll, Input: []Rule{
			{From: []string{"192.0.2.10/32", "192.0.2.9"}, Proto: "tcp", Ports: []int{8448, 443}},
		}}, "allow", []string{"ip saddr { 192.0.2.9, 192.0.2.10 } tcp dport { 443, 8448 } accept"}},
		{"ipv6 and tcp+udp", Host{ICMP: ICMPAll, Input: []Rule{
			{From: []string{"fe80::/10"}, To: []string{"ff02::fb"}, Proto: "tcp+udp", Ports: []int{53}},
		}}, "allow", []string{"ip6 saddr fe80::/10 ip6 daddr ff02::fb meta l4proto { tcp, udp } th dport 53 accept"}},
		{"vrrp from listed sources", Host{ICMP: ICMPAll, Input: []Rule{
			{In: "eth0", From: []string{"10.0.0.12", "10.0.0.11"}, Proto: "vrrp"},
		}}, "allow", []string{`iifname "eth0" ip saddr { 10.0.0.11, 10.0.0.12 } ip protocol 112 accept`}},
		{"clamp mss", Host{ICMP: ICMPAll, ClampMSS: true}, "forward", []string{
			"type filter hook forward priority filter; policy accept;",
			"tcp flags syn tcp option maxseg size set rt mtu",
			"jump forward_allow",
		}},
		{"range bare, and one that is a prefix or an address", Host{ICMP: ICMPAll, Routes: []Rule{
			{From: []string{"192.168.1.10-192.168.1.20"}, To: []string{"10.0.0.7", "10.0.1.0-10.0.1.255", "10.0.0.3-10.0.0.3"}},
			{From: []string{"2001:db8::1:0-2001:db8::1:ffff", "2001:db8::1-2001:db8::ff"}},
		}}, "route_allow", []string{
			"ip saddr 192.168.1.10-192.168.1.20 ip daddr { 10.0.0.3, 10.0.0.7, 10.0.1.0/24 } accept",
			"ip6 saddr { 2001:db8::1-2001:db8::ff, 2001:db8::1:0/112 } accept",
		}},
		{"masquerade ranges", Host{ICMP: ICMPAll, Masquerade: []Masquerade{
			{From: []string{"10.0.0.2-10.0.0.9"}, To: []string{"10.1.0.5-10.1.0.7", "10.2.0.0/24"}, Out: "eth0"},
		}}, "postrouting", []string{
			"type nat hook postrouting priority srcnat; policy accept;",
			`ip saddr 10.0.0.2-10.0.0.9 ip daddr { 10.1.0.5-10.1.0.7, 10.2.0.0/24 } oifname "eth0" masquerade`,
		}},
		{"route without ports", Host{ICMP: ICMPAll, Routes: []Rule{
			{In: "wg0", Out: "eth0", From: []string{"192.168.1.14"}},
		}}, "route_allow", []string{`iifname "wg0" oifname "eth0" ip saddr 192.168.1.14 accept`}},
		{"masquerade", Host{ICMP: ICMPAll, Masquerade: []Masquerade{{From: []string{"10.0.0.2"}, Out: "eth0"}}},
			"postrouting", []string{
				"type nat hook postrouting priority srcnat; policy accept;",
				`ip saddr 10.0.0.2 oifname "eth0" masquerade`,
			}},
		{"masquerade to listed destinations", Host{ICMP: ICMPAll, Masquerade: []Masquerade{
			{From: []string{"10.0.0.0/24"}, To: []string{"10.1.0.7", "10.1.0.5"}, Out: "eth0"},
		}}, "postrouting", []string{
			"type nat hook postrouting priority srcnat; policy accept;",
			`ip saddr 10.0.0.0/24 ip daddr { 10.1.0.5, 10.1.0.7 } oifname "eth0" masquerade`,
		}},
		{"dnat to an address", Host{ICMP: ICMPAll, DNAT: []DNAT{
			{In: "wg0", To: "10.0.0.1", Proto: "tcp", Port: 6443, Dest: "10.1.0.9"},
		}}, "prerouting", []string{
			"type nat hook prerouting priority dstnat; policy accept;",
			`iifname "wg0" ip daddr 10.0.0.1 tcp dport 6443 dnat ip to 10.1.0.9`,
		}},
		{"dnat to any own address on in", Host{ICMP: ICMPAll, DNAT: []DNAT{
			{In: "wg0", Proto: "tcp", Port: 22, Dest: "10.1.0.1"},
		}}, "prerouting", []string{
			"type nat hook prerouting priority dstnat; policy accept;",
			`iifname "wg0" fib daddr . iif type local tcp dport 22 dnat ip to 10.1.0.1`,
		}},
		{"dnat to another port", Host{ICMP: ICMPAll, DNAT: []DNAT{
			{In: "wg0", To: "10.0.0.1", Proto: "tcp", Port: 2222, Dest: "10.1.0.1", DestPort: 22},
		}}, "prerouting", []string{
			"type nat hook prerouting priority dstnat; policy accept;",
			`iifname "wg0" ip daddr 10.0.0.1 tcp dport 2222 dnat ip to 10.1.0.1:22`,
		}},
		{"dnat to the same port written out", Host{ICMP: ICMPAll, DNAT: []DNAT{
			{In: "wg0", Proto: "udp", Port: 53, Dest: "10.1.0.2", DestPort: 53},
		}}, "prerouting", []string{
			"type nat hook prerouting priority dstnat; policy accept;",
			`iifname "wg0" fib daddr . iif type local udp dport 53 dnat ip to 10.1.0.2`,
		}},
		{"dnat tcp+udp, in data order", Host{ICMP: ICMPAll, DNAT: []DNAT{
			{In: "wg0", To: "10.0.0.1", Proto: "tcp+udp", Port: 53, Dest: "10.1.0.2"},
			{In: "eth0", Proto: "tcp+udp", Port: 5353, Dest: "10.1.0.2", DestPort: 53},
		}}, "prerouting", []string{
			"type nat hook prerouting priority dstnat; policy accept;",
			`iifname "wg0" ip daddr 10.0.0.1 tcp dport 53 dnat ip to 10.1.0.2`,
			`iifname "wg0" ip daddr 10.0.0.1 udp dport 53 dnat ip to 10.1.0.2`,
			`iifname "eth0" fib daddr . iif type local tcp dport 5353 dnat ip to 10.1.0.2:53`,
			`iifname "eth0" fib daddr . iif type local udp dport 5353 dnat ip to 10.1.0.2:53`,
		}},
		{"keep source, in data order", Host{ICMP: ICMPAll, KeepSource: []KeepSource{
			{From: "10.0.0.12", To: []string{"192.168.1.0/24"}},
			{From: "10.0.0.13", To: []string{"10.2.0.7", "10.2.0.5"}, Out: "br0"},
		}}, "postrouting_keep", []string{
			"type nat hook postrouting priority srcnat - 10; policy accept;",
			"ip saddr 10.0.0.12 ip daddr 192.168.1.0/24 snat ip to 10.0.0.12",
			`ip saddr 10.0.0.13 oifname "br0" ip daddr { 10.2.0.5, 10.2.0.7 } snat ip to 10.0.0.13`,
		}},
		{"icmp all, no dhcp", Host{ICMP: ICMPAll}, "input", []string{
			"type filter hook input priority filter; policy drop;",
			`iif "lo" accept`,
			"ct state established,related accept",
			"ct state invalid drop",
			"meta l4proto { icmp, ipv6-icmp } accept",
			"jump allow",
			`limit rate 3/minute burst 10 packets log prefix "nft host drop: " level info`,
		}},
		{"icmp ufw, dhcp", Host{ICMP: ICMPUFW, DHCP: true}, "input", []string{
			"type filter hook input priority filter; policy drop;",
			`iif "lo" accept`,
			"ct state established,related accept",
			"ct state invalid drop",
			"icmp type { destination-unreachable, source-quench, echo-request, time-exceeded, parameter-problem } accept",
			"icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request } accept",
			"ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept",
			"ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept",
			"udp sport 67 udp dport 68 accept",
			"ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept",
			"jump allow",
			`limit rate 3/minute burst 10 packets log prefix "nft host drop: " level info`,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := Render(tc.host)
			require.NoError(t, err)
			assert.Empty(t, cmp.Diff(tc.lines, chainBody(t, out, tc.chain)))
		})
	}
}

// TestParse checks a data file decodes into the Host it spells out.
func TestParse(t *testing.T) {
	h, err := Parse([]byte(`
dhcp = true
icmp = "ufw"
clamp_mss = true

[[input]]
in = "wg0"
from = ["192.168.1.0/24"]
proto = "tcp"
ports = [22]

[[input]]
in = "eth0"
from = ["10.0.0.12"]
proto = "vrrp"

[[route]]
in = "wg0"
out = "wg0"
from = ["192.168.1.10-192.168.1.20"]
limit = { rate = "50/second", burst = 100 }

[[masquerade]]
from = ["192.168.1.14"]
to = ["10.0.0.1"]
out = "eth0"

[[dnat]]
in = "wg0"
to = "192.168.1.1"
proto = "tcp"
port = 2222
dest = "10.0.0.1"
dest_port = 22

[[keep_source]]
from = "10.0.0.12"
to = ["192.168.1.0/24"]
out = "br0"
`))
	require.NoError(t, err)
	want := Host{
		DHCP: true, ICMP: ICMPUFW, ClampMSS: true,
		Input: []Rule{
			{In: "wg0", From: []string{"192.168.1.0/24"}, Proto: "tcp", Ports: []int{22}},
			{In: "eth0", From: []string{"10.0.0.12"}, Proto: "vrrp"},
		},
		Routes:     []Rule{{In: "wg0", Out: "wg0", From: []string{"192.168.1.10-192.168.1.20"}, Limit: &Limit{Rate: "50/second", Burst: 100}}},
		Masquerade: []Masquerade{{From: []string{"192.168.1.14"}, To: []string{"10.0.0.1"}, Out: "eth0"}},
		DNAT:       []DNAT{{In: "wg0", To: "192.168.1.1", Proto: "tcp", Port: 2222, Dest: "10.0.0.1", DestPort: 22}},
		KeepSource: []KeepSource{{From: "10.0.0.12", To: []string{"192.168.1.0/24"}, Out: "br0"}},
	}
	assert.Empty(t, cmp.Diff(want, h))
}

// TestParseRejects lists the nonsense a data file can hold and the error that names it.
func TestParseRejects(t *testing.T) {
	const ok = "icmp = \"all\"\n"
	// dnat is a DNAT entry short of its dest, which each case adds or breaks.
	const dnat = "[[dnat]]\nin = \"wg0\"\nproto = \"tcp\"\nport = 22\n"
	// keep is a KeepSource entry short of its to, which each case adds or breaks.
	const keep = "[[keep_source]]\nfrom = \"10.0.0.12\"\n"
	// lim is an Input rule waiting for its limit's table.
	const lim = "[[input]]\nproto = \"tcp\"\nports = [80]\nlimit = "
	for _, tc := range []struct{ name, toml, err string }{
		{"not toml", "icmp = ", "expected value"},
		{"unknown key", ok + "forward = \"open\"\n", `unknown key "forward"`},
		{"misspelt rule key", ok + "[[input]]\nsource = [\"10.0.0.1\"]\nproto = \"tcp\"\nports = [22]\n", `unknown key "input.source"`},
		{"wrong type", ok + "dhcp = \"yes\"\n", "dhcp"},
		{"no icmp", "dhcp = false\n", `icmp "": want "all" or "ufw"`},
		{"unknown icmp", "icmp = \"some\"\n", `icmp "some"`},
		{"unknown proto", ok + "[[input]]\nproto = \"sctp\"\nports = [9]\n", `input rule 1: proto "sctp"`},
		{"ports without proto", ok + "[[input]]\nports = [22]\n", "input rule 1: proto and ports are set together"},
		{"proto without ports", ok + "[[input]]\nproto = \"tcp\"\n", "proto and ports are set together"},
		{"port zero", ok + "[[input]]\nproto = \"tcp\"\nports = [0]\n", "port 0: want 1 to 65535"},
		{"port too big", ok + "[[input]]\nproto = \"tcp\"\nports = [65536]\n", "port 65536"},
		{"port twice", ok + "[[input]]\nproto = \"tcp\"\nports = [80, 80]\n", "port 80 listed twice"},
		{"vrrp with ports", ok + "[[input]]\nproto = \"vrrp\"\nports = [112]\n", "input rule 1: ports: vrrp has no ports"},
		{"vrrp from ipv6", ok + "[[input]]\nfrom = [\"fe80::/10\"]\nproto = \"vrrp\"\n", "input rule 1: proto vrrp: matched as IPv4's IP protocol"},
		{"wrong type clamp_mss", ok + "clamp_mss = \"yes\"\n", "clamp_mss"},
		{"empty rule", ok + "[[input]]\n", "matches nothing"},
		{"interface with a space", ok + "[[input]]\nin = \"wg 0\"\nproto = \"udp\"\nports = [1]\n", `in "wg 0": not an interface name`},
		{"interface with a quote", ok + "[[route]]\nout = \"a\\\"b\"\n", "not an interface name"},
		{"interface too long", ok + "[[input]]\nin = \"abcdefghijklmnop\"\nproto = \"udp\"\nports = [1]\n", "not an interface name"},
		{"out on input", ok + "[[input]]\nout = \"eth0\"\n", "input rule 1: out:"},
		{"bad address", ok + "[[input]]\nfrom = [\"10.0.0.256\"]\n", "input rule 1: from:"},
		{"host bits", ok + "[[route]]\nto = [\"10.0.0.1/24\"]\n", "route 1: to: 10.0.0.1/24 has host bits set: write 10.0.0.0/24"},
		{"zone", ok + "[[input]]\nfrom = [\"fe80::1%eth0\"]\n", "plain IPv4 or IPv6"},
		{"mixed families in a set", ok + "[[input]]\nfrom = [\"10.0.0.1\", \"::1\"]\n", "mixes IPv4 and IPv6"},
		{"from and to in different families", ok + "[[input]]\nfrom = [\"10.0.0.1\"]\nto = [\"::1\"]\n", "different address families"},
		{"overlapping prefixes", ok + "[[input]]\nfrom = [\"10.0.0.0/8\", \"10.1.0.0/16\"]\n", "overlap"},
		{"range reversed", ok + "[[input]]\nfrom = [\"10.0.0.20-10.0.0.10\"]\n", "input rule 1: from: 10.0.0.20-10.0.0.10: its first address is above its last"},
		{"range in two families", ok + "[[input]]\nfrom = [\"10.0.0.1-::1\"]\n", "10.0.0.1-::1: its ends are in different address families"},
		{"range without an end", ok + "[[input]]\nfrom = [\"10.0.0.1-\"]\n", "input rule 1: from:"},
		{"range of prefixes", ok + "[[input]]\nfrom = [\"10.0.0.0/24-10.0.1.0/24\"]\n", "input rule 1: from:"},
		{"range of three", ok + "[[input]]\nfrom = [\"10.0.0.1-10.0.0.2-10.0.0.3\"]\n", "input rule 1: from:"},
		{"range with a zone", ok + "[[input]]\nfrom = [\"fe80::1%eth0-fe80::9\"]\n", "plain IPv4 or IPv6"},
		{"range mixed with ipv6", ok + "[[input]]\nfrom = [\"10.0.0.1-10.0.0.9\", \"::1\"]\n", "mixes IPv4 and IPv6"},
		{"range overlapping an address", ok + "[[input]]\nfrom = [\"10.0.0.1-10.0.0.9\", \"10.0.0.5\"]\n", "10.0.0.1-10.0.0.9 and 10.0.0.5 overlap"},
		{"range overlapping a prefix", ok + "[[route]]\nto = [\"10.0.1.5-10.0.2.9\", \"10.0.2.0/24\"]\n", "route 1: to: 10.0.1.5-10.0.2.9 and 10.0.2.0/24 overlap"},
		{"range touching an address", ok + "[[input]]\nfrom = [\"10.0.0.10\", \"10.0.0.11-10.0.0.20\"]\n", "10.0.0.10 and 10.0.0.11-10.0.0.20 are adjacent: write them as one range"},
		{"ssh from any shares its rule", ok + "[[input]]\nproto = \"tcp\"\nports = [22, 80]\n", "port 22 from any source is rate-limited"},
		{"ssh from any as tcp+udp", ok + "[[input]]\nproto = \"tcp+udp\"\nports = [22]\n", "port 22 from any source is rate-limited"},
		{"limit without rate", ok + lim + "{ burst = 5 }\n", `input rule 1: limit: rate "": want <n>/second, <n>/minute or <n>/hour`},
		{"limit rate unit misspelt", ok + lim + "{ rate = \"5/s\", burst = 5 }\n", `limit: rate "5/s"`},
		{"limit rate by the day", ok + lim + "{ rate = \"5/day\", burst = 5 }\n", `limit: rate "5/day"`},
		{"limit rate zero", ok + lim + "{ rate = \"0/second\", burst = 5 }\n", `limit: rate "0/second"`},
		{"limit rate negative", ok + lim + "{ rate = \"-1/second\", burst = 5 }\n", `limit: rate "-1/second"`},
		{"limit rate as a number", ok + lim + "{ rate = 5, burst = 5 }\n", "rate"},
		{"limit rate too big", ok + lim + "{ rate = \"4294967296/second\", burst = 5 }\n", `limit: rate "4294967296/second"`},
		{"limit without burst", ok + lim + "{ rate = \"5/second\" }\n", "input rule 1: limit: burst 0: want 1 to 4294967295"},
		{"limit burst negative", ok + lim + "{ rate = \"5/second\", burst = -1 }\n", "limit: burst -1"},
		{"limit burst too big", ok + lim + "{ rate = \"5/second\", burst = 4294967296 }\n", "limit: burst 4294967296"},
		{"misspelt limit key", ok + lim + "{ rate = \"5/second\", bucket = 5 }\n", `unknown key "input.limit.bucket"`},
		{"route limit bad rate", ok + "[[route]]\nin = \"wg0\"\nlimit = { rate = \"fast\", burst = 5 }\n", `route 1: limit: rate "fast"`},
		{"masquerade without from", ok + "[[masquerade]]\nout = \"eth0\"\n", "masquerade 1: from: empty"},
		{"masquerade without out", ok + "[[masquerade]]\nfrom = [\"10.0.0.2\"]\n", `masquerade 1: out ""`},
		{"masquerade to in another family", ok + "[[masquerade]]\nfrom = [\"10.0.0.2\"]\nto = [\"::1\"]\nout = \"eth0\"\n", "masquerade 1: from and to are in different address families"},
		{"masquerade bad to", ok + "[[masquerade]]\nfrom = [\"10.0.0.2\"]\nto = [\"10.0.0.0/8\", \"10.1.0.0/16\"]\nout = \"eth0\"\n", "masquerade 1: to: 10.0.0.0/8 and 10.1.0.0/16 overlap"},
		{"misspelt dnat key", ok + dnat + "destination = \"10.0.0.2\"\n", `unknown key "dnat.destination"`},
		{"dnat without in", ok + "[[dnat]]\nproto = \"tcp\"\nport = 22\ndest = \"10.0.0.2\"\n", `dnat 1: in "": not an interface name`},
		{"dnat bad in", ok + "[[dnat]]\nin = \"wg 0\"\nproto = \"tcp\"\nport = 22\ndest = \"10.0.0.2\"\n", `dnat 1: in "wg 0": not an interface name`},
		{"dnat to a prefix", ok + dnat + "to = \"10.0.0.0/24\"\ndest = \"10.0.0.2\"\n", "dnat 1: to:"},
		{"dnat to ipv6", ok + dnat + "to = \"fd00::1\"\ndest = \"10.0.0.2\"\n", "dnat 1: to: fd00::1: write one IPv4 address"},
		{"dnat without proto", ok + "[[dnat]]\nin = \"wg0\"\nport = 22\ndest = \"10.0.0.2\"\n", `dnat 1: proto "": want tcp, udp or tcp+udp`},
		{"dnat unknown proto", ok + "[[dnat]]\nin = \"wg0\"\nproto = \"sctp\"\nport = 22\ndest = \"10.0.0.2\"\n", `dnat 1: proto "sctp"`},
		{"dnat without port", ok + "[[dnat]]\nin = \"wg0\"\nproto = \"tcp\"\ndest = \"10.0.0.2\"\n", "dnat 1: port 0: want 1 to 65535"},
		{"dnat port too big", ok + "[[dnat]]\nin = \"wg0\"\nproto = \"tcp\"\nport = 65536\ndest = \"10.0.0.2\"\n", "dnat 1: port 65536"},
		{"dnat without dest", ok + dnat, "dnat 1: dest: empty"},
		{"dnat bad dest", ok + dnat + "dest = \"10.0.0.256\"\n", "dnat 1: dest:"},
		{"dnat dest ipv6", ok + dnat + "dest = \"::ffff:10.0.0.2\"\n", "dnat 1: dest: ::ffff:10.0.0.2: write one IPv4 address"},
		{"dnat dest_port too big", ok + dnat + "dest = \"10.0.0.2\"\ndest_port = 70000\n", "dnat 1: dest_port 70000: want 1 to 65535"},
		{"dnat dest_port negative", ok + dnat + "dest = \"10.0.0.2\"\ndest_port = -1\n", "dnat 1: dest_port -1"},
		{"misspelt keep_source key", ok + keep + "dest = [\"10.0.0.0/24\"]\n", `unknown key "keep_source.dest"`},
		{"keep_source without from", ok + "[[keep_source]]\nto = [\"10.0.0.0/24\"]\n", "keep_source 1: from: empty"},
		{"keep_source from a prefix", ok + "[[keep_source]]\nfrom = \"10.0.0.0/24\"\nto = [\"10.1.0.0/24\"]\n", "keep_source 1: from:"},
		{"keep_source from ipv6", ok + "[[keep_source]]\nfrom = \"fd00::1\"\nto = [\"10.1.0.0/24\"]\n", "keep_source 1: from: fd00::1: write one IPv4 address"},
		{"keep_source without to", ok + keep, "keep_source 1: to: empty"},
		{"keep_source to ipv6", ok + keep + "to = [\"fd00::/64\"]\n", "keep_source 1: to: IPv6"},
		{"keep_source bad to", ok + keep + "to = [\"10.0.0.0/8\", \"10.1.0.0/16\"]\n", "keep_source 1: to: 10.0.0.0/8 and 10.1.0.0/16 overlap"},
		{"keep_source bad out", ok + keep + "to = [\"10.1.0.0/24\"]\nout = \"br 0\"\n", `keep_source 1: out "br 0": not an interface name`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.toml))
			require.ErrorContains(t, err, tc.err)
		})
	}
}

// TestRenderValidates checks Render refuses a Host built in code that Parse would refuse.
func TestRenderValidates(t *testing.T) {
	_, err := Render(Host{ICMP: ICMPAll, Input: []Rule{{Proto: "tcp"}}})
	require.ErrorContains(t, err, "proto and ports are set together")
	_, err = Render(Host{})
	require.ErrorContains(t, err, "icmp")
}
