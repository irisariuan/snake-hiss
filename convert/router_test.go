package convert

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/ruleset"
)

func forRouter(t *testing.T, text string) (lines []string, errs []RouterError) {
	t.Helper()
	s, bad := hiss.Compile("@rules 2\n"+text, hiss.Connections)
	if len(bad) > 0 {
		t.Fatalf("%q: %v", text, bad)
	}
	rules, errs := ForRouter(s)
	for _, r := range rules {
		lines = append(lines, r.Line)
	}
	return lines, errs
}

func TestForRouter(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                                                                                            "example.com",
		"!(=ok.example)":                                                                                         "!=ok.example",
		"!(a.example|b.example)":                                                                                 "!a.example\n!b.example",
		"a.example or 192.0.2.0/24 or AS13335":                                                                   "a.example\ncidr:192.0.2.0/24\nasn:13335",
		"(192.0.2.1|a.example) -> drop":                                                                          "drop:cidr:192.0.2.1\ndrop:a.example",
		"AS13335, ~ads -> drop(reply: pretend)":                                                                  "drop[type=pretend]:asn:13335\ndrop[type=pretend]:~ads",
		"~ads and not ok.example -> drop(dns: true)":                                                             "drop[blockdns=1]:and:(~ads, not:ok.example)",
		"(~ads and x.example) or y.example -> drop":                                                              "drop:and:(~ads, x.example)\ndrop:y.example",
		"a.example -> redirect(b.example)":                                                                       "redirect:a.example;to:b.example",
		"192.0.2.1 -> redirect(192.0.2.2)":                                                                       "redirect:cidr:192.0.2.1;to:192.0.2.2",
		"a.example -> route(for: 10m, share: global)":                                                            "route[ttl=10m;share=global]:a.example",
		"on lookup(a.example) -> drop(for: 90s)":                                                                 "drop[ttl=90s;onlookup=1]:a.example",
		"a.example -> route(reverse_dns: true)":                                                                  "route[matchreversedns=1]:a.example",
		"~a and not b.example -> route(for: 1h)":                                                                 "route[ttl=1h]:and:(~a, not:b.example)",
		"extension('pick') == 'work' -> route":                                                                   "extension:pick;is:work",
		"extension('p') == 'yes' -> route\nextension('p') == 'block' -> drop":                                    "extension:p",
		"extension('p', on_fail: drop) == 'yes' -> route":                                                        "extension[onfail=block]:p",
		"extension('p') == 'yes' -> route\nextension('p', on_fail: drop) == 'block' -> drop":                     "extension[onfail=block]:p",
		"c.test\nconnected(c.test) and ~e and not (c.test or d.test) -> drop":                                    "c.test\nif:c.test;then:drop:and:(~e, not:or:(c.test, d.test))",
		"c.test\nx.example -> route(for: 10m)\nconnected(c.test) and y.example -> drop(for: 1h)":                 "c.test\nroute[ttl=10m]:x.example\nif:c.test;then:drop[ttl=1h]:y.example",
		"a.example\nconnected(a.example) and ~b and not a.example -> drop":                                       "a.example\nif:a.example;then:drop:and:(~b, not:a.example)",
		"a.example\nif not connected(a.example) {\n b.example -> drop\n}":                                        "a.example\nif:not:not:a.example;then:route:=nothing.invalid;else:drop:b.example",
		"const ads = a.example or b.example\nfn off(t: duration) = -> drop(for: $t)\n$ads -> off(1m)\nc.example": "c.example\ndrop[ttl=1m]:or:(a.example, b.example)",
	} {
		got, errs := forRouter(t, in)
		if s := strings.Join(got, "\n"); s != want || len(errs) > 0 {
			t.Errorf("%s:\n%s\nwant\n%s\n%v", in, s, want, errs)
		}
	}
	for in, want := range map[string]string{
		"a.example and port == 443 -> drop":             "the port",
		"a.example and protocol == udp -> drop":         "the protocol",
		"a.example and time in 22:00..07:00 -> drop":    "time yet",
		"app('curl') and a.example":                     "which app",
		"group('TV') and a.example":                     "choose the devices",
		"a.example and not network('x')":                "own network",
		"var x = false\n$x and a.example":               "no variables",
		"var x = false\na.example -> set($x, true)":     "cannot do set",
		"on time(22:00) -> turn_on('x')":                "on time",
		"on join('x') -> turn_on('x')":                  "",
		"* -> drop":                                     "* alone",
		"a.example and not b.example -> route":          "line of their own",
		"!192.0.2.1":                                    "names of sites only",
		"!(a.example and ~b)":                           "names of sites only",
		"connected(a.example) and b.example":            "add a line a.example",
		"connected(a.example) or b.example -> drop":     "write two rules",
		"connected(a.example) -> drop":                  "names the sites",
		"192.0.2.1 -> drop(dns: true)":                  "is for names",
		"192.0.2.1 -> drop(for: 1m)":                    "line of their own",
		"a.example -> drop(dns: true, for: 1m)":         "does not go with for",
		"a.example -> drop(share: global)":              "goes with for",
		"a.example -> drop(for: 1m, share: 'a;ttl=9h')": "cannot",
		"extension('p') contains 'x' -> route":          "one word",
		"extension('p') == 'block' -> drop":             "beside a rule",
		"c.test\nx.example\nconnected(c.test) and x.example -> drop\nconnected(x.example) and z.test -> drop": "and not x.example",
		"c.test\nconnected(c.test) and ~e -> drop":                                                            "and not c.test",
		"c.test\nconnected(c.test) and x.example -> drop(for: 1h)\nx.example -> route(for: 10m)":              "too early",
		"on lookup(x.example) -> drop(for: 1h)\na.x.example -> route(for: 10m)":                               "too early",
		"extension('p;is:work') == 'yes' -> route":                                                            "no name",
		"extension('p # x') == 'yes' -> route":                                                                "no name",
		"192.0.2.1 -> redirect(192.0.2.2)\nx.example -> redirect(q.example)":                                  "below them",
		"** and not /x  *.e/ -> drop":                                                                         "as \\s",
		"extension('p') == 'yes' -> drop":                                                                     "only says",
		"extension('p') == 'yes' and a.example -> route":                                                      "",
	} {
		s, bad := hiss.Compile("@rules 2\n"+in, hiss.Connections)
		if len(bad) > 0 {
			if want != "" {
				t.Errorf("%s: %v", in, bad)
			}
			continue
		}
		if _, errs := ForRouter(s); len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v, want %s", in, errs, want)
		}
	}
}

// What an extension adds to the rules is for a Snake App.
func TestForRouterExtensionNames(t *testing.T) {
	const use = "@rules 2.1\nuse late, seen from extension \"Kids\"\n"
	for rule, want := range map[string]string{
		"a.example and late(22) -> drop":                    "functions of an extension",
		"a.example and not late(22) -> route":               "functions of an extension",
		"var b = false\non seen -> set($b, true)":           "cannot do on seen",
		"var b = false\nlate(22) -> set($b, true, for: 1h)": "functions of an extension",
	} {
		s, errs := hiss.Compile(use+rule, hiss.Connections)
		if len(errs) > 0 {
			t.Fatal(rule, errs)
		}
		if _, errs := ForRouter(s); len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", rule, errs)
		}
	}
}

// Rules of version 1 come back as they were, and rules in Hiss decide the same.
func TestForRouterDecides(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	compared, some, tried, lost := 0, 0, 0, 0
	for range 6000 {
		lines := slices.DeleteFunc(anyPolicy(r), func(s string) bool { return strings.Contains(s, "app:") || strings.HasPrefix(s, "!cidr") })
		if !valid(lines) || len(lines) == 0 {
			continue
		}
		text := strings.TrimPrefix(Policy(lines, Options{Session: 10 * time.Minute}).Text, "@rules 2\n")
		if r.IntN(3) == 0 { // rules that version 1 did not have like that
			f := func() string { return pick(r, anyName(r), "="+anyName(r), "~ads", "~x") }
			text += pick(r,
				"("+f()+" and "+f()+") or not "+f()+" -> drop\n",
				f()+" or "+f()+"\n",
				f()+" and ("+f()+" or "+f()+") -> drop\n",
				"("+f()+" or "+f()+") and not (192.0.2.1 or "+f()+") -> drop\n",
				"not ("+f()+" or "+f()+") and "+f()+" -> drop(for: 1m)\n",
				"const k = "+f()+" or "+f()+"\n$k and not "+f()+" -> route(for: 2m)\n")
		}
		set, errs := ruleset.CompileHiss("@rules 2\n"+text, nil)
		if len(errs) > 0 {
			continue // it says the same twice
		}
		tried++
		back, bad := forRouter(t, text)
		if len(bad) > 0 {
			if e := bad[0].Error(); !strings.Contains(e, "add a line") && !strings.Contains(e, "line of their own") && !strings.Contains(e, "write **") && !strings.Contains(e, "does not block a site") && !strings.Contains(e, "too early") {
				t.Fatal(text, bad)
			}
			lost++
			continue
		}
		old := compile1(back)
		for range 10 {
			f := ruleset.Flow{Device: "d"}
			if r.IntN(5) > 0 {
				f.Names = append(f.Names, anyName(r))
			}
			if len(f.Names) == 0 || r.IntN(2) == 0 {
				f.Dst = netip.MustParseAddr(pick(r, "192.0.2.1", "192.0.2.200", "198.51.100.1"))
			}
			var open []string
			if r.IntN(2) == 0 {
				open = []string{anyName(r)}
			}
			says := old.decide("", open, f)
			f.Sessions = ruleset.NewSessions()
			if open != nil {
				f.Sessions.Opened(f.Device, open, netip.MustParseAddr("203.0.113.77"))
			}
			f.Facts = func(string, map[string]*hiss.Node) (hiss.Value, bool) { return hiss.Value{}, false }
			a := ruleset.Match(1, []*ruleset.Rules{set}, f)
			want := map[ruleset.Found]string{ruleset.Drop: "drop", ruleset.Route: "route"}[a.What]
			if a.To != "" {
				want = "redirect"
			} else if want == "" {
				want = "none"
			}
			if says != want {
				t.Fatalf("%v %v %v: %s, Hiss says %s\n%s\n---\n%s", open, f.Names, f.Dst, says, want, text, strings.Join(back, "\n"))
			}
			compared++
			if want != "none" {
				some++
			}
		}
	}
	t.Log(tried, lost, compared, some)
	if compared < 15000 || some < 4000 {
		t.Error("too few were compared:", tried, lost, compared, some)
	}
}

// Long lists take no time that grows with their square.
func TestForRouterLong(t *testing.T) {
	var a, b strings.Builder
	a.WriteString("c.test\n")
	for i := range 3000 {
		fmt.Fprintf(&a, "connected(c.test) and a%d.example -> drop(for: 1h)\nb%d.example -> route(for: 1h)\n", i, i)
		fmt.Fprintf(&b, " or %c%d.example", 'a'+i%2, i)
	}
	fmt.Fprintf(&a, "connected(c.test) and (z.example%s) and not c.test -> drop\n", b.String())
	s, bad := hiss.Compile("@rules 2\n"+a.String(), hiss.Connections)
	if len(bad) > 0 {
		t.Fatal(bad[0])
	}
	began := time.Now()
	if rules, errs := ForRouter(s); len(rules) != 6002 || len(errs) > 0 {
		t.Error(len(rules), errs)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Error(d)
	} else {
		t.Log(d)
	}
}
