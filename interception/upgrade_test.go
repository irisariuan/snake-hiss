package interception_test

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// A MITM tab in version 2 makes the same of a request after Upgrade, where that names
// nothing lost.
func TestUpgradeMeansTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	word := func() string { return one("'a'", "'b'", "'ab'", "'ba'", "'c'", "'abc'", "/a+/", "/[bc]/") }
	act := func() string {
		to := one("x", "a", "b", "xy")
		return one("replace("+word()+", '"+to+"', in: "+one("response_body", "response_body", "request_body", "messages", "response_headers", "request_url")+")",
			"remove("+word()+", in: response_body)", "append('"+to+"', in: response_body)", "set_header('Z-"+one("Q", "R")+"', '"+to+"')",
			"set_header('Z-Q', '"+to+"', in: response)", "add_header('Z-Q', '"+to+"', in: response)", "remove_header('Z-Q', in: response)", "set_field('k', '"+to+"', in: response)", "set_field('k.a', '"+to+"', in: response)", "append_field('l', '"+to+"', in: response)", "remove_field('k', in: response)",
			"rewrite('/"+to+"')", "slow(delay: 1s)", "slow(delay: 2s)", "replace("+word()+", '"+to+"')", "fake('"+to+"')", "fake('"+to+"', status: 404)", "drop", "record", "set($b, not $b)", "set($b, true)", "set($v, 1)", "set($v, 2)")
	}
	cond := func() string {
		return one("a.example", "a.example", "~exam", "b.example", "a.example/x", "a.example and method == GET", "a.example and method == POST", "a.example and status == 200", "a.example and status == 404",
			"not b.example", "a.example, b.example", "a.example and $v == 1", "a.example or b.example", "a.example and response_body contains "+word())
	}
	n := 6000
	if testing.Short() {
		n /= 3
	}
	taken, lost, bad := 0, map[string]int{}, 0
	for range n {
		lines := []string{"@rules 2", "var v = 0", "var b = false"}
		for range 2 + r.IntN(3) {
			s := cond() + " -> " + act()
			if r.IntN(3) == 0 {
				s += ", " + act()
			}
			lines = append(lines, s)
		}
		old := strings.Join(lines, "\n")
		d, errs := Compile(old, nil)
		if len(errs) > 0 {
			bad++
			continue
		}
		u := hiss.Upgrade("", old)
		if i := slices.IndexFunc(u.Notes, func(n hiss.UpgradeNote) bool { return n.Lost }); i >= 0 {
			k := u.Notes[i].Text
			if lost[k]++; lost[k] < 2 {
				t.Logf("lost: %s\n%s\n%q: %s", old, u.Text, u.Notes[i].Rule, k)
			}
			continue
		}
		taken++
		o, errs := Compile(u.Text, nil)
		if len(errs) > 0 {
			t.Fatalf("%v\n%s", errs, u.Text)
		}
		for range 8 {
			e := exchange{method: one("GET", "POST"), url: "https://" + one("a.example", "a.example", "b.example", "www.a.example") + one("/x", "/abcab?q=a", "/"), sent: "bca ab", status: []int{200, 404}[r.IntN(2)], got: one("abc ba aab", "x", `{"k":"ab","l":["a"]}`), answer: http.Header{"Z-Q": {"abc"}}, msgSent: "cab", msgGot: "bab"}
			host, _, _ := strings.Cut(strings.TrimPrefix(e.url, "https://"), "/")
			run := func(d *Rules) string {
				s := ruleset.NewSessions()
				out := e.run(t, d.For(Conn{Site: host, Device: "d", Sessions: s})) + "\n$v, $b:"
				for _, name := range []string{"v", "b"} {
					v, _ := s.Vars(0, "d", "interception", d.Set()).Now()(name)
					out += fmt.Sprint(" ", v.Num)
				}
				var told []string // how often something is told does not count, nor a record of what is blocked
				for _, s := range strings.SplitAfter(out, ";") {
					if !strings.HasPrefix(s, "set ") && !(strings.HasPrefix(s, "record ") && (slices.Contains(told, s) || strings.Contains(out, "drop "))) {
						told = append(told, s)
					}
				}
				out = strings.Join(told, "")
				if i := strings.Index(out, "fake HTTP"); i >= 0 {
					out = out[i:] // what was made of the request before went nowhere
				}
				return out
			}
			if x, y := run(d), run(o); x != y {
				t.Fatalf("%+v\n%s\n= %s\n\n%s\n= %s", e, old, x, u.Text, y)
			}
		}
	}
	all := 0
	for _, n := range lost {
		all += n
	}
	if t.Log(taken, bad, lost); taken < n/2 || all > taken/15 {
		t.Error(taken, all)
	}
}

// A rewrite excludes others and changes what a replace looks at.
func TestUpgradeRewrite(t *testing.T) {
	for _, x := range [][2]string{
		{"~exam -> rewrite('/x')\na.example -> rewrite('/b'), replace('q', 'a', in: request_url)",
			"  sequence {\n    ~exam     -> rewrite('/x')\n    a.example -> replace('q', 'a', in: request_url)\n  }\n# never counted: a.example -> rewrite('/b')\n"},
		{"~a -> rewrite('/x')\n~b -> rewrite('/b'), replace('q', 'a', in: request_url)",
			"  sequence {\n    ~a              -> rewrite('/x')\n    ~b and not (~a) -> rewrite('/b')\n    ~b              -> replace('q', 'a', in: request_url)\n  }\n"},
	} {
		if u := hiss.Upgrade("", "@rules 2\n"+x[0]); u.Text != "@rules 2.1\n\n@place mitm {\n"+x[1]+"}\n" {
			t.Errorf("%s\n%v", u.Text, u.Notes)
		}
	}
}
