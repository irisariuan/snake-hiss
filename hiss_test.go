package hiss

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/sitelist"
)

func must(t *testing.T, src string, p *Place) *Set {
	t.Helper()
	s, errs := Compile(src, p)
	for _, e := range errs {
		x := e.(*Error)
		t.Errorf("%q: at %q: %v", src, src[x.Pos:min(x.End, len(src))], e)
	}
	return s
}

// The same rules in version 1 and 2 decide the same.
var pairs = [][2]string{
	{"video.example", "video.example"},
	{"=video.example", "=video.example"},
	{".video.example", ".video.example"},
	{"*.cdn.example", "*.cdn.example"},
	{"**.cdn.example", "**.cdn.example"},
	{"cdn-?.example.com", "cdn-?.example.com"},
	{"~ads", "~ads"},
	{`/^cdn\d+\./`, `/^cdn\d+\./`},
	{"video.example\n!bank.video.example", "video.example\n!bank.video.example"},
	{"drop:ads.example", "ads.example -> drop"},
	{"drop:or:(ads.example, track.example)", "(ads.example|track.example) -> drop"},
	{"drop:and:(~ads, not:ok.example)", "~ads and not ok.example -> drop"},
	{"drop:not:ok.example", "not ok.example -> drop"},
	{"drop[type=pretend]:ads.example", "ads.example -> drop(reply: pretend)"},
	{"drop[blockDNS=true]:ads.example", "ads.example -> drop(dns: true)"},
	{"redirect:old.example;to:new.example", "old.example -> redirect(new.example)"},
	{"video.example\ndrop:ads.video.example", "video.example\nads.video.example -> drop"},
	{"drop:~cdn\n!ok.example\n**.example.com", "~cdn -> drop\n!ok.example\n**.example.com"},
}

func TestSameAsVersion1(t *testing.T) {
	var names []string
	for _, base := range []string{"video.example", "cdn.example", "example.com", "ads.example", "track.example", "ok.example", "old.example", "ads.video.example", "bank.video.example", "ads.ok.example"} {
		for _, pre := range []string{"", "a.", "a.b.", "cdn-1.", "cdn7.", "my-ads.", "x"} {
			names = append(names, pre+base)
		}
	}
	for _, p := range pairs {
		old, errs := match.Compile(strings.Split(p[0], "\n"))
		if errs != nil {
			t.Fatal(errs)
		}
		s := must(t, p[1], Connections)
		for i, n := range names {
			for _, all := range [][]string{{n}, {n, names[(i*7+3)%len(names)]}} {
				want := "none"
				if r := old.MatchAny(all...); r.Excluded != "" {
					want = "out"
				} else if r.Drop {
					want = "drop"
				} else if _, ok := old.Redirect(all[0], netip.Addr{}); ok {
					want = "redirect"
				} else if r.Matched {
					want = "route"
				}
				if got := says(s.Decide(&Case{Names: all})); got != want {
					t.Errorf("%q for %v: %s, version 1 says %s", p[1], all, got, want)
				}
			}
		}
	}
}

func says(d Decision) string {
	switch {
	case d.Left != nil:
		return "out"
	case d.One != nil && len(d.One.Do) > 0:
		return d.One.Do[0].Name
	}
	return "none"
}

// Every form of version 1 for interception has one in version 2.
var inside = [][2]string{
	{"example.com", "example.com"},
	{"!bank.example", "!bank.example"},
	{"drop:example.com/ads", "example.com/ads -> drop"},
	{"drop:example.com;text:secret", `example.com and anywhere contains "secret" -> drop`},
	{"drop[in=upload;part=headers]:example.com;text:secret", `example.com and request_headers contains "secret" -> drop`},
	{`record[regex=true]:example.com;text:id=\d+`, `example.com and anywhere matches /id=\d+/ -> record`},
	{"record:example.com;text:token", `example.com and anywhere contains "token" -> record`},
	{"replace:example.com;text:old;to:new", `example.com -> replace("old", "new")`},
	{"replace:*;text:old;to:new", `* -> replace("old", "new")`},
	{"remove:example.com;text:old", `example.com -> remove("old")`},
	{`fake[status=404]:example.com/api;body:"not here"`, `example.com/api -> fake("not here", status: 404)`},
	{`append:example.com;body:"<p>hi</p>"`, `example.com -> append("<p>hi</p>")`},
	{`header:example.com;set:"User-Agent: Test"`, `example.com -> set_header("User-Agent", "Test")`},
	{"header:example.com;delete:Cookie", `example.com -> remove_header("Cookie")`},
	{"slow[delay=2s;speed=50KB]:example.com/video", "example.com/video -> slow(delay: 2s, speed: 50KB)"},
	{"replace:example.com;field:user.name;to:Bob", `example.com -> set_field("user.name", "Bob")`},
	{"remove:example.com;field:ads", `example.com -> remove_field("ads")`},
	{"append:example.com;field:user.tags;value:new", `example.com -> append_field("user.tags", "new")`},
	{`drop[param="id=1"]:example.com`, `example.com and param("id") == "1" -> drop`},
	{`drop[respheader="Content-Type: text/html*"]:example.com`, `example.com and response_header("Content-Type") matches "text/html*" -> drop`},
	{"drop[method=GET,POST;status=4xx]:example.com", "example.com and method in (GET|POST) and status in 400..499 -> drop"},
	{"rewrite:example.com/v1;to:/v2", `example.com/v1 -> rewrite("/v2")`},
	{"extension:example.com;run:clean", `example.com -> run("clean")`},
	{"drop[app=curl]:example.com;text:secret", `example.com and app("curl") and anywhere contains "secret" -> drop`},
}

func TestInterceptionForms(t *testing.T) {
	for _, p := range inside {
		if _, err := sitelist.Read(p[0]); err != nil {
			t.Errorf("version 1 %q: %v", p[0], err)
		}
		must(t, p[1], Interception)
	}
}

const long = `
const web     = app("/Applications/Safari.app") or app("Google Chrome*")
const cdn     = (cdn.example|edge.example)
const limit   = 10m
var   guests  = false

fn ads_of(name: site, word: text = "ads") = **.$name and ~$word
fn quiet(time: duration) = -> drop(reply: pretend, for: renewed $time)

ads_of(news.example) -> quiet($limit)
ads_of(shop.example, word: "promo") -> drop

switch.example -> set($guests, not $guests)
if $guests {
  bank.example -> drop
} else if $web and time in 22:00..07:00 {
  games.example
} else {
  $cdn and connected(video.example)
    -> route(for: idle 10m)
}
(www|api).shop.example/a -> drop   # a comment
shop.(example|test)
203.0.113.0/24
2001:db8::/32 -> drop
AS13335 and port == 443 -> drop
`

func TestLong(t *testing.T) {
	src := strings.Replace(long, "(www|api).shop.example/a", "(www|api).shop.example", 1)
	s := must(t, src, Connections)
	ask := func(open bool) func(string, map[string]*Node) (Value, bool) {
		return func(f string, in map[string]*Node) (Value, bool) {
			switch f {
			case "app":
				return Yes(in["name"].Value().Text == "Google Chrome*"), true
			case "time":
				return Value{Kind: Time, Num: 60}, true
			case "port":
				return Value{Kind: Number, Num: 443}, true
			case "connected":
				return Yes(open && in["to"].Site("a.video.example")), true
			}
			return Value{}, false
		}
	}
	for _, x := range []struct {
		name, addr, want string
		guests           bool
	}{
		{"my-ads.news.example", "", "drop", false},
		{"my-ads.shop.example", "", "route", false},
		{"promo.shop.example", "", "drop", false},
		{"bank.example", "", "drop", true},
		{"bank.example", "", "none", false},
		{"games.example", "", "route", false},
		{"games.example", "", "none", true},
		{"www.shop.example", "", "drop", false},
		{"shop.test", "", "route", false},
		{"", "203.0.113.7", "route", false},
		{"", "2001:db8::1", "drop", false},
		{"", "192.0.2.1", "none", false},
		{"", "198.51.100.1", "drop", false},
	} {
		c := &Case{Ask: ask(true), Var: func(string) (Value, bool) { return Yes(x.guests), true },
			Network: func(as string, a netip.Addr) (bool, bool) {
				return as == "AS13335" && a.String() == "198.51.100.1", true
			}}
		if x.name != "" {
			c.Names = []string{x.name}
		}
		if x.addr != "" {
			c.Addr = netip.MustParseAddr(x.addr)
		}
		if got := says(s.Decide(c)); got != x.want {
			t.Errorf("%+v: %s", x, got)
		}
	}
}

func TestStages(t *testing.T) {
	s := must(t, "(a.example|b.example)/x/*/y and method == POST -> drop\na.example -> fake(\"no\")", Interception)
	c := &Case{Names: []string{"b.example"}}
	if d := s.Decide(c); d.One != nil || len(d.Open) != 1 || d.Sure() {
		t.Errorf("before the request: %+v", d)
	}
	c.Path = "/x/1/y"
	method := "GET"
	c.Ask = func(string, map[string]*Node) (Value, bool) { return Value{Kind: Word, Text: method}, true }
	if d := s.Decide(c); d.One != nil || len(d.Open) != 0 {
		t.Errorf("GET: %+v", d)
	}
	method = "POST"
	if says(s.Decide(c)) != "drop" {
		t.Error("POST is not dropped")
	}
	c.Path = "/x/1/2/y"
	if says(s.Decide(c)) != "none" {
		t.Error("* crossed a /")
	}
}

func TestTriggers(t *testing.T) {
	s := must(t, `
var home = false
on connect(ads.example) and port == 443 -> drop
on connect(a.example|b.example) -> drop
on lookup(switch.example) -> set($home, not $home)
on lookup(cdn.example) -> route(for: renewed 10m)
on join("Home") -> set($home, true)
on leave -> set($home, false)
!ok.cdn.example
video.example`, Connections)
	ask := func(f string, in map[string]*Node) (Value, bool) {
		if f == "network" {
			return Yes(in["name"].Value().Text == "Home"), true
		}
		return Value{Kind: Number, Num: 443}, true
	}
	for _, x := range [][3]string{{"", "ads.example", "drop"}, {"connect", "ads.example", "drop"}, {"lookup", "ads.example", "none"}, {"", "b.example", "drop"},
		{"", "switch.example", "none"}, {"lookup", "switch.example", "set"}, {"lookup", "a.cdn.example", "route"}, {"lookup", "ok.cdn.example", "out"}, {"", "cdn.example", "none"},
		{"join", "", "set"}, {"leave", "", "set"}, {"lookup", "video.example", "none"}, {"", "video.example", "route"}} {
		c := &Case{Trigger: x[0], Ask: ask}
		if x[1] != "" {
			c.Names = []string{x[1]}
		}
		d := s.Decide(c)
		got := says(d)
		if len(d.All) > 0 {
			got = d.All[0].Do[0].Name
		}
		if got != x[2] {
			t.Errorf("%v: %s", x, got)
		}
	}
	must(t, `on request(shop.example/api) and method == POST -> record`, Interception)
}

func TestSeveral(t *testing.T) {
	s := must(t, `@rules 2
var n = false
ads.example, track.example and port == 443,
on lookup(cdn.example) -> drop(for: 10m), set($n, true)
on lookup(x.example), on lookup(~x.exa) -> set($n, not $n)
a.example, b.example`, Connections)
	c := &Case{Ask: func(string, map[string]*Node) (Value, bool) { return Value{Kind: Number, Num: 80}, true }}
	for _, x := range [][3]string{{"", "ads.example", "drop 1"}, {"", "track.example", "none 0"}, {"lookup", "cdn.example", "drop 1"}, {"", "cdn.example", "none 0"},
		{"lookup", "x.example", "none 1"}, {"", "b.example", "route 0"}} {
		c.Trigger, c.Names = x[0], []string{x[1]}
		d := s.Decide(c)
		if got := fmt.Sprint(says(d), " ", len(d.All)); got != x[2] {
			t.Errorf("%v: %s", x, got)
		}
	}
}

func TestTexts(t *testing.T) {
	s := must(t, `
const who  = "Ann"
const hi   = "Hello $who"
const cost = '$who\n'
var n = 1
fn both(a: text, b: text) = -> replace("$a", "$b")
a.example -> replace("$hi, ${who}!", "\$who \\ \"x\" $5 $")
b.example -> replace('C:\new\$who "x"', "$cost")
c.example -> both("$path", '$path')
d.example -> replace("$n of $url", "a\tb")
site("e.example/$who(1)") -> replace('', '')
f.example and request_url contains '/a*b' -> replace("\$path", "$path$cost")`, Interception)
	c := &Case{Var: func(string) (Value, bool) { return Value{Kind: Number, Num: 7}, true }}
	for i, want := range [][2]string{{"Hello Ann, Ann!", `$who \ "x" $5 $`}, {`C:\new\$who "x"`, `$who\n`}, {"/p", "$path"}, {"7 of /p", "a\tb"}, {"", ""}, {"$path", `/p$who\n`}} {
		for k := range want {
			got, ok := s.Text(s.Rules[i].Do[0].Args[k].Value, c, func(string) (string, bool) { return "/p", true })
			if got != want[k] || !ok {
				t.Errorf("%d %d: %q, not %q", i, k, got, want[k])
			}
		}
	}
	if _, ok := s.Text(s.Rules[2].Do[0].Args[0].Value, c, func(string) (string, bool) { return "", false }); ok {
		t.Error("an unknown path is taken as known")
	}
	for _, bad := range []string{`a.example -> fake("$nope")`, `a.example -> fake("$Nope")`, `a.example -> fake("\q")`, `a.example -> fake('it's')`, `a.example -> fake('a)`,
		"const a = \"$b\"\nconst b = \"$a\"\na.example -> fake(\"$a\")", `a.example and request_url == "$path" -> drop`, `const path = "x"`,
		`fn f(host: text) = -> fake("$host")`, "fn f(n: number) = -> fake(\"x\", status: $n)\na.example -> f(\"$path\")", `site("$path") -> drop`, `var v = "$path"`} {
		if s, errs := Compile(bad, Interception); len(errs) == 0 {
			t.Errorf("%q is taken: %d rules", bad, len(s.Rules))
		} else {
			t.Logf("%-60q %v", bad, errs[0])
		}
	}
	big := "const a = \"" + strings.Repeat("x", 100) + "\"\n"
	for i := 'b'; i < 'l'; i++ {
		big += fmt.Sprintf("const %c = \"%s\"\n", i, strings.Repeat("$"+string(i-1), 1)+strings.Repeat("${"+string(i-1)+"}", 20))
	}
	if _, errs := Compile(big+"a.example -> fake(\"$k\")", Interception); len(errs) == 0 {
		t.Error("a text without end is taken")
	}
}

func TestStars(t *testing.T) {
	policy := must(t, "video.example\n!bank.video.example\n~cdn and not ok.example -> drop\n**.net -> drop\n** -> route", Connections)
	mitm := must(t, "const mine = *\nfn only(s: site) = $s\nshop.example\nonly(*) -> record\n$mine and method == POST -> drop\n*/ads -> fake(\"\")\n!safe.shop.example", Interception)
	mitm.Also = []*Set{policy}
	for name, want := range map[string]int{"a.video.example": 1, "shop.example": 2, "my-cdn.org": 0, "a.net": 0, "other.example": 0, "ok.example": 0, "safe.shop.example": 0} {
		if d := mitm.Decide(&Case{Names: []string{name}, Path: "/"}); len(d.All) != want {
			t.Errorf("%s: %d rules, not %d", name, len(d.All), want)
		}
	}
	if says(mitm.Decide(&Case{Names: []string{"video.example"}, Path: "/ads/1"})) != "fake" {
		t.Error("*/ads")
	}
	every := must(t, "** -> drop", Connections)
	if says(every.Decide(&Case{Names: []string{"any.example"}})) != "drop" {
		t.Error("**")
	}
	for _, src := range []string{"const * = a.example", "var ** = true", "fn *() = a.example"} {
		if _, errs := Compile(src, Connections); len(errs) == 0 {
			t.Errorf("%q is taken", src)
		}
	}
}

func TestMistakes(t *testing.T) {
	for _, src := range []string{
		"block", "com", "ads.example ->", "ads.example -> blok", "a.example b.example", "!a.example -> drop", "a.example and !b.example -> drop",
		"method == POST -> drop(reply: maybe)", "/news -> drop", `a.example -> drop(reply: "pretend")`, "port == abc -> drop", "a.example -> drop(for: renewed 10)",
		"const a = $b\nconst b = $a\n$a -> drop", "fn f(x: site) = f($x)\nf(a.example) -> drop", "$nope", "(a.example|port == 1) -> drop", "if a.example {\nb.example",
		"a.example -> replace(\"a\", \"b\")", `a.example:8080`, "a.example -> set($x, true)", "const drop = a.example", "const on = a.example", "on lookup a.example -> drop", "on lookup(a.example) -> drop", "on lookup(a.example)", "on nothing(a.example) -> drop", "on join(\"Home\") -> drop", "on lookup(a.example) and port == 443 -> drop(for: renewed 1m)", "if extension('x') == 'y' { on lookup(a.example) -> drop(for: renewed 1m) }",
		"on lookup(192.0.2.1) -> drop(for: renewed 1m)", "on connect(port == 1) -> drop", "on connect(a.example) or b.example -> drop", "on join(a.example) -> drop", "on connect(a.example) -> drop\na.example -> route", "on every(5m) -> drop", "port", "port -> drop", "a.example and not time -> drop", "var n = 1\na.example and $n -> drop", "!a.example, b.example", "a.example, port == 1 and port == 2 -> drop", "var v = false\na.example -> set($v, true), drop, redirect(b.example)", "a.example -> route, drop", "a.example,, b.example", "on join(\"x\"), a.example -> drop", `a.example and port = 1 -> drop`, "not a.example", "}",
		"a.example or app('x') and port == 443 -> drop", "a.example and b.example -> drop", "a.example and not a.example -> drop", "port == 1 and port == 2 -> drop",
		"a.example -> drop\na.example -> route", "a.example -> drop, route", "fn f(x) = $x", "fn f(x: site) = $x\nf(\"text\") -> drop", "fn f(x: number) = **.$x and method == $x",
		"var v = false\na.example -> set($v, \"yes\")", "fn unused(x: text) = -> drop(for: renewed $x)", "time == 5 -> drop",
	} {
		s, errs := Compile(src, Connections)
		if len(errs) == 0 {
			t.Errorf("%q is taken: %d rules", src, len(s.Rules))
			continue
		}
		t.Logf("%-50q %v", src, errs[0])
	}
}

func FuzzCompile(f *testing.F) {
	f.Add(long)
	for _, p := range append(pairs, inside...) {
		f.Add(p[1])
	}
	f.Add(usesAll + "fn f(n: number[]) = risk($n) > 3\nif f(1|2) {\na.example and not over_limit(on_fail: drop) -> drop\n}\non lesson_done(\"a\"|\"b\") -> set($bonus, true)")
	have := kids(f)
	f.Fuzz(func(t *testing.T, src string) {
		with, _ := CompileWith(src, Connections, have)
		with.Decide(&Case{Names: []string{"a.example"}})
		s, _ := Compile(src, Interception)
		s.Decide(&Case{Names: []string{"a.example"}, Path: "/x"})
	})
}

func lists(n int) (old []string, text string) {
	for i := range n {
		old = append(old, fmt.Sprintf("drop:host%d.ads%d.example", i, i%997))
	}
	return old, strings.ReplaceAll(strings.Join(old, " -> drop\n"), "drop:", "") + " -> drop\n"
}

func BenchmarkCompile(b *testing.B) {
	old, text := lists(100_000)
	b.Run("v1", func(b *testing.B) {
		for b.Loop() {
			s, _ := match.Compile(old)
			s.MatchAny("x.example")
		}
	})
	b.Run("v2", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			Compile(text, Connections)
		}
	})
}

func BenchmarkDecide(b *testing.B) {
	old, text := lists(100_000)
	s1, _ := match.Compile(old)
	s2, errs := Compile(text, Connections)
	if len(errs) > 0 {
		b.Fatal(errs[0])
	}
	for _, n := range []string{"a.host5000.ads15.example", "www.other.example"} {
		b.Run("v1/"+n, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s1.MatchAny(n)
			}
		})
		c := &Case{Names: []string{n}}
		b.Run("v2/"+n, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s2.Decide(c)
			}
		})
	}
}

func TestGroups(t *testing.T) {
	for src, want := range map[string]string{
		"(www|api).a.example":                 "www.a.example api.a.example",
		"example.(com|org)":                   "example.com example.org",
		"=(www|api).a.example":                "=www.a.example =api.a.example",
		"~(ads|track)":                        "~ads ~track",
		"(a|b).(c|d).example":                 "a.c.example b.c.example a.d.example b.d.example",
		"*.(a|b).example":                     "*.a.example *.b.example",
		"cdn-(1|2).a.example":                 "cdn-1.a.example cdn-2.a.example",
		"(a|b)-x.example":                     "a-x.example b-x.example",
		"(a.example|b.example)/x/*":           "a.example/x/* b.example/x/*",
		"not =(a|b).example -> drop":          "=a.example =b.example",
		"(a|b).example, ~(c|d) -> drop":       "a.example b.example ~c ~d",
		"a.example/%61%20b":                   "a.example/%61%20b",
		"const x = example\n$x.(com|org)":     "example.com example.org",
		"const x = example\n${x}.(com|org)":   "example.com example.org",
		"const x = example\n$x.a.(com|org)/n": "example.a.com/n example.a.org/n",
	} {
		s := must(t, src, Interception)
		var got []string
		var walk func(n *Node)
		walk = func(n *Node) {
			if n.Op == OpSite {
				got = append(got, n.Text)
			}
			for _, k := range n.Kids {
				walk(k)
			}
		}
		for _, r := range s.Rules {
			walk(r.Target)
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: %s", src, g)
		}
		if f := Format(src); Format(f) != f {
			t.Errorf("%s: %s", src, f)
		}
		must(t, Format(src), Interception)
	}
	ten := "(a|b|c|d|e|f|g|h|i|j)"
	for _, src := range []string{
		`site("(a|b).example") -> drop`, `site("*.` + ten + `.example") -> drop`, "const g = '(a|b)'\n$g.example",
		ten + "." + ten + ".(a|b).example", "~(ads", "=(port == 1).example", "x.(a|b)(c|d).example", "a.example/%2A", "a.example/%zz", "a.example/(a|b)",
	} {
		if s, errs := Compile(src, Interception); len(errs) == 0 {
			t.Errorf("%s is taken: %d", src, len(s.Rules))
		} else {
			t.Log(src, errs[0])
		}
	}
	s := must(t, "a.example/%61%20b -> drop", Interception)
	if d := s.Decide(&Case{Names: []string{"a.example"}, Path: "/a b"}); d.One == nil {
		t.Error("an escaped path does not fit")
	}
}

// A name with stars means the same as in version 1.
func TestGlob(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	word := func(parts []string, n int) (s string) {
		for range 1 + r.IntN(n) {
			s += parts[r.IntN(len(parts))]
		}
		return
	}
	n := 0
	for range 60000 {
		p, err := match.Parse(word([]string{"a", "b", ".", "*", "**", "?"}, 7))
		if err != nil || p.Kind != match.Glob {
			continue
		}
		for range 5 {
			s := word([]string{"a", "b", ".", "a."}, 8)
			if got, want := globMatch(p.Value, s), p.Match(s); got != want {
				t.Fatalf("%s for %s: %v", p.Value, s, got)
			} else if got {
				n++
			}
		}
	}
	if n < 5000 {
		t.Errorf("only %d fitted", n)
	}
}

func TestInsideAGroup(t *testing.T) {
	for _, src := range []string{"example.(host|port)", "=(host|port).example", "~(port|method)", "(a|b).(c|port).example"} {
		for _, s := range Spans(src, Interception) {
			if s.Kind != SpanSite && s.Kind != SpanSign {
				if !strings.HasPrefix(src, "(") || s.Start > 5 {
					t.Errorf("%s: %q is a %s", src, src[s.Start:s.End], s.Kind)
				}
			}
		}
	}
	for _, src := range []string{"example.(", "=(", "~(ads|"} {
		if c := Complete(src, len(src), Interception, Known{}); len(c.Items) > 0 {
			t.Errorf("%s: %v", src, c.Items)
		}
	}
	for _, src := range []string{"const g =(port == 1)", "fn f(x: site) =(port == 1)"} {
		if a, b := Spans(src, Interception), Spans(strings.Replace(src, "=(", "= (", 1), Interception); len(a) != len(b) {
			t.Errorf("%s: %v, %v", src, a, b)
		} else {
			for i := range a {
				if a[i].Kind != b[i].Kind {
					t.Errorf("%s: %q is a %s", src, src[a[i].Start:a[i].End], a[i].Kind)
				}
			}
		}
	}
	if src := "const g =("; len(Complete(src, len(src), Interception, Known{}).Items) == 0 {
		t.Error("nothing behind " + src)
	}
	if c := Complete("(", 1, Interception, Known{}); len(c.Items) == 0 {
		t.Error("nothing in ( )")
	}
}

func TestListOfHeaders(t *testing.T) {
	s := must(t, `const v = "1"`+"\n"+`a.example -> fake("x", header: ["X-A: $host", 'X-B: $host', "X-C: $v"])`, Interception)
	head := s.Rules[0].Do[0].Args[1].Value
	var got []string
	for _, k := range head.Kids {
		text, _ := s.Text(k, &Case{}, func(string) (string, bool) { return "a.example", true })
		got = append(got, text)
	}
	if want := []string{"X-A: a.example", "X-B: $host", "X-C: 1"}; !slices.Equal(got, want) {
		t.Error(got)
	}
	for _, bad := range []string{`fake("x", header: ["$host", 1])`, `fake("x", header: ["$host", ["a"]])`, `fake("x", header: ["$nothing"])`} {
		if _, errs := Compile("a.example -> "+bad, Interception); len(errs) == 0 {
			t.Error(bad, "is taken")
		}
	}
	must(t, `a.example -> replace("a", "b", in: response_headers)`, Interception)
}

// * is what version 1 makes of it in a MITM tab: what the policy takes.
func TestNamed(t *testing.T) {
	rules := "a.example\nb.example -> drop\napp('curl') and c.example -> drop\napp('curl') and d.example\ne.example -> redirect(x.example)\n!no.a.example\n!(app('curl') and app.a.example)\n!app('wget')\nif connected(f.example) {\n  g.example\n}\n!(app('x') or h.a.example)\n~cdn and not bank.cdn.example and (.i.example|.j.example)"
	mitm := must(t, "*\nm.example/x -> drop", Interception)
	mitm.Also = []*Set{must(t, rules, Connections)}
	for name, want := range map[string]bool{"a.example": true, "www.a.example": true, "b.example": false, "c.example": false, "d.example": true, "e.example": true, "x.example": false,
		"no.a.example": false, "app.a.example": false, "h.a.example": false, "f.example": false, "g.example": true, "m.example": true,
		"cdn.i.example": true, "x.i.example": false, "cdn.example": false, "bank.cdn.example": false} {
		if got := len(mitm.Decide(&Case{Names: []string{name}, Path: "/"}).All) > 0; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestClock(t *testing.T) {
	ok := func(text string) *Set {
		t.Helper()
		s, errs := Compile(text, Connections)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", text, errs)
		}
		return s
	}
	for text, minute := range map[string]int{
		`on time(22:00) -> turn_on("Work")`: 22 * 60,
		"const late = 07:05\non time($late) and weekday == sat -> turn_off(\"Work\"), turn_on(\"Home\")": 7*60 + 5,
		"var n = 0\non time(00:00) -> set($n, 1)":                                                        0,
		"fn off(p: text) = -> turn_off($p)\non time(01:00) -> off(\"a\")":                                60,
	} {
		if r := ok(text).Rules[0]; r.Trigger != "time" || r.Minute != minute {
			t.Errorf("%s: %+v", text, r)
		}
	}
	for text, want := range map[string]string{
		`on time -> turn_on("a")`:                                                        "say when",
		`on time(22:00..23:00) -> turn_on("a")`:                                          "one time of day",
		`on time(22) -> turn_on("a")`:                                                    "one time of day",
		`on time("22:00") -> turn_on("a")`:                                               "one time of day",
		`on time(22:00) -> drop`:                                                         "nothing to drop",
		`on time(22:00) and port == 5 -> turn_on("a")`:                                   "nothing is known of port",
		"var v = 'a'\non time(22:00) -> turn_on(\"$v\")":                                 "known when saving",
		`on time(22:00) -> turn_on("")`:                                                  "write its name",
		`on time(22:00) and a.example -> turn_on("a")`:                                   "no connection",
		`if a.example { on time(22:00) -> turn_on("a") }`:                                "no connection",
		"on time(22:00) -> turn_on('a')\non time(22:00) -> turn_off('a')":                "an earlier line",
		"on time(22:00) -> turn_on('a'), turn_off('b')\non time(22:00) -> turn_off('a')": "an earlier line",
		`on time(22:00) -> turn_on`:                                                      "policy",
		`on time(22:00) and connected(a.example) -> turn_on("a")`:                        "nothing is known of connected",
		`on time(22:00) -> turn_on("a"), turn_off("a")`:                                  "on and off",
		`a.example -> turn_on("a")`:                                                      "a connection does not turn_on",
		"@rules 2\na.example -> turn_on('a')":                                            "only the clock",
		"@rules 2\non join('Home') -> turn_on('a')":                                      "came with version 2.1",
		"@rules 2\non join('Home') -> turn_off('a')":                                     "came with version 2.1",
		"@rules 2\non leave('Home') -> turn_on('a')":                                     "came with version 2.1",
		"@rules 2\non leave('Home') -> turn_off('a')":                                    "nothing to turn_off",
		"on join -> turn_off('a')":                                                       "say on which network",
		"on join and network('Home') -> turn_off('a')":                                   "say on which network",
		"on join('') -> turn_off('a')":                                                   "say on which network",
		"fn off() = -> turn_off('a')\nconst n = ''\non join('Home'|$n) -> off()":         "say on which network",
		"on leave('Home') -> turn_off('a')":                                              "on leave turns no policy off",
		"fn off() = -> turn_off('a')\non leave -> off()":                                 "on leave turns no policy off",
		"on leave('Home'), on join('Home') -> turn_off('a')":                             "on leave turns no policy off",
		"on join('Home') -> turn_off('a')\non join('Home') -> turn_on('a')":              "an earlier line",

		`on lookup(a.example) -> turn_off("a")`:                      "nothing to turn_off",
		"fn off(p: text) = -> turn_off($p)\na.example -> off(\"a\")": "a connection does not turn_off",
	} {
		if _, errs := Compile(text, Connections); len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", text, errs)
		}
	}
}

// Naming says the same of every site as the set that it is from.
func TestNaming(t *testing.T) {
	text := "@rules 2\na.example\nb.example or ~c -> drop\n!x.a.example\nport == 443 and (d.example|=e.example) -> route\nf.example -> redirect(g.example)\nif time in 08:00..09:00 {\n  not h.example and h2.example\n  !y.example\n}\ny.example -> route, set($v, true)\nvar v = false"
	one, errs := Compile(text, Connections)
	other, more := Compile("@rules 2\nz.example\n!d.example", Connections)
	all, err := Join(one, other)
	if len(errs)+len(more) > 0 || err != nil {
		t.Fatal(errs, more, err)
	}
	few := all.Naming()
	if len(few.Rules) != len(all.Rules)-1 {
		t.Errorf("%d of %d rules", len(few.Rules), len(all.Rules))
	}
	for _, n := range []string{"a.example", "x.a.example", "b.example", "c", "d.example", "e.example", "s.e.example", "f.example", "g.example", "h2.example", "y.example", "z.example", "q.example"} {
		if few.name(n) != all.name(n) {
			t.Errorf("%s: %v, want %v", n, few.name(n), all.name(n))
		}
	}
	if !few.name("a.example") || few.name("b.example") || few.name("x.a.example") {
		t.Error("the wrong sites")
	}
}

func TestRenameExtensions(t *testing.T) {
	to := func(name string) string {
		return map[string]string{"pick": "pick-2", "Guard": "Guard's", "": "none"}[name]
	}
	keep := func(name string) string {
		if now := to(name); now != "" {
			return now
		}
		return name
	}
	for in, want := range map[string]string{
		"extension(on_fail:drop, 'pick') == 'x' -> route":                                           `extension(on_fail:drop, "pick-2") == 'x' -> route`,
		"const p = 'pick'\nconst p = 'q'\nextension($p) == 'x' -> route":                            "const p = 'pick'\nconst p = 'q'\nextension(\"pick-2\") == 'x' -> route",
		"extension('pick') == 'pick' -> route # pick":                                               `extension("pick-2") == 'pick' -> route # pick`,
		"extension(on_fail: drop, name:\"pick\") == 'x' -> route\nextension('own') == 'y' -> route": "extension(on_fail: drop, name:\"pick-2\") == 'x' -> route\nextension('own') == 'y' -> route",
		"const p = 'pick'\nextension($p) and a.example\ndevice($p) -> drop":                         "const p = 'pick'\nextension(\"pick-2\") and a.example\ndevice($p) -> drop",
		"const p = 'pick'\nextension(name:$p)":                                                      "const p = 'pick'\nextension(name:\"pick-2\")",
		"fn ask(n: text) = extension($n) == 'x'\nask('pick') and a.example":                         "fn ask(n: text) = extension(\"none\") == 'x'\nask('pick') and a.example",
		"fn ask(n:text) = extension(\"a$n\") == 'x'\nask('b')\nextension('c')":                      "fn ask(n:text) = extension(\"a$n\") == 'x'\nask('b')\nextension('c')",
		"@place foo\nextension('pick')":                                                             "@place foo\nextension(\"pick-2\")",
		"extension('Guard')":                                                                        `extension("Guard's")`,
		"a.example\nextension(":                                                                     "a.example\nextension(",
	} {
		got := RenameExtensions("@rules 2.1\n"+in, keep)
		if got != "@rules 2.1\n"+want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
		a, bad := Compile("@rules 2.1\n"+in, Connections)
		b, now := Compile(got, Connections)
		if len(bad) != len(now) || len(a.Rules) != len(b.Rules) {
			t.Errorf("%s: %v, %v", got, bad, now)
		}
	}
}

// What reads as an address is one, however it is written.
func TestAddresses(t *testing.T) {
	for _, x := range [][2]string{
		{"(10.0.0.1|10.0.0.2) -> drop", "(10.0.0.1|10.0.0.2) -> drop"},
		{"10.0.0.(1|2) -> drop", "(10.0.0.1|10.0.0.2) -> drop"},
		{"(10.0.0.2/31|a.example) -> drop", "(10.0.0.2/31|a.example) -> drop"},
		{"(as1|2001:db8::1|a.example) -> drop", "(AS1|2001:db8::1|a.example) -> drop"},
		{"(10.0.0.1|10.1.0.0)/16 -> drop", "(10.0.0.0/16|10.1.0.0/16) -> drop"},
		{"const n = 1\n(10.0.0.$n|a.example) -> drop", "(10.0.0.1|a.example) -> drop"},
		{"fn h(n: number) = 10.0.0.$n\nh(1) -> drop", "10.0.0.1 -> drop"},
		{"=10.0.0.1 -> drop", "10.0.0.1 -> drop"},
		{"10.0.0.1/ -> drop", "10.0.0.1 -> drop"},
		{"site('10.0.0.1') -> drop", "10.0.0.1 -> drop"},
		{"(=as1|10.0.0.1) -> drop", "(/^as1$/|10.0.0.1) -> drop"},
		{"** -> drop\n!(10.0.0.1|a.example)", "** -> drop\n!(10.0.0.1|a.example)"},
	} {
		a, b := must(t, x[0], Connections), must(t, x[1], Connections)
		did := map[string]bool{}
		for _, site := range []string{"a.example", "b.example", "as1", "10.0.0.1"} {
			for _, addr := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "2001:db8::1"} {
				for _, in := range []bool{true, false} {
					c := &Case{Names: []string{site}, Addr: netip.MustParseAddr(addr), Network: func(string, netip.Addr) (bool, bool) { return in, true }}
					got, want := says(a.Decide(c)), says(b.Decide(c))
					if got != want {
						t.Errorf("%s: %s at %s: %s and not %s", x[0], site, addr, got, want)
					}
					did[got] = true
				}
			}
		}
		if len(did) < 2 {
			t.Errorf("%s: always %v", x[0], did)
		}
	}
}
