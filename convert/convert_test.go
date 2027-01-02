package convert

import (
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/match"
	"github.com/irisariuan/snake-hiss/ruleset"
	"github.com/irisariuan/snake-hiss/sitelist"
)

var rowRe = regexp.MustCompile("(?m)^\\| `([^`]+)` \\| `([^`]+)` \\|")

// The tables of LANGUAGE.md say what each form becomes, and the converter writes it.
func TestAsDocumented(t *testing.T) {
	b, err := os.ReadFile("../LANGUAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	_, doc, _ := strings.Cut(string(b), "\n### Policy rules")
	policy, mitm, ok := strings.Cut(doc, "\n### MITM rules")
	if !ok {
		t.Fatal("the headings are gone")
	}
	mitm, _, _ = strings.Cut(mitm, "\n## ")
	n := 0
	for i, part := range []string{policy, mitm} {
		for _, m := range rowRe.FindAllStringSubmatch(part, -1) {
			n++
			old := strings.ReplaceAll(m[1], `\|`, "|")
			want := strings.ReplaceAll(m[2], `\|`, "|")
			f := Policy
			if i == 1 {
				f = Interception
			}
			in := []string{old}
			if strings.Contains(old, ":*;") {
				in = append([]string{"*"}, in...)
				want = "*\n" + want
			}
			r := f(in, Options{})
			if strings.Contains(want, "for:") { // as it is from version 2.2 on
				r.Text = strings.Replace(hiss.Upgrade22(hiss.Upgrade(r.Text, "").Text).Text, "2.2", "2", 1)
			}
			if got := plain(r.Text); !strings.HasPrefix(got, plain("@rules 2\n"+want)) {
				t.Errorf("%s\n became %s\n and not  %s %v", old, got, want, r.Notes)
			}
		}
	}
	if n < 34 {
		t.Errorf("only %d rows", n)
	}
}

func plain(s string) string {
	s = strings.NewReplacer(`"`, `'`, "\n", " ").Replace(s)
	return strings.Join(strings.Fields(s), " ")
}

var golden = []struct {
	mitm     bool
	in, want string
	lost     int
}{
	{in: "# head\nvideo.example   # c\n\nx.example # d", want: "# head\nvideo.example # c\n\nx.example # d"},
	{in: "video.example\ndrop:video.example", want: "# never counted: video.example\nvideo.example -> drop"},
	{in: "video.example\nvideo.example", want: "video.example\nvideo.example"},
	{in: "*\n**", want: "/^[^.]*$/\n**"},
	{in: "(www|api).x.example\n!(a|b).example\nor:(a.example,b.example", want: "(www|api).x.example\n!(a|b).example\n# not converted: or:(a.example,b.example", lost: 1},
	{in: "asn:AS13335\ncidr:10.1.2.3/8\n!ip:1.2.3.4\ndrop:cidr:9.9.9.0/24\nip:nas", want: "AS13335\n10.0.0.0/8\n!1.2.3.4\n9.9.9.0/24 -> drop\n# not converted: ip:nas", lost: 1},
	{in: "/a/b/\n!re:^x$", want: `/a\/b/` + "\n!/^x$/"},
	{in: "route:z.example\ndrop[ttl=10m;type=reject]:ads.example", want: "z.example\nads.example -> drop(reply: refuse, for: 10m)"},
	{in: "route[onlookup=true;ttl=90s]:or:(a.example,b.example)", want: "on lookup(a.example|b.example) -> route(for: 90s)"},
	{in: "session[ttl=1h;share=global;share=my phone]:a.example", want: "a.example -> route(for: 1h, share: global)"},
	{in: "session[ttl=1h;share=tv;share=my phone]:a.example", want: "a.example -> route(for: 1h, share: ['tv', 'my phone'])"},
	{in: "route[ttl=-1;set=toggle]:sw.example", want: "var switched_1 = false\non lookup(sw.example) -> set($switched_1, not $switched_1)\nsw.example and $switched_1"},
	{in: "drop[ttl=-1]:sw.example\ndrop[ttl=-1;set=off]:off.example", want: "sw.example -> drop\n# not converted: drop[ttl=-1;set=off]:off.example", lost: 1},
	{in: "if:or:(a.example,not:b.example);then:route[ttl=5m]:b.example;else:drop:and:(~x,not:c.example)",
		want: "if connected(a.example) or not connected(b.example) {\n  b.example -> route(for: 5m)\n} else {\n  ~x and not c.example and not a.example -> drop\n}\na.example # the if above asks about it"},
	{in: "if:a.example;then:route:b.example;finally:drop:d.example",
		want: "if connected(a.example) {\n  b.example\n  d.example and not b.example -> drop\n} else {\n  d.example -> drop\n}\na.example # the if above asks about it"},
	{in: "extension:pick;is:Work;on_fail:drop", want: "", lost: -1},
	{in: "app:name:/^py(thon)?3$/\napp:name:id:x\napp:children:name:where:a*", want: "app('re:^py(thon)?3$')\napp('=id:x')\napp('[w]here:a*', children: true)"},
	{in: "app:path:/opt/x\napp:path:curl\napp:name:/opt", want: "app('/opt/x')\n# not converted: app:path:curl\n# not converted: app:name:/opt", lost: 2},
	{in: "app:curl\napp:folder:/Applications/X\napp:children[depth=2]:name:foo\n!app:children:/usr/bin/bar\napp:device:my phone\napp:group:kids",
		want: "app('curl')\napp(folder: '/Applications/X')\napp('foo', children: 2)\n!app('/usr/bin/bar', children: true)\ndevice('my phone')\ngroup('kids')"},
	{in: "app[tag=web]:!bank.example\napp[tag=web]:/Applications/Safari.app\napp[tag=web,route=false]:folder:/x\napp[tag=web]:drop:ads.example\napp[tag=web]:cidr:10.0.0.0/8",
		want: "const web = app('/Applications/Safari.app') or app(folder: '/x')\n!($web and bank.example)\napp('/Applications/Safari.app')\n# app[tag=web,route=false]:folder:/x is $web\n$web and ads.example -> drop\n$web and 10.0.0.0/8"},
	{in: "app[tag=port]:/bin/a\napp[tag=2 b]:/bin/b\napp[tag=2 b]:x.example", want: "const app_port = app('/bin/a')\nconst app_2_b = app('/bin/b')\napp('/bin/a')\napp('/bin/b')\n$app_2_b and x.example"},
	{in: "app:(name:curl):drop:or:(a.example,b.example)\napp:(pid:12):1.2.3.0/24\napp[tag=zz]:a.example", want: "app('curl') and (a.example|b.example) -> drop\napp(pid: 12) and 1.2.3.0/24\n# not converted: app[tag=zz]:a.example", lost: 1},

	// Of two for the same the stronger one stays, whatever the order.
	{in: "a.example\na.example\ndrop:a.example", want: "# never counted: a.example\n# never counted: a.example\na.example -> drop"},
	{in: "session[ttl=10m]:a.example\ndrop:a.example", want: "# never counted: session[ttl=10m]:a.example\na.example -> drop"},
	{in: "route[ttl=10m]:a.example\nredirect:a.example;to:b.example", want: "a.example -> route(for: 10m)\na.example -> redirect(b.example)"},
	{in: "route[ttl=1h]:a.example\nroute[ttl=10m]:a.example", want: "# never counted: route[ttl=1h]:a.example\na.example -> route(for: 10m)"},
	{in: "app:(name:curl):a.example\napp:(name:curl):drop:a.example", want: "# never counted: app:(name:curl):a.example\napp('curl') and a.example -> drop"},
	{in: "drop:a.example\ndrop[blockDNS=true]:a.example", want: "a.example -> drop(dns: true)\na.example -> drop(dns: true)"},
	{in: "drop[type=pretend]:a.example\ndrop[blockDNS=true]:a.example", want: "a.example -> drop(reply: pretend, dns: true)\n# is above: drop[blockDNS=true]:a.example"},
	{mitm: true, in: "fake:a.example/x;body:hi\nrewrite:a.example/x;to:/y\ndrop:a.example/x", want: "# never counted: fake:a.example/x;body:hi\n# never counted: rewrite:a.example/x;to:/y\na.example/x -> drop"},
	{mitm: true, in: "rewrite:a.example/x;to:/y\nfake:a.example/x;body:hi", want: "# never counted: rewrite:a.example/x;to:/y\na.example/x -> fake('hi')"},
	// A part that never fits takes nothing else with it.
	{in: "if:a.example;then:drop:and:(=x.a.example,=y.a.example);else:drop:b.example", want: "if connected(a.example) {\n  # never counted: =x.a.example and =y.a.example and not a.example -> drop\n} else {\n  b.example -> drop\n}\na.example # the if above asks about it"},
	{in: "if:a.example;then:drop[ttl=-1]:b.example", want: "# not converted: if:a.example;then:drop[ttl=-1]:b.example", lost: 1},
	{in: "if:a.example;then:drop:b.a.example\ndrop:a.example", want: "if connected(a.example) {\nb.a.example and not a.example -> drop\n}\na.example -> drop"},
	{in: "app[tag=web]:/bin/a\napp[tag=web]:~ads\napp[tag=web]:%x", want: "const web = app('/bin/a')\napp('/bin/a')\n$web and ~ads\n# not converted: app[tag=web]:%x", lost: 1},
	{in: "app[tag=仕事]:/bin/a\napp[tag=仕事]:a.example\napp[tag=遊び]:/bin/b\napp[tag=遊び]:drop:b.example", want: "const tagged = app('/bin/a')\nconst tagged_2 = app('/bin/b')\napp('/bin/a')\n$tagged and a.example\napp('/bin/b')\n$tagged_2 and b.example -> drop"},
	{in: "redirect:203.0.113.9;to:b.example", want: "203.0.113.9 -> redirect(b.example)"},
	{in: "app:(name:curl):session[ttl=5m]:a.example\napp:(name:curl):drop[ttl=5m]:a.example\napp:(name:curl):drop:asn:13335", want: "app('curl') and a.example -> route(for: 5m)\n# not converted: app:(name:curl):drop[ttl=5m]:a.example\n# not converted: app:(name:curl):drop:asn:13335", lost: 2},
	// Apps and sites: those sites from those apps.
	{in: "app:curl\n# sites\nvideo.example\ndrop:ads.example\n!no.example", want: "# app:curl: see the if below\nif app('curl') {\n# sites\nvideo.example\nads.example -> drop\n!no.example\n}"},
	{in: "app:curl\napp:wget\n!app:nc\nvideo.example", want: "const apps = app('curl') or app('wget')\n# app:curl: see the if below\n# app:wget: see the if below\n!app('nc')\nif $apps {\nvideo.example\n}"},
	{in: "app:curl\ndrop:ads.example", want: "app('curl')\nif app('curl') {\nads.example -> drop\n}"},
	{in: "app:pid:A\nx.example", want: "# not converted: app:pid:A\nx.example", lost: 1},
	{in: "::%,", want: "# not converted: ::%,", lost: 1},
	{in: "@name My list\n# x\nevil.example", want: "# @name My list\n# x\nevil.example"},
	{in: "route:not:a.example\n10.0.0.1:443", want: "** and not a.example -> route\n# not converted: 10.0.0.1:443", lost: 1},

	{mitm: true, in: "*  # all\n!bank.example\ndrop:*/ads", want: "* # all\n!bank.example\n*/ads -> drop"},
	{mitm: true, in: "drop:*/x", want: "# not converted: drop:*/x", lost: 1},
	{mitm: true, in: "**\na.example\nrecord:*;text:x", want: "**\na.example\n** and anywhere contains 'x' -> record"},
	{mitm: true, in: "a.example\nb.example\ndrop:*;text:x\ndrop:*/x", want: "const opened = a.example or b.example\na.example\nb.example\n$opened and anywhere contains 'x' -> drop\n(a.example/x or b.example/x) -> drop"},
	{mitm: true, in: "drop[in=upload]:a.example;text:it's", want: "a.example and (request_url contains \"it's\" or request_headers contains \"it's\" or request_body contains \"it's\" or messages_sent contains \"it's\") -> drop"},
	{mitm: true, in: "drop[part=message]:a.example;text:x\ndrop[status=404,500-502]:b.example", want: "a.example and messages contains 'x' -> drop\nb.example and (status == 404 or status in 500..502) -> drop"},
	{mitm: true, in: "replace[part=headers;in=upload]:a.example;text:o;to:n\nremove[part=url]:a.example;text:o", want: "a.example -> replace('o', 'n', in: request_headers)\na.example -> remove('o', in: request_url)"},
	{mitm: true, in: `replace[regex=true]:a.example;text:"(\d+)/";to:"$1"`, want: `a.example -> replace(/(\d+)\//, '$1')`},
	{mitm: true, in: `fake[vars=true;header="X-A: {host}";header="X-B: 2"]:a.example/api;body:"at {url} $url {no}"`, want: `a.example/api -> fake("at ${url} \$url {no}", header: ["X-A: ${host}", 'X-B: 2'])`},
	{mitm: true, in: "fake[as=base64;delay=1s]:a.example;body:/wABAg==", want: "a.example -> fake('/wABAg==', delay: 1s, encoding: base64)"},
	{mitm: true, in: "fake[type=text/plain;status=503]:a.example;body:\"<html>\"", want: "a.example -> fake('<html>', status: 503, type: 'text/plain')"},
	{mitm: true, in: `replace[in=upload]:a.example;field:u.a;to:"{\"a\":[1]}"` + "\nreplace:a.example;field:n;to:-5\nreplace:a.example;field:n;to:\"5\"", want: `a.example -> set_field('u.a', '{"a":[1]}', in: request, json: true)` + "\na.example -> set_field('n', '-5', json: true)\na.example -> set_field('n', '5')"},
	{mitm: true, in: "slow[delay=2s]:a.example\nslow[in=download;speed=1mbit]:b.example", want: "a.example -> slow(delay: 2s)\nb.example -> slow(speed: 125KB, in: response)"},
	{mitm: true, in: "header[in=download]:a.example;add:\"X: Test\"\nextension[onfail=block;in=upload]:a.example;run:clean", want: "a.example -> add_header('X', 'Test', in: response)\na.example -> run('clean', on_fail: drop, in: request)"},
	{mitm: true, in: "rewrite:a.example/v1/*;to:\"https://o.example/v2/*\"\ndrop:a.example/x%25y%20z", want: "a.example/v1/* -> rewrite('https://o.example/v2/*')\n# not converted: drop:a.example/x%25y%20z", lost: 1},
	{mitm: true, in: "drop[app=curl;app=\"name:x\"]:a.example;text:\"secret\"   # why", want: "a.example and (app('curl') or app('x')) and anywhere contains 'secret' -> drop # why"},
	{mitm: true, in: "drop[param=id]:a.example", want: "a.example and param('id') -> drop"},
}

func TestForms(t *testing.T) {
	for _, g := range golden {
		f := Policy
		if g.mitm {
			f = Interception
		}
		r := f(strings.Split(g.in, "\n"), Options{})
		lost := 0
		for _, n := range r.Notes {
			if n.Lost {
				lost++
			}
		}
		if g.lost >= 0 && (loose(r.Text) != loose("@rules 2\n"+g.want) || lost != g.lost) {
			t.Errorf("%s\n--- became\n%s--- and not\n%s\n%+v", g.in, r.Text, g.want, r.Notes)
		}
	}
	if got := Policy([]string{"route:a.example"}, Options{Session: 10 * time.Minute}).Text; !strings.Contains(got, "for: 10m") {
		t.Error(got)
	}
}

var spaces = regexp.MustCompile(`(?m)^ +| +`)

func loose(s string) string {
	return strings.TrimSpace(strings.ReplaceAll("\n"+spaces.ReplaceAllString(s, " "), "\n ", "\n"))
}

func pick(r *rand.Rand, list ...string) string { return list[r.IntN(len(list))] }

func says(d hiss.Decision) string {
	switch {
	case d.Left != nil:
		return "none"
	case d.One != nil && len(d.One.Do) > 0:
		return d.One.Do[0].Name
	}
	return "none"
}

// version1 decides as snake-core does (shared/decide) for a policy with apps,
// rules and rules for one app.
type version1 struct {
	apps, noApps []string
	rules        *ruleset.Rules
	own          map[string]*ruleset.Rules
	base         bool
}

func compile1(lines []string) version1 {
	v := version1{own: map[string]*ruleset.Rules{}}
	split := func(prefix string, list []string) *ruleset.Rules {
		var names, nets []string
		for _, s := range list {
			if a, ok := strings.CutPrefix(s, "cidr:"); ok {
				nets = append(nets, a)
			} else {
				names = append(names, s)
			}
		}
		return ruleset.Compile(prefix, names, nil, nets, nil)
	}
	var plain []string
	own := map[string][]string{}
	for _, s := range lines {
		if a, ok := strings.CutPrefix(s, "!app:"); ok {
			v.noApps = append(v.noApps, a)
		} else if a, ok := strings.CutPrefix(s, "app:(name:"); ok {
			a, s, _ = strings.Cut(a, "):")
			own[a] = append(own[a], s)
		} else if a, ok := strings.CutPrefix(s, "app:"); ok {
			v.apps = append(v.apps, a)
		} else {
			plain = append(plain, s)
		}
	}
	v.rules = split("", plain)
	for a, list := range own {
		v.own[a] = split(a+": ", list)
	}
	v.base = len(v.apps) > 0 || v.rules.Acts() || len(own) == 0
	return v
}

func (v *version1) decide(app string, open []string, f ruleset.Flow) string {
	if slices.Contains(v.noApps, app) {
		return "none"
	}
	var list []*ruleset.Rules
	plain := v.base && (len(v.apps) == 0 || slices.Contains(v.apps, app))
	if plain {
		list = append(list, v.rules)
	}
	if o := v.own[app]; o != nil {
		list = append(list, o)
	}
	if !v.base && len(v.apps) == 0 && len(list) > 0 && v.rules.Excludes() {
		list = append(list, v.rules)
	}
	f.Sessions = ruleset.NewSessions()
	if open != nil {
		f.Sessions.Opened(f.Device, open, netip.MustParseAddr("203.0.113.77"))
	}
	switch a := ruleset.Match(1, list, f); {
	case a.What == ruleset.Drop:
		return "drop"
	case a.What == ruleset.Leave:
		return "none"
	case a.What == ruleset.None && plain && len(v.apps) > 0 && !v.rules.Routes():
		return "route"
	case a.What == ruleset.None:
		return "none"
	case a.To != "":
		return "redirect"
	}
	return "route"
}

func anyName(r *rand.Rand) string {
	return pick(r, "", "", "a.", "b.", "a.b.", "ads-1.") + pick(r, "x.example", "y.example", "com", "ads.example", "z.test")
}

func anyPolicy(r *rand.Rand) (lines []string) {
	form := func() string {
		switch r.IntN(12) {
		case 0:
			return "=" + anyName(r)
		case 1:
			return pick(r, "*.", "**.", ".") + anyName(r)
		case 2:
			return "~" + pick(r, "ads", "x", "b.y")
		case 3:
			return pick(r, "a?s-*.example", "**x**", "*", "**", "*.*", "ads-?."+anyName(r))
		case 4:
			return pick(r, `re:^a\.`, `/s\.example$/`, "re:x|y")
		case 5:
			return "(" + pick(r, "a", "b.a", "x") + "|" + pick(r, "b", "ads", "y") + ")." + pick(r, "example", "x.example", "com")
		case 6:
			return "(" + anyName(r) + "|~ads)"
		}
		return anyName(r)
	}
	expr := func() string {
		s := form()
		if r.IntN(3) > 0 {
			return s
		}
		return pick(r, "or", "and") + ":(" + s + "," + pick(r, "", "not:") + form() + ")"
	}
	for range 1 + r.IntN(5) {
		s := ""
		switch r.IntN(10) {
		case 0:
			s = "!" + form()
		case 1, 2:
			s = "drop" + pick(r, "", "[type=pretend]", "[blockDNS=true]") + ":" + expr()
		case 3:
			s = "redirect:" + pick(r, "", "=") + anyName(r) + ";to:other.example"
		case 4:
			s = pick(r, "cidr:192.0.2.0/24", "!cidr:192.0.2.1/32", "drop:cidr:192.0.2.0/25", "cidr:192.0.2.1/32", "drop:cidr:2001:db8::/32", "cidr:2001:db8:1::/48")
		case 5:
			s = pick(r, "session", "route", "drop") + "[ttl=10m]:" + form()
		case 6:
			s = "if:" + pick(r, "", "", "not:") + form() + ";then:" + pick(r, "route:", "drop:", "drop:", "route[ttl=5m]:") + form()
			if r.IntN(2) == 0 {
				s += ";" + pick(r, "else", "finally") + ":" + pick(r, "route:", "drop:") + form()
			}
			if r.IntN(3) == 0 {
				s = "if:or:(" + form() + ",not:" + form() + ");then:drop:" + form()
			}
			lines = append(lines, s)
			continue
		default:
			s = form()
		}
		switch r.IntN(12) {
		case 0:
			s = "app:" + pick(r, "curl", "wget")
		case 1:
			if !strings.Contains(s, "ttl=10m]:") {
				s = "app:(name:" + pick(r, "curl", "wget") + "):" + s
			}
		case 2:
			s = "!app:" + pick(r, "curl", "nc")
		case 3:
			if len(lines) > 0 && !strings.Contains(lines[0], "app:") { // the same site once more
				s = pick(r, "", "drop:", "session[ttl=10m]:", "route[ttl=5m]:") + strings.TrimPrefix(lines[0], "drop:")
			}
		}
		lines = append(lines, s)
	}
	return lines
}

func valid(lines []string) bool {
	for _, s := range lines {
		if _, a, ok := strings.Cut(s, "):"); ok && strings.HasPrefix(s, "app:(") {
			s = a
		}
		if strings.HasPrefix(s, "app:") || strings.HasPrefix(s, "!app:") || strings.HasPrefix(s, "cidr:") || strings.HasPrefix(s, "!cidr:") {
			continue
		}
		if _, errs := match.Compile([]string{s}); len(errs) > 0 {
			return false
		}
	}
	return true
}

// Lists of any rules decide the same after the conversion.
func TestPolicyDecides(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	compared, some := 0, 0
	for range 6000 {
		lines := anyPolicy(r)
		if !valid(lines) {
			continue
		}
		old, got := compile1(lines), Policy(lines, Options{})
		if slices.ContainsFunc(got.Notes, func(n Note) bool { return n.Lost }) {
			t.Fatalf("%q: %+v", lines, got.Notes)
		}
		if slices.ContainsFunc(got.Notes, func(n Note) bool { return strings.Contains(n.Text, "for one lookup the last one counted") }) {
			continue // that is what the note is for
		}
		not := slices.ContainsFunc(got.Notes, func(n Note) bool { return strings.Contains(n.Text, "an alias of it") })
		set, errs := ruleset.CompileHiss(got.Text, nil)
		if len(errs) > 0 {
			t.Fatalf("%q: %v", lines, errs)
		}
		for range 10 {
			app := pick(r, "curl", "wget", "nc", "other")
			f := ruleset.Flow{Device: "d"}
			if r.IntN(5) > 0 {
				f.Names = append(f.Names, anyName(r))
				if r.IntN(3) == 0 && !not && !slices.ContainsFunc(lines, func(s string) bool { return strings.HasPrefix(s, "if:") }) {
					f.Names = append(f.Names, anyName(r))
				}
			}
			if len(f.Names) == 0 || r.IntN(2) == 0 {
				f.Dst = netip.MustParseAddr(pick(r, "192.0.2.1", "192.0.2.200", "198.51.100.1"))
			}
			f.Lookup = !f.Dst.IsValid() && len(f.Names) > 0 && r.IntN(2) == 0
			var open []string
			if r.IntN(2) == 0 {
				open = []string{anyName(r)}
			}
			want := old.decide(app, open, f)
			f.Sessions = ruleset.NewSessions()
			if open != nil {
				f.Sessions.Opened(f.Device, open, netip.MustParseAddr("203.0.113.77"))
			}
			f.Facts = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
				return hiss.Yes(in["name"].Value().Text == app), true
			}
			says := map[ruleset.Found]string{ruleset.Drop: "drop", ruleset.Route: "route"}[ruleset.Match(1, []*ruleset.Rules{set}, f).What]
			if a := ruleset.Match(1, []*ruleset.Rules{set}, f); a.To != "" {
				says = "redirect"
			} else if says == "" {
				says = "none"
			}
			if f.Lookup && says == "drop" && strings.Contains(strings.Join(lines, " "), "drop[ttl=") {
				continue // in version 1 such a rule says nothing of a lookup
			}
			if says != want {
				t.Fatalf("%s %v %v %v: %s, version 1 says %s\n%s\n---\n%s", app, open, f.Names, f.Dst, says, want, strings.Join(lines, "\n"), got.Text)
			}
			compared++
			if want != "none" {
				some++
			}
		}
	}
	if compared < 20000 || some < 5000 {
		t.Error("too few were compared:", compared, some)
	}
}

// The same for the MITM tab: which lines do something with a request, for a
// policy with any rules.
func TestInterceptionDecides(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	site := func() string {
		return pick(r, "a.example", "=a.example", "(a|b).example", "~a", "**", "*.example", "b.example", "*")
	}
	path := func() string {
		return pick(r, "", "", "/ads", "/ads/*", "/a*", "/*/x", "/**/x", "/ads/", "/a%20b", "/*")
	}
	facts := []string{"request_url", "request_headers", "request_body", "response_headers", "response_body", "messages_sent", "messages_received"}
	hits, only := 0, 0
	for range 5000 {
		var lines []string
		for range 1 + r.IntN(3) {
			var o []string
			for _, s := range []string{"method=GET", "method=GET,post", "status=404", "status=4xx,500", "param=id", `param="id=1*"`, `reqheader="X-A: one"`, "respheader=X-B"} {
				if r.IntN(9) == 0 {
					o = append(o, s)
				}
			}
			text, verb := "", pick(r, "record", "record", "drop", "fake", "rewrite")
			switch {
			case verb == "rewrite":
				text = ";to:/new"
			case r.IntN(2) == 0:
				text = ";text:" + pick(r, "secret", "Key", `"a b"`)
				if r.IntN(3) == 0 {
					o = append(o, "part="+pick(r, "url", "headers", "body", "message"))
				}
				if r.IntN(3) == 0 {
					o = append(o, "in="+pick(r, "upload", "download"))
				}
				if r.IntN(3) == 0 {
					o = append(o, "regex=true")
				}
			}
			if verb == "fake" {
				text += ";body:hi"
			}
			opts := ""
			if len(o) > 0 {
				opts = "[" + strings.Join(o, ";") + "]"
			}
			s := opts + ":" + site() + path()
			lines = append(lines, verb+s+text)
			if r.IntN(6) == 0 {
				lines = append(lines, "drop"+s)
			}
		}
		if r.IntN(2) == 0 {
			lines = append(lines, pick(r, "a.example", "!b.example", "**", "*", "*"))
		}
		var read []sitelist.Line
		for _, s := range lines {
			if l, err := sitelist.Read(s); err == nil {
				read = append(read, l)
			}
		}
		policy := anyPolicy(r)
		if r.IntN(2) == 0 {
			policy = []string{pick(r, "a.example", "~a", "b.example"), pick(r, "", "!", "drop:") + pick(r, "x.a.example", "a.example", "b.example")}
		}
		if len(read) < len(lines) || !valid(policy) {
			continue
		}
		var sites []string // as config.NamedSites
		for _, s := range policy {
			if _, a, ok := strings.Cut(s, "):"); ok && strings.HasPrefix(s, "app:(") {
				s = a
			} else if strings.HasPrefix(s, "app:") || strings.HasPrefix(s, "!app:") {
				continue
			}
			sites = append(sites, s)
		}
		list := sitelist.CompileFor(lines, sites)
		got := Interception(lines, Options{})
		for _, n := range got.Notes {
			if n.Lost && !strings.Contains(n.Text, "no line opens one") {
				t.Fatalf("%q: %s", lines[n.Line-1], n.Text)
			}
		}
		set, errs := hiss.Compile(got.Text, hiss.Interception)
		if len(errs) > 0 {
			t.Fatalf("%q: %v\n%s", lines, errs, got.Text)
		}
		if slices.ContainsFunc(sites, everyRe.MatchString) {
			continue // the note tells of it
		}
		taken := Policy(policy, Options{})
		if len(taken.Notes) > 0 {
			continue // what is blocked as a whole is no longer named
		}
		conns, errs := hiss.Compile(taken.Text, hiss.Connections)
		if len(errs) > 0 {
			t.Fatal(policy, errs)
		}
		set.Also = []*hiss.Set{conns}
		for range 6 {
			host := pick(r, "a.example", "b.example", "x.a.example", "c.test", anyName(r))
			q := content.Request{Host: host, Path: pick(r, "/", "/ads", "/ads/1", "/abc", "/z/x", "/z/y/x", "/a b"), Method: pick(r, "GET", "POST"), Status: []int{200, 404, 500, 101}[r.IntN(4)], Header: http.Header{}, Answer: http.Header{}}
			known := map[string]hiss.Value{"method": {Kind: hiss.Word, Text: q.Method}, "status": {Kind: hiss.Number, Num: float64(q.Status)}}
			if r.IntN(2) == 0 {
				v := pick(r, "1", "12", "2", "")
				q.Query, known["id"] = content.ParseQuery("id="+v), hiss.Value{Kind: hiss.Text, Text: v}
			}
			if r.IntN(2) == 0 {
				q.Header.Set("X-A", "one")
				known["X-A"] = hiss.Value{Kind: hiss.Text, Text: "one"}
			}
			if r.IntN(2) == 0 {
				q.Answer.Set("X-B", "two")
				known["X-B"] = hiss.Value{Kind: hiss.Text, Text: "two"}
			}
			texts := map[string]string{}
			var all []string
			for _, f := range facts {
				texts[f] = pick(r, "", "nothing", "a SECRET", "key", "a b")
				known[f] = hiss.Value{Kind: hiss.Text, Text: texts[f]}
				all = append(all, texts[f])
			}
			known["anywhere"] = hiss.Value{Kind: hiss.Text, Text: strings.Join(all, "\n")}
			known["messages"] = hiss.Value{Kind: hiss.Text, Text: texts["messages_sent"] + "\n" + texts["messages_received"]}
			opens, records, want := list.Covers(host), 0, "none"
			rank := map[string]int{"none": 9, "drop": 1, "fake": 2, "rewrite": 3}
			for i, l := range read {
				if !opens || l.Action == nil || !slices.ContainsFunc(l.Action.Rules, func(x *content.Rule) bool {
					return x.Applies(q) && (x.Where == content.Whole || x.Into != nil || x.Fake != nil && x.Fake.Always || x.Pattern == "^https?://" || finds(t, x, texts[spots[[2]string{x.Direction, x.Where}]]))
				}) {
					continue
				}
				verb := lines[i][:strings.IndexAny(lines[i], "[:")]
				if verb == "record" {
					records++
				} else if rank[verb] < rank[want] {
					want = verb
				}
			}
			d := set.Decide(&hiss.Case{Names: []string{host}, Path: q.Path, Ask: func(f string, in map[string]*hiss.Node) (hiss.Value, bool) {
				if in["name"] != nil {
					f = in["name"].Value().Text
				}
				return known[f], true
			}})
			n := 0
			for _, x := range d.All {
				if slices.ContainsFunc(x.Do, func(d *hiss.Do) bool { return d.Name == "record" }) {
					n++
				}
			}
			does := says(d)
			if opened := d.Left == nil && (d.One != nil || len(d.All) > 0); opened && !opens {
				t.Fatalf("%s is opened, and was not\n%s\n---\n%s\n---\n%s", host, strings.Join(lines, "\n"), got.Text, strings.Join(policy, "\n"))
			}
			if n != records || does != want {
				t.Fatalf("%+v %v: %d %s, version 1 says %d %s\n%s\n---\n%s\n---\n%s", q, texts, n, does, records, want, strings.Join(lines, "\n"), got.Text, strings.Join(policy, "\n"))
			}
			if hits += records; want != "none" {
				only++
			}
		}
	}
	if hits < 1000 || only < 1000 {
		t.Error("too few hits:", hits, only)
	}
}

// everyRe finds ** and the like as a site of their own.
var everyRe = regexp.MustCompile(`(^|[:(,|])[*.]+($|[;:(),|])`)

func finds(t *testing.T, x *content.Rule, text string) bool {
	re, err := content.Regexp(x.Pattern, x.Regex)
	if err != nil {
		t.Fatal(err)
	}
	return re.MatchString(text)
}

// Long lists take no more than their length: with the square of it these would
// be minutes and gigabytes.
func TestLongLists(t *testing.T) {
	for name, x := range map[string]struct {
		n, most int // lines, and bytes for each in the new text
		line    string
	}{
		"plain ifs":   {10000, 120, "if:a%d.example;then:drop[ttl=5m]:b%d.example"},
		"mixed":       {3000, 160, "if:a%d.example;then:drop[ttl=5m]:b%d.example"},
		"below":       {1000, 160, "if:a%d.x.example;then:drop[ttl=5m]:x.example"},
		"keyword ifs": {1000, 160, "if:~a%dz;then:drop[ttl=5m]:b%d.example"},
		"switches":    {3000, 200, "route[ttl=-1;set=toggle]:a%d.example"},
		"same":        {10000, 90, "drop:a.example"},
	} {
		var lines []string
		for i := range x.n {
			lines = append(lines, strings.ReplaceAll(x.line, "%d", strconv.Itoa(i)))
		}
		if name == "mixed" {
			for i := range 6 {
				lines = append(lines, "if:~kw"+strconv.Itoa(i)+";then:drop[ttl=5m]:c.example")
			}
		}
		begin := time.Now()
		r := Policy(lines, Options{})
		if took := time.Since(begin); took > 8*time.Second || len(r.Text) > x.n*x.most {
			t.Errorf("%s: %v, %d bytes", name, took, len(r.Text))
		} else {
			t.Log(name, took, len(r.Text))
		}
		for _, n := range r.Notes {
			if n.Lost {
				t.Errorf("%s: %+v", name, n)
				break
			}
		}
	}
}

func FuzzConvert(f *testing.F) {
	for _, g := range golden {
		f.Add(g.in, g.mitm)
	}
	f.Fuzz(func(t *testing.T, s string, mitm bool) {
		if len(s) > 2000 {
			return
		}
		place, conv := hiss.Connections, Policy
		if mitm {
			place, conv = hiss.Interception, Interception
		}
		r := conv(strings.Split(s, "\n"), Options{})
		if _, errs := hiss.Compile(r.Text, place); len(errs) > 0 {
			t.Errorf("%q: %v\n%s", s, errs, r.Text)
		}
	})
}

func TestTaken(t *testing.T) {
	r := Policy([]string{"route[ttl=-1;set=toggle]:sw.example"}, Options{Taken: []string{"switched_1"}})
	if !strings.Contains(r.Text, "var switched_1_2 = false") {
		t.Error(r.Text)
	}
}

// Only what is one address is written as one.
func TestSingleAddress(t *testing.T) {
	for in, want := range map[string]string{
		"drop:cidr:2001:db8::/32": "2001:db8::/32 -> drop", "drop:cidr:2001:db8::1/128": "2001:db8::1 -> drop", "drop:cidr:192.0.2.1/32": "192.0.2.1 -> drop", "drop:cidr:192.0.2.0/24": "192.0.2.0/24 -> drop",
	} {
		if got := Policy([]string{in}, Options{}).Text; got != "@rules 2\n"+want+"\n" {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// Hiss without its first line does not lose what it blocks without a word.
func TestHissAlready(t *testing.T) {
	for _, s := range []string{"example.com/ads -> drop", "https://example.com/a and method(GET)", "app:x/y -> drop", "!example.com/a -> drop", "example.com/a->drop", "example.com/a or(b.com/x)",
		"example.com/a\n  -> drop", "example.com/a or\n  b.com/x\n  -> drop", "example.com/a\n# x\n  or b.com/x\n  -> drop", "(\nexample.com/a or\nb.com/x\n) -> drop",
		"const ads = (example.com/a or\n b.com/x)\n$ads -> drop", "if port == 443 {\n  example.com/a\n  b.com/x\n}",
		"(\nexample.com/a or\nb.com/x\n) -> drop\nnot right at all",
		"example.com/a,\nb.com/x\n -> drop", "if app(\"x\") {  # web\n  example.com/a\n  !b.com/y\n  b.com/x -> drop\n}", "if app(\"x\") {  # web\n  example.com/a\n}\nnot right at all"} {
		for i, r := range []Result{Policy([]string{s}, Options{}), Interception([]string{s}, Options{})} {
			for _, l := range strings.Split(r.Text, "\n")[1:] {
				if l != "" && l[0] != '#' {
					t.Errorf("%q, %d: %q", s, i, r.Text)
				}
			}
			if len(r.Notes) == 0 || !r.Notes[0].Lost {
				t.Errorf("%q, %d: %v", s, i, r.Notes)
			}
		}
	}
	// Hiss as a whole is so in lines that look the same in both.
	if r := Interception([]string{"example.com/a -> drop", "b.com/x"}, Options{}); !strings.HasSuffix(r.Text, "\n# not converted: b.com/x\n") {
		t.Error(r.Text)
	}
	for _, s := range []string{"example.com/ads # a -> b and c", "drop:example.com/ads", "replace:example.com/a;text:'x -> y';to:'a and b'", "https://example.com/a b", "!bank.example/x\t# mine and yours\nb.example", "example.com/\t# a -> b", "(a|b).example\nc.example/x",
		"**\na.example/x,\n!bank.example", "**\na.example/x,\nc.example/y,\nb.example", "**\nhttps://a.example/x(\nb.example\n!bank.example"} {
		if r := Interception([]string{s}, Options{}); strings.Contains(r.Text, "not converted") {
			t.Errorf("%s: %q", s, r.Text)
		}
	}
	for _, s := range []string{"app:/Applications/Research and Development.app", "app:/opt/a->b/x", "app:Foo,\nb.example", "app:/opt/x (\nb.example", "app:/x/Research and\nb.example", "if:a.example;then:route:(\nb.example,\nc.example\n)\nd.example/x"} {
		if r := Policy([]string{s}, Options{}); strings.Contains(r.Text, "not converted") {
			t.Errorf("%s: %q %v", s, r.Text, r.Notes)
		}
	}
}
