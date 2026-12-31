package convert

import (
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/match"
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
		want: "if connected(a.example) or not connected(b.example) {\n  b.example -> route(for: 5m)\n} else {\n  ~x and not c.example -> drop\n}"},
	{in: "if:a.example;then:route:b.example;finally:drop:d.example",
		want: "if connected(a.example) {\n  b.example\n  d.example and not b.example -> drop\n} else {\n  d.example -> drop\n}"},
	{in: "extension:pick;is:Work;on_fail:drop", want: "", lost: -1},
	{in: "app:curl\napp:folder:/Applications/X\napp:children[depth=2]:name:foo\n!app:children:/usr/bin/bar\napp:device:my phone\napp:group:kids",
		want: "app('curl')\napp(folder: '/Applications/X')\napp('foo', children: 2)\n!app('/usr/bin/bar', children: true)\ndevice('my phone')\ngroup('kids')"},
	{in: "app[tag=web]:!bank.example\napp[tag=web]:/Applications/Safari.app\napp[tag=web,route=false]:folder:/x\napp[tag=web]:drop:ads.example\napp[tag=web]:cidr:10.0.0.0/8",
		want: "const web = app('/Applications/Safari.app') or app(folder: '/x')\n!($web and bank.example)\napp('/Applications/Safari.app')\n# app[tag=web,route=false]:folder:/x is $web\n$web and ads.example -> drop\n$web and 10.0.0.0/8"},
	{in: "app[tag=port]:/bin/a\napp[tag=2 b]:/bin/b\napp[tag=2 b]:x.example", want: "const app_port = app('/bin/a')\nconst app_2_b = app('/bin/b')\napp('/bin/a')\napp('/bin/b')\n$app_2_b and x.example"},
	{in: "app:(name:curl):drop:or:(a.example,b.example)\napp:(pid:12):1.2.3.0/24\napp[tag=zz]:a.example", want: "app('curl') and (a.example|b.example) -> drop\napp(pid: 12) and 1.2.3.0/24\n# not converted: app[tag=zz]:a.example", lost: 1},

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
	{mitm: true, in: "drop[param=id]:a.example", want: "a.example and param('id') matches '*' -> drop"},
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

var spaces = regexp.MustCompile(` +`)

func loose(s string) string { return strings.TrimSpace(spaces.ReplaceAllString(s, " ")) }

func pick(r *rand.Rand, list ...string) string { return list[r.IntN(len(list))] }

func says(d hiss.Decision) string {
	switch {
	case d.Left != nil:
		return "out"
	case d.One != nil && len(d.One.Do) > 0:
		return d.One.Do[0].Name
	}
	return "none"
}

// Lists of any rules decide the same after the conversion.
func TestPolicyDecides(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	name := func() string {
		return pick(r, "", "", "a.", "b.", "a.b.", "ads-1.") + pick(r, "x.example", "y.example", "com", "ads.example", "z.test")
	}
	var form func(depth int) string
	form = func(depth int) string {
		switch r.IntN(12) {
		case 0:
			return "=" + name()
		case 1:
			return pick(r, "*.", "**.", ".") + name()
		case 2:
			return "~" + pick(r, "ads", "x", "b.y")
		case 3:
			return pick(r, "a?s-*.example", "**x**", "*", "**", "*.*", "ads-?."+name())
		case 4:
			return pick(r, `re:^a\.`, `/s\.example$/`, "re:x|y")
		case 5:
			return "(" + pick(r, "a", "b.a", "x") + "|" + pick(r, "b", "ads", "y") + ")." + pick(r, "example", "x.example", "com")
		case 6:
			return "(" + name() + "|~ads)"
		}
		return name()
	}
	expr := func() string {
		s := form(0)
		if r.IntN(3) > 0 {
			return s
		}
		return pick(r, "or", "and") + ":(" + s + "," + pick(r, "", "not:") + form(0) + ")"
	}
	compared, routed := 0, 0
	for range 3000 {
		var lines []string
		for range 1 + r.IntN(4) {
			switch r.IntN(6) {
			case 0:
				lines = append(lines, "!"+form(0))
			case 1, 2:
				lines = append(lines, "drop"+pick(r, "", "[type=pretend]", "[blockDNS=true]")+":"+expr())
			case 3:
				lines = append(lines, "redirect:"+pick(r, "", "=")+name()+";to:other.example")
			default:
				lines = append(lines, form(0))
			}
		}
		old, errs := match.Compile(lines)
		if len(errs) > 0 {
			continue
		}
		got := Policy(lines, Options{})
		if slices.ContainsFunc(got.Notes, func(n Note) bool { return n.Lost }) {
			t.Fatalf("%q: %+v", lines, got.Notes)
		}
		set, errs2 := hiss.Compile(got.Text, hiss.Connections)
		if len(errs2) > 0 {
			t.Fatalf("%q: %v", lines, errs2)
		}
		for range 12 {
			n := name()
			want := "none"
			if m := old.MatchAny(n); m.Excluded != "" {
				want = "out"
			} else if m.Drop {
				want = "drop"
			} else if _, ok := old.Redirect(n, netip.Addr{}); ok {
				want = "redirect"
			} else if m.Matched {
				want = "route"
			}
			if says := says(set.Decide(&hiss.Case{Names: []string{n}})); says != want {
				t.Fatalf("%s: %s, version 1 says %s\n%s\n%s", n, says, want, strings.Join(lines, "\n"), got.Text)
			}
			compared++
			if want != "none" {
				routed++
			}
		}
	}
	if compared < 20000 || routed < 5000 {
		t.Error("too few were compared:", compared, routed)
	}
}

// The same for the MITM tab: which lines do something with a request.
func TestInterceptionDecides(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	site := func() string {
		return pick(r, "a.example", "=a.example", "(a|b).example", "~a", "**", "*.example", "b.example", "*")
	}
	path := func() string {
		return pick(r, "", "", "/ads", "/ads/*", "/a*", "/*/x", "/**/x", "/ads/", "/a%20b", "/*")
	}
	facts := []string{"request_url", "request_headers", "request_body", "response_headers", "response_body", "messages_sent", "messages_received"}
	hits := 0
	for range 4000 {
		var lines []string
		for range 1 + r.IntN(3) {
			var o []string
			for _, s := range []string{"method=GET", "method=GET,post", "status=404", "status=4xx,500", "param=id", `param="id=1*"`, `reqheader="X-A: one"`, "respheader=X-B"} {
				if r.IntN(9) == 0 {
					o = append(o, s)
				}
			}
			text := ""
			if r.IntN(2) == 0 {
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
			opts := ""
			if len(o) > 0 {
				opts = "[" + strings.Join(o, ";") + "]"
			}
			lines = append(lines, "record"+opts+":"+site()+path()+text)
		}
		if r.IntN(2) == 0 {
			lines = append(lines, pick(r, "a.example", "!b.example", "**"))
		}
		var read []sitelist.Line
		for _, s := range lines {
			if l, err := sitelist.Read(s); err == nil {
				read = append(read, l)
			}
		}
		if len(read) < len(lines) {
			continue
		}
		list := sitelist.Compile(nil, lines)
		got := Interception(lines, Options{})
		lost := map[int]bool{}
		for _, n := range got.Notes {
			if n.Lost {
				lost[n.Line] = true
				if l := lines[n.Line-1]; !strings.Contains(n.Text, "no line opens one") {
					t.Fatalf("%q: %s", l, n.Text)
				}
			}
		}
		set, errs := hiss.Compile(got.Text, hiss.Interception)
		if len(errs) > 0 {
			t.Fatalf("%q: %v\n%s", lines, errs, got.Text)
		}
		for range 6 {
			host := pick(r, "a.example", "b.example", "x.a.example", "c.test")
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
			for _, f := range facts {
				texts[f] = pick(r, "", "nothing", "a SECRET", "key", "a b")
				known[f] = hiss.Value{Kind: hiss.Text, Text: texts[f]}
			}
			all := strings.Join([]string{texts[facts[0]], texts[facts[1]], texts[facts[2]], texts[facts[3]], texts[facts[4]], texts[facts[5]], texts[facts[6]]}, "\n")
			known["anywhere"] = hiss.Value{Kind: hiss.Text, Text: all}
			known["messages"] = hiss.Value{Kind: hiss.Text, Text: texts["messages_sent"] + "\n" + texts["messages_received"]}
			want := 0
			if list.Covers(host) {
				for _, l := range read {
					if l.Action != nil && slices.ContainsFunc(l.Action.Rules, func(x *content.Rule) bool {
						return x.Applies(q) && (x.Where == content.Whole || x.Pattern == "^https?://" || finds(t, x, texts[spots[[2]string{x.Direction, x.Where}]]))
					}) {
						want++
					}
				}
			}
			d := set.Decide(&hiss.Case{Names: []string{host}, Path: q.Path, Ask: func(f string, in map[string]*hiss.Node) (hiss.Value, bool) {
				if in["name"] != nil {
					f = in["name"].Value().Text
				}
				return known[f], true
			}})
			n := 0
			if d.Left == nil {
				for _, x := range d.All {
					if slices.ContainsFunc(x.Do, func(d *hiss.Do) bool { return d.Name == "record" }) {
						n++
					}
				}
			}
			if n != want {
				t.Fatalf("%+v %v: %d, version 1 says %d\n%s\n%s", q, texts, n, want, strings.Join(lines, "\n"), got.Text)
			}
			hits += want
		}
	}
	if hits < 1000 {
		t.Error("too few hits:", hits)
	}
}

func finds(t *testing.T, x *content.Rule, text string) bool {
	re, err := content.Regexp(x.Pattern, x.Regex)
	if err != nil {
		t.Fatal(err)
	}
	return re.MatchString(text)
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
