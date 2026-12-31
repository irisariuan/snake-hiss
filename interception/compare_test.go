package interception_test

import (
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/irisariuan/snake-hiss/content"
	"github.com/irisariuan/snake-hiss/convert"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/sitelist"
)

var partRe = regexp.MustCompile(`(request_url|request_headers|response_headers) (contains|matches)`)

var recordRe = regexp.MustCompile(`record \w+ \w+;`)

// The rules of version 1 and what the converter makes of them do the same with
// the same traffic.
func TestLikeVersion1(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	one := func(s ...string) string { return s[r.IntN(len(s))] }
	some := func(s string) string { // or nothing
		if r.IntN(3) == 0 {
			return s
		}
		return ""
	}
	site := func() string {
		return one("a.example", "a.example", "b.example", "=a.example", "*.a.example", "(a|b).example", "~exam", "*") + one("", "", "/shop", "/shop/*/x", "/a*", "/")
	}
	opts := func(list ...string) string {
		var out []string
		for _, s := range append(list, some("method=GET"), some("method=POST,PUT"), some("param=id"), some(`param="id=1*"`), some(`reqheader="X-Own: secret"`)) {
			if s != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return ""
		}
		return "[" + strings.Join(out, ";") + "]"
	}
	word := func() string { return one("secret", "old", "SEC", "id=1", "x-own", "n[eo]", "o+") }
	line := func() string {
		status := one("", "", "status=404", "status=2xx", "status=101", `respheader="Content-Type: text/*"`)
		in, part, re := one("", "", "in=upload", "in=download"), one("", "", "part=url", "part=headers", "part=body", "part=message"), some("regex=true")
		switch r.IntN(12) {
		case 0:
			return site()
		case 1:
			return "!" + one("b.example", "=a.example", "x.a.example")
		case 2:
			return one("drop", "record") + opts(status) + ":" + site()
		case 3, 4:
			return one("drop", "record") + opts(in, part, re, status) + ":" + site() + ";text:" + word()
		case 5:
			return "replace" + opts(in, part, re, status) + ":" + site() + ";text:" + word() + ";to:" + one("new", "$1", "''") + "1"
		case 6:
			return one("remove", "remove") + opts(in, part, re, status) + ":" + site() + ";text:" + word()
		case 7:
			return "header" + opts(in, status) + ":" + site() + one(`;set:"X-Own: 5"`, `;add:"X-B: $path"`, ";delete:X-Own")
		case 8:
			return "fake" + opts(one("", "part=url", "part=body", "part=headers"), some("status=404"), some("vars=true"), some(`header="X-C: {path}"`)) + ":" + site() + one("", ";text:"+word()) + `;body:"hi {url} $url"`
		case 9:
			return "rewrite" + opts() + ":" + one("a.example", "b.example") + one("/shop;to:/new", "/shop/*/x;to:/new/*/y", "/a*;to:/b*", "/;to:https://b.example/", "/shop;to:https://b.example/z")
		case 10:
			return "slow" + opts(in, one("delay=1s", "speed=50KB", "delay=1s;speed=1KB"), status) + ":" + site()
		}
		return one("append"+opts(in, one("", "part=message"), status)+":"+site()+";body:'<b>$x'", "extension"+opts(in, some("onfail=block"), status)+":"+site()+";run:clean")
	}
	plain := http.Header{"Content-Type": {"text/plain"}}
	traffic := []exchange{
		{method: "GET", url: "https://a.example/shop/1/x?id=1", head: http.Header{"X-Own": {"secret"}}, status: 200, answer: http.Header{"Content-Type": {"text/html"}}, got: "old news, no secret"},
		{method: "POST", url: "https://a.example/shop?id=12&y", sent: "my secret is old", head: plain, status: 404, answer: plain, got: "nothing new"},
		{method: "PUT", url: "https://x.a.example/", sent: "none", status: 500, answer: http.Header{"X-Own": {"a", "old"}}, got: ""},
		{method: "GET", url: "https://b.example/abc/old", head: plain, status: 200, answer: plain, got: "neon SECRET"},
		{method: "GET", url: "https://a.example/ws", status: 101, answer: http.Header{}, msgSent: "old secret", msgGot: "x-own new"},
	}
	compared, done := 0, map[string]int{}
	for range 8000 {
		var lines []string
		for range 1 + r.IntN(4) {
			lines = append(lines, line())
		}
		ok, edits := true, false
		for _, l := range lines {
			x, err := sitelist.Read(l)
			if err != nil {
				ok = false
				break
			}
			if x.Action != nil {
				for _, c := range x.Action.Rules {
					edits = edits || c.Where != content.Body && (c.Action == content.Replace || c.Action == content.Header)
				}
			}
		}
		if !ok {
			continue
		}
		old := sitelist.CompileFor(lines, nil)
		got := convert.Interception(lines, convert.Options{})
		if strings.Contains(got.Text, "never counted") || len(got.Notes) > 0 && got.Notes[0].Lost {
			continue
		}
		// In Hiss request_url and the like are those of the app, in version 1
		// what lines above made of them.
		if edits && partRe.MatchString(got.Text) {
			continue
		}
		d, errs := Compile(got.Text, nil)
		if len(errs) > 0 {
			t.Fatalf("%s\n%s%v", strings.Join(lines, "\n"), got.Text, errs)
		}
		for _, e := range traffic {
			host := strings.Split(e.url, "/")[2]
			c := Conn{Site: host}
			if a, b := old.Covers(host), d.Opens(c); a != b {
				t.Fatalf("%s\n%s%s opens: %v, now %v", strings.Join(lines, "\n"), got.Text, host, a, b)
			} else if !a {
				continue
			}
			var rules []*content.Rule
			for _, a := range old.Actions {
				rules = append(rules, a.Rules...)
			}
			was, now := e.run(t, rules), e.run(t, d.For(c))
			had, has := recordRe.MatchString(was), recordRe.MatchString(now)
			// What records and drops at once does both now, whichever comes first.
			if a, b := recordRe.ReplaceAllString(was, ""), recordRe.ReplaceAllString(now, ""); a != b || had != has && !strings.Contains(was, "drop") {
				t.Fatalf("%s\n----\n%s%s\n was %q\n now %q", strings.Join(lines, "\n"), got.Text, e.url, was, now)
			}
			compared++
			for _, w := range []string{"drop request", "drop sent", "drop answer", "drop got", "fake", "record", "slow", "run", "to b.example", "dropped", "new1", "X-B"} {
				if strings.Contains(was, w) {
					done[w]++
				}
			}
		}
	}
	t.Log(compared, done)
	if compared < 10000 {
		t.Errorf("only %d compared", compared)
	}
}
