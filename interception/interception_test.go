package interception_test

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/content"
	. "github.com/irisariuan/snake-hiss/interception"
	"github.com/irisariuan/snake-hiss/ruleset"
)

// exchange is a request with its answer, as package shared/inspect of
// snake-core puts them through the rules.
type exchange struct {
	method, url, sent string
	head              http.Header
	status            int
	answer            http.Header
	got               string
	msgSent, msgGot   string
	fails             string // an extension that gives no answer
}

// run says what the rules make of it.
func (e exchange) run(t *testing.T, rules []*content.Rule) string {
	t.Helper()
	var out strings.Builder
	u, err := url.Parse(e.url)
	if err != nil {
		t.Fatal(err)
	}
	hit := func(r *content.Rule) {
		if r.Did != nil {
			r.Did()
		}
		if r.Action == "set" {
			fmt.Fprintf(&out, "set %s;", r.Direction)
		}
		if r.Action == "record" {
			fmt.Fprintf(&out, "record %s %s;", r.Direction, r.Where)
		}
	}
	host := u.Hostname()
	asked := *u
	q := content.Request{Host: host, Path: u.Path, Method: e.method, URL: &asked, Query: content.ParseQuery(u.RawQuery), Header: e.head.Clone(), Done: &content.Done{}}
	if q.Path == "" {
		q.Path = "/"
	}
	head := e.head.Clone()
	if head == nil {
		head = http.Header{}
	}
	pick := func(direction, where string) []*content.Rule { return content.Pick(rules, q, direction, where) }
	stop := func(s string) string { return out.String() + "drop " + s }
	run := func(direction, name string) {
		for _, r := range pick(direction, content.Whole) {
			if r.Run == nil || r.Waits() {
				continue
			}
			if fmt.Fprintf(&out, "run %s %s %v;", name, r.Run.Name, r.Run.Block); r.Run.Name != e.fails {
				content.Succeeded(r, hit)
			}
		}
	}
	run(content.Upload, "up")
	led, blocked := content.EditURL(pick(content.Upload, content.URL), u, host, hit)
	if led != nil {
		fmt.Fprintf(&out, "to %s;", led.Site)
	}
	if blocked || content.EditHeaders(pick(content.Upload, content.Headers), head, hit) || content.Blocks(pick(content.Upload, content.Whole), hit) {
		return stop("request")
	}
	for _, r := range pick(content.Upload, content.Whole) {
		if r.Slow != nil {
			fmt.Fprintf(&out, "slow up %v %d;", r.Slow.Delay, r.Slow.Rate)
		}
	}
	fmt.Fprintf(&out, "%s %s;", u.RequestURI(), strings.Join(content.HeaderLines(head), "|"))
	sent, err := content.Apply(pick(content.Upload, content.Body), []byte(e.sent), hit)
	if err != nil {
		return stop("sent")
	}
	fmt.Fprintf(&out, "%s;", sent)
	req := &http.Request{Method: e.method, URL: u, Header: head, Body: http.NoBody}
	if e.sent != "" {
		req = req.Clone(t.Context())
		req.Body = readCloser{strings.NewReader(e.sent)}
	}
	r, err := content.FakeFor(rules, req, q, true)
	if err != nil {
		t.Fatal(err)
	}
	if r != nil {
		a := r.Fake.Response(req, host, &asked)
		var b strings.Builder
		_ = a.Write(&b)
		return out.String() + "fake " + b.String()
	}
	q.Status, q.Answer = e.status, e.answer
	ah := e.answer.Clone()
	if ah == nil {
		ah = http.Header{}
	}
	run(content.Download, "down")
	if content.Blocks(pick(content.Download, content.Whole), hit) || content.EditHeaders(pick(content.Download, content.Headers), ah, hit) {
		return stop("answer")
	}
	for _, r := range pick(content.Download, content.Whole) {
		if r.Slow != nil {
			fmt.Fprintf(&out, "slow down %v %d;", r.Slow.Delay, r.Slow.Rate)
		}
	}
	got, err := content.Apply(pick(content.Download, content.Body), []byte(e.got), hit)
	if err != nil {
		return stop("got")
	}
	fmt.Fprintf(&out, "%d %s;%s", e.status, strings.Join(content.HeaderLines(ah), "|"), got)
	for _, m := range [][2]string{{content.Upload, e.msgSent}, {content.Download, e.msgGot}} {
		if m[1] == "" {
			continue
		}
		b, blocked := content.EditMessage(pick(m[0], content.InMessage), []byte(m[1]), false, hit)
		if fmt.Fprintf(&out, ";%s", b); blocked {
			out.WriteString(" dropped")
		}
	}
	return out.String()
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func compiled(t *testing.T, text string) *Rules {
	t.Helper()
	d, errs := Compile(text, nil)
	if len(errs) > 0 {
		t.Fatalf("%s: %v", text, errs)
	}
	return d
}

func TestDoes(t *testing.T) {
	get := exchange{method: "GET", url: "https://a.example/shop/x?id=1", head: http.Header{"X-Own": {"secret"}}, status: 200, answer: http.Header{"Content-Type": {"text/html"}}, got: "old news"}
	post := exchange{method: "POST", url: "https://a.example/shop", sent: "my secret", head: http.Header{"Content-Type": {"text/plain"}}, status: 404, answer: http.Header{"Content-Type": {"text/plain"}}, got: "nothing"}
	socket := exchange{method: "GET", url: "https://a.example/ws", status: 101, msgSent: "hello", msgGot: "bye"}
	for _, x := range []struct {
		rules string
		e     exchange
		want  string // in what comes of it; !: not in it
	}{
		{"a.example -> drop", get, "drop request"},
		{"b.example -> drop", get, "!drop"},
		{"a.example/shop -> drop", get, "drop request"},
		{"a.example/other -> drop", get, "!drop"},
		{"a.example and method == POST -> drop", get, "!drop"},
		{"a.example and method == POST -> drop", post, "drop request"},
		{"a.example and status == 404 -> drop", post, "drop answer"},
		{"a.example and status == 404 -> drop", get, "!drop"},
		{"a.example and (method == GET or status == 404) -> drop", get, "drop request"},
		{"a.example and (method == GET or status == 404) -> drop", post, "drop answer"},
		{"a.example and not status == 200 -> drop", post, "drop answer"},
		{"a.example and not status == 200 -> drop", get, "!drop"},
		{"a.example and request_body contains 'SECRET' -> drop", post, "drop sent"},
		{"a.example and method == GET and request_body contains 'secret' -> drop", post, "!drop"},
		{"a.example and response_body matches /o.d/ -> drop", get, "drop got"},
		{"a.example and anywhere contains 'secret' -> drop", get, "drop request"},
		{"a.example and (request_body contains 'x' or response_body contains 'nothing') -> drop", post, "drop got"},
		{"a.example and (method == POST or response_body contains 'old') -> record", post, "record upload url;/shop"},
		{"a.example and (method == POST or response_body contains 'old') -> record", get, "record download body"},
		{"a.example and param('id') == '1' and request_header('x-own') -> drop", get, "drop request"},
		{"a.example and request_headers contains 'x-own: sec' -> drop", get, "drop request"},
		{"a.example and not request_url contains 'id=' -> drop", get, "!drop"},
		{"a.example and not request_url contains 'id=' -> drop", post, "drop request"},
		{"a.example and response_header('Content-Type') matches 'text/html*' -> replace('old', 'new'), append('!')", get, ";new news!"},
		{"a.example -> replace('old', '$path is $url')", get, ";$path is $url news"},
		{`a.example -> replace("old", "$path by $method")`, get, ";/shop/x by GET news"},
		{`a.example -> replace(/(o)ld/, "$1$1 $path")`, get, ";$1$1 /shop/x news"},
		{`a.example -> replace(/(o)ld/, "\$1\$1")`, get, ";oo news"},
		{"a.example/shop -> rewrite('/new')", get, "/new/x?id=1"},
		{"a.example/shop -> rewrite('https://b.example/new')", get, "to b.example;/new/x?id=1"},
		{`a.example/shop/x -> rewrite("/by$path")`, get, "/by/shop/x?id=1"},
		{"a.example -> fake('hi', status: 201, header: 'X-A: 1')", get, "201 Created"},
		{`a.example -> fake("$query", header: ["X-A: $method", 'X-B: $'])`, get, "X-A: GET\r\nX-B: $\r\n\r\nid=1"},
		{"a.example and request_body contains 'secret' -> fake('hi')", post, "hi"},
		{"a.example and request_body contains 'secret' -> fake('hi')", get, "!fake"},
		{"a.example -> set_header('X-A', '1'), remove_header('X-Own')", get, "?id=1 x-a: 1;"},
		{"a.example and status == 404 -> set_header('X-A', '1')", post, "404 content-type: text/plain|x-a: 1"},
		{"a.example -> slow(delay: 2s, speed: 50KB)", get, "slow down 0s 50000"},
		{"a.example and status == 200 -> slow(delay: 2s)", get, "slow down 2s 0"},
		{"a.example -> run('clean', on_fail: drop)", get, "run down clean true"},
		{"a.example and messages contains 'hel' -> drop", socket, "; dropped;bye"},
		{"a.example and messages_received contains 'hel' -> drop", socket, ";hello;bye"},
		{"a.example -> replace('hello', 'hi', in: messages)", socket, ";hi;bye"},
		{"a.example -> drop\na.example -> record", get, "drop request"},
		{"!a.example/shop\na.example -> drop", get, "!drop"},
		{"!a.example/private\na.example -> drop", get, "drop request"},
		{"a.example and app('curl') -> drop", get, "drop request"}, // it is not known
		{"a.example and app('curl') -> record", get, "!record"},
		{"a.example and status == 200 and app('curl') -> drop", get, "drop answer"},
		{"if method == GET { a.example -> drop } else { a.example -> record }", post, "record"},
		{"!(a.example/shop and app('bank'))\na.example -> record", get, "!record"}, // nor is this
		{"!(a.example/shop and app('bank'))\na.example -> drop", get, "drop request"},
		{"@rules 2\na.example and app('curl') -> run('guard', on_fail: drop), run('other')", get, "run up guard true;/shop"},
		{"(method == POST and app('x')) or a.example -> drop", get, "drop request"},
	} {
		d := compiled(t, x.rules)
		got := x.e.run(t, d.For(Conn{Site: "a.example"}))
		if want, not := strings.CutPrefix(x.want, "!"); strings.Contains(got, want) == not {
			t.Errorf("%s\n got %q\nwant %q", x.rules, got, x.want)
		}
	}
}

func TestFields(t *testing.T) {
	json := exchange{method: "GET", url: "https://a.example/", status: 200, answer: http.Header{"Content-Type": {"application/json"}}, got: `{"a":1,"l":[1]}`}
	for do, want := range map[string]string{
		"set_field('a', 5)":                  `{"a":5,"l":[1]}`,
		"set_field('a', '5')":                `{"a":"5","l":[1]}`,
		"set_field('a', '[5]')":              `{"a":"[5]","l":[1]}`,
		"set_field('a', '[5]', json: true)":  `{"a":[5],"l":[1]}`,
		"set_field('a', null)":               `{"a":null,"l":[1]}`,
		`set_field("a", "$path")`:            `{"a":"/","l":[1]}`,
		"set_field('a', $n)":                 `{"a":7,"l":[1]}`,
		"set_field('a', not $busy)":          `{"a":true,"l":[1]}`,
		"append_field('l', 'x')":             `{"a":1,"l":[1,"x"]}`,
		"remove_field('a')":                  `{"l":[1]}`,
		`set_field("a", "[$n]", json: true)`: `{"a":[7],"l":[1]}`,
	} {
		d := compiled(t, "var n = 7\nvar busy = false\na.example -> "+do)
		if got := json.run(t, d.For(Conn{Site: "a.example"})); !strings.HasSuffix(got, ";"+want) {
			t.Errorf("%s: got %s, want %s", do, got, want)
		}
	}
}

func TestOpens(t *testing.T) {
	policy, errs := hiss.Compile("taken.example\nblocked.example -> drop", hiss.Connections)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	curl := func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		return hiss.Yes(fact == "app"), fact == "app"
	}
	for _, x := range []struct {
		rules, site string
		curl, opens bool
	}{
		{"a.example", "www.a.example", false, true},
		{"a.example", "b.example", false, false},
		{"*", "taken.example", false, true},
		{"*", "blocked.example", false, false},
		{"* -> record\nb.example", "b.example", false, true},
		{"**", "b.example", false, true},
		{"**\n!b.example", "b.example", false, false},
		{"**\nif method == GET { !b.example }", "b.example", false, true},
		{"**\n!b.example/private", "b.example", false, true},
		{"**\n!(b.example and method == POST)", "b.example", false, true},
		{"**\n!(b.example and app('curl'))", "b.example", true, false},
		{"**\n!(b.example and app('curl'))", "b.example", false, false}, // it is not known
		{"a.example/ads -> drop", "a.example", false, true},
		{"a.example and app('curl') -> record", "a.example", true, true},
		{"a.example and not app('curl') -> record", "a.example", true, false},
		{"app('curl') -> record", "a.example", true, false}, // of those that are opened
		{"(** and not bank.example) -> record", "bank.example", false, false},
		{"connected(a.example) and b.example -> record", "a.example", false, false},
	} {
		d, errs := Compile(x.rules, policy)
		if len(errs) > 0 {
			t.Fatal(x.rules, errs)
		}
		c := Conn{Site: x.site}
		if x.curl {
			c.Facts = curl
		}
		if got := d.Opens(c); got != x.opens {
			t.Errorf("%q %s: opens %v", x.rules, x.site, got)
		}
	}
	for _, s := range []string{"**\n!b.example -> x", "**\n!(b.example", "**\nif foo { !b.example }", "**\n!b.example and status == 404",
		"**\nif method == GET { a.example -> drop\n!b.example", "**\nif method == GET { #a.example -> drop }\n!b.example\n}}", "**\nif method == GET { {a.example -> drop }\n!b.example"} {
		if d, errs := Compile(s, nil); len(errs) == 0 || d.Opens(Conn{Site: "a.example"}) {
			t.Errorf("%q: %v, and it opens", s, errs)
		}
	}
	if d, errs := Compile("**\n!b.example\na.example -> foo", nil); len(errs) == 0 || !d.Opens(Conn{Site: "a.example"}) {
		t.Error("another mistake closes all", errs)
	}
}

// The examples of LANGUAGE.md are rules that can be carried out.
func TestLanguage(t *testing.T) {
	b, err := os.ReadFile("../LANGUAGE.md")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile("(?s)<!-- check: interception -->\n\n```\n(.*?)```").FindAllStringSubmatch(string(b), -1)
	for _, m := range list {
		compiled(t, m[1])
	}
	if len(list) < 4 {
		t.Error(len(list))
	}
}

// So are those of GLOSSARY.md, which stand last in the lines of its tables.
func TestGlossary(t *testing.T) {
	b, err := os.ReadFile("../GLOSSARY.md")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range regexp.MustCompile(`(?s)<!-- \w+: [\w ]*interception -->\n\n(\|.*?)\n(?:\n|$)`).FindAllStringSubmatch(string(b), -1) {
		for _, l := range strings.Split(m[1], "\n")[2:] {
			l = strings.ReplaceAll(l, `\|`, "\x00")
			c := strings.Split(strings.ReplaceAll(l[strings.LastIndex(strings.TrimSuffix(l, "|"), "|")+1:], "\x00", "|"), "`")
			var rule []string
			for i := 1; i < len(c); i += 2 {
				rule = append(rule, c[i])
			}
			compiled(t, strings.Join(rule, "\n"))
			n++
		}
	}
	if n < 40 {
		t.Error(n)
	}
}

func TestRefuses(t *testing.T) {
	compiled(t, "const s = 10.0.0.1\nfn f(x: address) = -> set_header('B', 'c')\na.example -> set_header('A', \"$s\"), f($s)")
	for rule, want := range map[string]string{
		"10.0.0.1 -> drop":                            "by their names",
		"(10.0.0.1|a.example)":                        "by their names",
		"** and not AS13335 -> drop":                  "by their names",
		"(10.0.0.1|a.example)/news -> drop":           "by their names",
		"if site('10.0.0.1/a') { a.example -> drop }": "by their names",
		"a.example and request_body contains 'a' and response_body contains 'b' -> drop": "only one text",
		"a.example and not response_body contains 'a' -> drop":                           "known only at the end",
		"a.example and response_body == 'a' -> drop":                                     "looked through",
		"a.example and response_body matches 'a*b' -> drop":                              "looked through",
		"a.example and response_body matches /a*/ -> drop":                               "everywhere",
		"a.example and response_body contains 'a' -> replace('a', 'b')":                  "use replace",
		"a.example and request_body contains 'a' and status == 404 -> drop":              "gone before",
		"a.example and status == 404 -> fake('a')":                                       "gone by then",
		"a.example and status == 404 -> set_header('A', 'b', in: request)":               "gone by then",
		"a.example -> set_header('Host', 'b')":                                           "redirect",
		"a.example -> set_header('A b', 'b')":                                            "not the name",
		"a.example -> slow()":                                                            "delay",
		"a.example -> slow(delay: 5m)":                                                   "one minute",
		"a.example -> fake('a', status: 700)":                                            "status must",
		"a.example/x -> rewrite('/a/../b')":                                              "",
		"(a.example/x|b.example/y) -> rewrite('/c')":                                     "each path",
		`a.example -> rewrite("https://$host/x")`:                                        "only the path",
		"a.example -> replace('', 'b')":                                                  "write the text",
		"a.example -> remove(/a*/)":                                                      "",
		"a.example -> set_field('a..b', 1)":                                              "field",
		"a.example -> set_field('a', '{', json: true)":                                   "no JSON",
		"a.example -> append('')":                                                        "write the text",
		"var n = 0\na.example and request_body contains 'a' -> set($n, status)":          "gone before",
	} {
		_, errs := hiss.Compile(rule, hiss.Interception)
		if len(errs) == 0 || !strings.Contains(errs[0].Error(), want) {
			t.Errorf("%s: %v", rule, errs)
		}
	}
	var b strings.Builder
	for i := range 257 {
		fmt.Fprintf(&b, "a%d.example -> drop\n", i)
	}
	if d, errs := Compile(b.String(), nil); len(errs) != 1 || len(d.For(Conn{Site: "a255.example"})) != 1 || len(d.For(Conn{Site: "a256.example"})) != 0 {
		t.Error(errs)
	}
}

func TestVars(t *testing.T) {
	d := compiled(t, `var n = 0
var busy = false
var last = ""
a.example/on -> set($busy, not $busy), set($last, "$path"), drop
a.example/off and status == 404 -> set($busy, false)
a.example/body and response_body contains "e" -> set($busy, not $busy)
if $busy { a.example/x -> drop }
a.example/x -> fake("$last")`)
	s := ruleset.NewSessions()
	at := func(path string, status int) string {
		return exchange{method: "GET", url: "https://a.example" + path, status: status, got: "eee"}.run(t, d.For(Conn{Site: "a.example", Device: "d", Policy: 1, Sessions: s}))
	}
	step := func(path string, status int, want string) {
		t.Helper()
		if got := at(path, status); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	step("/x", 200, "fake")
	step("/on", 200, "drop")
	step("/x", 200, "drop")
	step("/off", 200, "")
	step("/x", 200, "drop")
	step("/off", 404, "")
	step("/x", 200, "\r\n\r\n/on")
	step("/body", 200, "") // three times found, once done
	step("/x", 200, "drop")
}

// What a variable keeps of an answer waits for it.
func TestVarsOfAnswer(t *testing.T) {
	d := compiled(t, `var code = 0
var kind = ""
a.example/x -> set($code, status), set($kind, response_header("X-Kind"))
a.example/y and $code == 404 and $kind == "tea" -> drop`)
	s := ruleset.NewSessions()
	at := func(path string) string {
		return exchange{method: "GET", url: "https://a.example" + path, status: 404, answer: http.Header{"X-Kind": {"tea"}}}.run(t, d.For(Conn{Site: "a.example", Device: "d", Policy: 1, Sessions: s}))
	}
	if got := at("/y"); strings.Contains(got, "drop") {
		t.Error("before:", got)
	}
	at("/x")
	if got := at("/y"); !strings.Contains(got, "drop") {
		t.Error("after:", got)
	}
}

// Calculations count each request, keep what came of them and are safe to put in a page.
func TestVarsCalculated(t *testing.T) {
	d := compiled(t, `var n = 0
var all = ""
var last = ""
var size = 0
a.example/c -> set($n, $n + 1), set($all, joined($all, param("q"), between: ",")), set($last, uppercase(param("q")))
a.example/c and status * 2 == 404 -> set($size, number(response_header("X-Size")) * 2)
a.example/x and item(request_url, by: "/", at: -1) == "x" -> fake("$n;$all;$last;$size")`)
	s := ruleset.NewSessions()
	at := func(path, size string) string {
		return exchange{method: "GET", url: "https://a.example" + path, status: 202, answer: http.Header{"X-Size": {size}}}.run(t, d.For(Conn{Site: "a.example", Device: "d", Policy: 1, Sessions: s}))
	}
	at("/c?q=a%26b", "21")
	at("/c?q=%3Cb%3E", "none")
	at("/c", "") // no q: what comes of it is not set
	if got, want := at("/x", ""), "3;,a&amp;b,%3Cb%3E;%3CB%3E;42"; !strings.HasSuffix(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// A calculation never leaves a part of a safe text that is not safe, in both ways to work one
// out, and keeps what the rules say themselves.
func TestVarsCalculatedSafely(t *testing.T) {
	for _, x := range []struct{ rules, want string }{
		{`a.example/c -> set($v, slice(param("q"), from: 1, to: 2))`, "a&amp;"},
		{`a.example/c -> set($w, param("q"))` + "\n" + `a.example/d -> set($v, slice($w, from: 1, to: 4))`, "a&amp;#3"},
		{`a.example/c -> set($v, param("q"))` + "\n" + `a.example/d -> set($v, slice($v, from: 1, to: 4))`, "a&amp;#3"},
		{`a.example/c -> set($v, replaced(joined($v, "a:b"), param("o"), param("n")))`, "a%3Cb"},
		{`a.example/c -> set($v, with_default(request_header("X-No"), "no <b>value</b> & more"))`, "no <b>value</b> & more"},
		{`a.example/c -> set($v, joined($v, with_default(request_header("X-No"), "no value")))`, "no value"},
		{`a.example/c -> set($v, joined(param("q"), "<br>"))`, "a&amp;#39;b<br>"},
		{`a.example/c -> set($v, joined(joined($v, param("q")), "<br>"))`, "a&amp;#39;b<br>"},
		{`a.example/c -> set($v, replaced(joined($v, param("q")), "#", "<"))`, "a&amp;%3C39;b"},
		{`a.example/c -> set($w, param("o"))` + "\n" + `a.example/d -> set($v, replaced($w, ":", "&"))`, "&amp;"},
		{`a.example/c -> set($v, joined("x&", param("o")))`, "x&amp;:"},
		{`a.example/c -> set($v, joined(joined("x", param("o"), between: "&#"), "&;"))`, "x&amp;#:&;"},
		{`a.example/c -> set($v, joined($v, joined("", "39;", between: "&#")))`, "&#39;"},
		{`a.example/c -> set($v, joined($v, length(param("q"))))`, "7"},
		{`a.example/c -> set($w, param("q"))` + "\n" + `a.example/d -> set($v, joined("", length($w)))`, "7"},
		{"a.example/c -> set($v, 'start')\na.example/c and response_body contains 'body' -> set($v, joined($v, request_header('X-Two'))), prioritize(5)", "one"},
		{`a.example/c -> set($v, replaced(param("q"), "#", "<"))`, "a&amp;%3C39;b"},
	} {
		d, s := compiled(t, "var v = ''\nvar w = ''\n"+x.rules+"\na.example/x -> fake(\"[$v]\")"), ruleset.NewSessions()
		got := ""
		for _, path := range []string{"/c", "/d", "/x"} {
			got = exchange{method: "GET", url: "https://a.example" + path + "?q=a%26%2339%3Bb&o=%3A&n=%3C", status: 200, head: http.Header{"X-Two": {"one", "two"}}, got: "body"}.run(t, d.For(Conn{Site: "a.example", Device: "d", Policy: 1, Sessions: s}))
		}
		if !strings.HasSuffix(got, "["+x.want+"]") {
			t.Errorf("%s: %q, want %q", x.rules, got, x.want)
		}
	}
}

func TestVarsChange(t *testing.T) {
	get := exchange{method: "GET", url: "https://a.example/s?id=abc&z='onclick='x<b>", head: http.Header{"X-Q": {"<i>", "2"}}, status: 200, got: "old", msgSent: "old", msgGot: "old"}
	for _, x := range []struct{ rules, first, second string }{
		// What a request sets counts from the next one on.
		{"var n = false\na.example -> set($n, true)\na.example and ($n or status == 404) -> drop", "old", "drop request"},
		{"var n = false\na.example -> set($n, true)\na.example and ($n or response_body contains 'none') -> drop", "old", "drop request"},
		{"var n = false\na.example -> set($n, true)\na.example and $n -> fake('no')", "old", "no"},
		{"var n = false\na.example and (request_url contains 'id' or response_body contains 'old') -> set($n, not $n)\na.example and $n -> append('1')", "old;", "old1"},
		{"var v = ''\na.example -> set($v, request_url)\na.example -> append(\"$v\")", "z=%27onclick=%27x%3Cb%3E", ""},
		{"var v = ''\na.example -> set($v, param('id'))\na.example -> append(\"$v\")", "oldabc", "oldabc"},
		{"var v = 'x'\na.example -> set($v, param('no'))\na.example -> append(\"$v.\")", "old.", "old."},
		{"var v = ''\na.example -> set($v, request_header('X-Q'))\na.example -> append(\"$v\")", "old%3Ci%3E", ""},
		{"var n = 0\na.example -> set($n, status)\na.example and status == 200 -> set($n, status)\na.example -> append(\"$n\")", "old200", ""},
	} {
		d, s := compiled(t, x.rules), ruleset.NewSessions()
		for i, want := range []string{x.first, x.second} {
			if got := get.run(t, d.For(Conn{Site: "a.example", Sessions: s})); !strings.Contains(got, want) {
				t.Errorf("%s, time %d: %q, want %q", x.rules, i+1, got, want)
			}
		}
	}
}

// What is asked of the site before its answer is known.
func TestAsk(t *testing.T) {
	for rules, want := range map[string][2]string{
		"a.example and (status == 404 or response_body contains 'old') -> drop":  {"identity", "x"},
		"a.example and response_header('Content-Type') matches 'text/*' -> drop": {"gzip", ""},
		"a.example and status == 304 -> record":                                  {"gzip", "x"},
	} {
		list := compiled(t, rules).For(Conn{Site: "a.example"})
		req, _ := http.NewRequest("GET", "https://a.example/", nil)
		req.Header = http.Header{"If-None-Match": {"x"}, "Range": {"bytes=5-"}, "Accept-Encoding": {"gzip"}}
		q := content.Request{Host: "a.example", Path: "/", Method: "GET", URL: req.URL, Header: req.Header, Status: content.AnyStatus}
		var all []*content.Rule
		for _, where := range []string{content.Headers, content.Body, content.Whole} {
			all = append(all, content.Pick(list, q, content.Download, where)...)
		}
		content.Ask(all, req)
		if got := [2]string{req.Header.Get("Accept-Encoding"), req.Header.Get("If-None-Match")}; got != want {
			t.Errorf("%s: %q, want %q", rules, got, want)
		}
	}
}

// Many rules for one site, each asked for several things.
func BenchmarkRules(b *testing.B) {
	var text strings.Builder
	for i := range 250 {
		fmt.Fprintf(&text, "a.example/p%d and method == GET and request_header('X-A') == '%d' -> drop\n", i, i)
	}
	d, errs := Compile(text.String(), nil)
	if len(errs) > 0 {
		b.Fatal(errs)
	}
	rules := d.For(Conn{Site: "a.example"})
	u, _ := url.Parse("https://a.example/p7")
	q := content.Request{Host: "a.example", Path: "/p7", Method: "GET", URL: u, Header: http.Header{"X-A": {"x"}}}
	for b.Loop() {
		content.Pick(rules, q, content.Upload, content.URL)
	}
}

func BenchmarkOpens(b *testing.B) {
	var text strings.Builder
	for i := range 9000 {
		fmt.Fprintf(&text, "a%d.example\n", i)
	}
	d, _ := Compile(text.String(), nil)
	for b.Loop() {
		d.Opens(Conn{Site: "www.a77.example"})
	}
}

// What is for other apps alone is not among a connection's rules: a fake answer
// for one would otherwise have Snake answer for all.
func TestForOtherApps(t *testing.T) {
	d, errs := Compile("@rules 2\na.example and app('curl') -> fake('x')\na.example and app('curl') and time > 00:00 -> drop\na.example -> record", nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, x := range []struct{ curl, known bool }{{true, true}, {false, true}, {false, false}} {
		got := d.For(Conn{Site: "a.example", Facts: func(fact string, _ map[string]*hiss.Node) (hiss.Value, bool) {
			return hiss.Yes(x.curl), x.known && fact == "app"
		}})
		some := false
		for _, r := range got {
			some = some || r.Action != "record"
		}
		if some != (x.curl || !x.known) || len(got) == 0 {
			t.Errorf("curl %v, known %v: %d rules", x.curl, x.known, len(got))
		}
	}
}

// A var of a list with rules for both places is one value for them, also in a policy of
// which the own rules are in version 2. Those have one for each place.
func TestVarsOfLists(t *testing.T) {
	texts := []string{"@rules 2\nvar own = false\na.example/on -> set($own, true)", "@rules 2.1\nvar seen = false\n$seen and c.example -> drop\n@place mitm {\na.example/on -> set($seen, true)\n}"}
	d, errs := CompileAll(texts, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	texts[0] = "@rules 2\nvar own = false\n$own and d.example -> drop"
	p, errs := ruleset.CompileHissAll(texts, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	s := ruleset.NewSessions()
	blocked := func(site string) bool {
		return ruleset.Match(1, []*ruleset.Rules{p}, ruleset.Flow{Names: []string{site}, Device: "d", Sessions: s}).What == ruleset.Drop
	}
	if blocked("c.example") {
		t.Error("blocked before")
	}
	exchange{method: "GET", url: "https://a.example/on", status: 200, got: "e"}.run(t, d.For(Conn{Site: "a.example", Device: "d", Policy: 1, Sessions: s}))
	if !blocked("c.example") || blocked("d.example") {
		t.Error(blocked("c.example"), blocked("d.example"))
	}
}

// Of fake and rewrite the higher number counts, then the smaller site, whatever the order
// of the lines, and so for what a variable becomes. Where a list and the policy say
// different things, the request is blocked.
func TestPriority(t *testing.T) {
	get := func(path string, texts ...string) string {
		t.Helper()
		var d *Rules
		var errs []error
		if d, errs = CompileAll(texts, nil); len(errs) > 0 {
			t.Fatal(errs)
		}
		s := ruleset.NewSessions()
		return exchange{method: "GET", url: "https://www.a.example" + path, status: 200, got: "e"}.run(t, d.For(Conn{Site: "www.a.example", Device: "d", Policy: 1, Sessions: s}))
	}
	for _, x := range []struct {
		path, want, not string
		texts           []string
	}{
		{"/x", "small", "large", []string{"a.example -> fake('large')\nwww.a.example -> fake('small')"}},
		{"/x", "small", "large", []string{"www.a.example -> fake('small')\na.example -> fake('large')"}},
		{"/x", "large", "small", []string{"www.a.example -> fake('small')\na.example -> fake('large'), prioritize(1)"}},
		{"/x", "fake", "drop", []string{"a.example -> drop\nwww.a.example -> fake('fake'), prioritize(1)"}},
		{"/x", "drop", "fake", []string{"a.example -> drop\nwww.a.example -> fake('fake')"}},
		{"/x", "/new", "fake", []string{"a.example -> fake('fake')\nwww.a.example/x -> rewrite('/new'), prioritize(1)"}},
		{"/x", "small", "large", []string{"var v = 'none'\na.example -> set($v, 'large')\nwww.a.example -> set($v, 'small')\na.example -> set_header('X-V', \"$v\", in: response)\n"}},
		{"/x", "drop", "one", []string{"a.example -> fake('one')", "a.example -> fake('two')"}},
		{"/x", "one", "two", []string{"a.example -> fake('one'), prioritize(1)", "a.example -> fake('two')"}},
		{"/x", "two", "one", []string{"a.example -> fake('one')", "www.a.example -> fake('two')"}},
		{"/x", "drop", "one", []string{"a.example -> record, fake('one')", "a.example -> record, fake('two')"}},
		{"/x", "'2'", "'1'", []string{"a.example -> fake(\"'2'\")", "~a.ex -> fake(\"'1'\")\nwww.a.example -> fake(\"'1'\"), prioritize(-1)\nb.example -> fake(\"'2'\"), prioritize(1)"}},
		{"/x", "policy", "list", []string{"a.example -> fake('policy')", "www.a.example -> fake('list-low')\na.example -> rewrite('/list'), prioritize(5)"}},
		{"/x", "policy", "list", []string{"www.a.example -> fake('policy')", "@rules 2\na.example -> fake('list1')\n=www.a.example -> fake('list2')"}},
		{"/x", "one", "two", []string{"@rules 2\na.example -> fake('one')", "a.example -> fake('two')"}},
	} {
		if got := get(x.path, x.texts...); !strings.Contains(got, x.want) || strings.Contains(got, x.not) {
			t.Errorf("%q: %q, not %s", x.texts, got, x.want)
		}
	}
}
