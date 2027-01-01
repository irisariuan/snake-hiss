package hiss

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDeclare(t *testing.T) {
	d, err := Declare(`over_limit(minutes: number = 60, who: text = "a, b", since:time=07:30, long: duration = 10m, all: boolean = true): boolean`, false)
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "over_limit" || d.Trigger || d.Result != Bool || len(d.Params) != 5 {
		t.Fatalf("%+v", d)
	}
	for i, want := range []DeclaredParam{{Name: "minutes", Kind: Number}, {Name: "who", Kind: Text}, {Name: "since", Kind: Time}, {Name: "long", Kind: Long}, {Name: "all", Kind: Bool}} {
		if p := d.Params[i]; p.Name != want.Name || p.Kind != want.Kind || p.Default == nil || p.Default.Kind != want.Kind {
			t.Errorf("%+v, want %+v", p, want)
		}
	}
	if d.Params[0].Default.Num != 60 || d.Params[1].Default.Text != "a, b" || d.Params[2].Default.Num != 450 || d.Params[4].Default.Num != 1 {
		t.Errorf("%+v", d.Params)
	}
	for _, src := range []string{"risk(page: site): number", "risk(a: text = '" + strings.Repeat("字", 900) + "'): number", "risk(a: text = '#1 ☀️'): number", "risk (a: number =60, b: speed = 50KB): text", "risk(a: text[], b: site[]? = none, c: text?[] = none, d: text? = 'x'): number", "r(a: text, b: text, c: text, d: text, e: text, f: text, g: text, h: text): text", "holiday(): text", "holiday():boolean"} {
		if _, err := Declare(src, false); err != nil {
			t.Errorf("%s: %v", src, err)
		}
	}
	for _, src := range []string{"lesson_done(subject: text)", "lesson_done", "lesson_done()"} {
		if d, err := Declare(src, true); err != nil || !d.Trigger || d.Name != "lesson_done" {
			t.Errorf("%s: %+v %v", src, d, err)
		}
	}
}

func TestDeclareRefuses(t *testing.T) {
	for src, want := range map[string]string{
		"":                                   "a name has small letters",
		"Risk(): number":                     "a name has small letters",
		"and(): number":                      "a name has small letters",
		"a.b(): number":                      "a name has small letters",
		"risk: number":                       "a name has small letters",
		"risk":                               "has parentheses",
		"risk()":                             "say what it answers with",
		"risk() number":                      "say what it answers with",
		"risk(): site":                       "say what it answers with",
		"risk():":                            "say what it answers with",
		"risk(): number 5":                   "nothing can stand behind",
		"risk(a): number":                    "say what a is",
		"risk(a: condition): number":         "say what a is",
		"risk(a:":                            "say what a is",
		"risk(a: number":                     "expected , or )",
		"risk(a: number b: number): number":  "expected , or )",
		"risk(a: number, a: text): number":   "twice",
		"risk(a: number = 1, b: site): text": "b cannot be left out",
		"risk(a: number = 'x'): number":      "a number goes here",
		"risk(a: number = [1, 2]): number":   "a number goes here",
		"risk(a: number = 1..2): number":     "a number goes here",
		`risk(a: text = "$x"): number`:       "known when saving",
		"risk(a: site = a.example): number":  "only none",
		"risk(on_fail: text): number":        "means something already",
		"risk(a: text = 'x): number":         "quotation mark",
		"risk():\nnumber":                    "cannot be seen",
		"risk(a: text = 'x\u2028y'): number": "cannot be seen",
		"risk(a: text = 'x\u202ey'): number": "cannot be seen",
		"risk(a: duration = " + strings.Repeat("9", 400) + "d): number": "too high",
		"risk(a: text = '" + strings.Repeat("x", 1000) + "'): number":   "too long",
		"risk(a: text = /x/): number":                                   "text goes here",
		"risk(a: time = 22:00..07:00): number":                          "time goes here",
		"risk(a: text = none): number":                                  "with a ?",
		"risk(a: text?): number":                                        "when it is left out",
		"risk(a: text[): number":                                        "say what a is",
		"risk(a: text = \"x\\":                                          "quotation mark",
		"risk(a: text = 'x\U000E0100'): number":                         "cannot be seen",
		"risk(a: text = '\u3164'): number":                              "cannot be seen",
		"risk(a: site = **.a.example): number":                          "only none",
		"risk(a: site = 'a.example'): number":                           "only none",
		"risk(a: site<>): number":                                       "say what a is",
		"risk(a: text[] = none): number":                                "as in text[]?",
		"risk(a: text|text): number":                                    "expected , or )",
		"risk(a: duration = forever): number":                           "not forever",
		"risk(): number # all":                                          "nothing can stand behind",
		"r(a: text, b: text, c: text, d: text, e: text, f: text, g: text, h: text, i: text): text": "8 parameters",
	} {
		if d, err := Declare(src, false); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", src, d, err, want)
		}
	}
	for src, want := range map[string]string{
		"f(a: number = 1, b: text): text": "b:", "f(a: number, a: text): text": "a:", "f(a: number = 1, b: text = 2): text": "2",
		"ff(): site": "site", `f(a: text = "\é"): text`: `\é`, "ff():site": ":site", "ff('\u200b'): text": "\u200b",
	} {
		_, err := Declare(src, false)
		if e, ok := err.(*Error); !ok || src[e.Pos:e.End] != want || e.Pos < 3 {
			t.Errorf("%q: %+v", src, err)
		}
	}
	for src, want := range map[string]string{
		"done(a: number)":            "one text at most",
		"done(a: text, b: text)":     "one text at most",
		"done(a: text = 'x')":        "one text at most",
		"done(a: text): boolean":     "nothing can stand behind",
		"done(a: text[])":            "one text at most",
		"done(a: text, b: site = x)": "one text at most",
		"done(a: text?)":             "one text at most",
		"done(a)":                    "one text at most",
		"done(a: txt)":               "one text at most",
		"done(a: site = x)":          "one text at most",
		"done(A: text)":              "name of a parameter",
	} {
		if d, err := Declare(src, true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", src, d, err, want)
		}
	}
}

func FuzzDeclare(f *testing.F) {
	f.Add("risk(a: number = 1, b: text = 'x'): number", false)
	f.Add("done(a: text)", true)
	f.Fuzz(func(t *testing.T, src string, trigger bool) {
		d, err := Declare(src, trigger)
		if err != nil {
			if e, ok := err.(*Error); !ok || e.Pos < 0 || e.Pos > e.End || e.End > len(src) || utf8.ValidString(src) && !utf8.ValidString(src[e.Pos:e.End]) {
				t.Fatalf("%q: %#v", src, err)
			}
			return
		}
		if _, err := json.Marshal(d); err != nil { // an infinite number
			t.Fatal(err)
		}
	})
}
