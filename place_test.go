package hiss

import (
	"slices"
	"strings"
	"testing"
)

// @place says where the rules of a text go: a text for another place is refused as a
// whole, and one without it is as it was.
func TestPlace(t *testing.T) {
	both := map[*Place]string{Connections: "policy", Interception: "mitm"}
	for src, want := range map[string]string{ // "": fits everywhere
		"@rules 2.1\na.example":                                  "",
		"@rules 2.1\n@place mitm\na.example":                     "mitm",
		"@rules 2.1\n@place policy\na.example":                   "policy",
		"@place mitm\na.example":                                 "mitm",
		"\n@rules 2.1\n\n# mine\n\t@place  mitm  # x\na.example": "mitm",
		"\ufeff@rules 2.1\r\n@place mitm\r\na.example\r\n":       "mitm",
		"@rules 2.1\n@place mitm":                                "mitm",
	} {
		said := ""
		if p := Placed(src); p != nil {
			said = both[p]
		}
		if said != want {
			t.Errorf("%q is for %q", src, said)
		}
		for p, word := range both {
			s, errs := Compile(src, p)
			if Whole(src) { // it says itself what goes where
				if len(errs) > 0 || want != "" && want != word && len(s.Rules) > 0 {
					t.Errorf("%q in %s: %v", src, word, errs)
				}
				continue
			}
			if ok := want == "" || want == word; ok != (len(errs) == 0) || !ok && (len(errs) != 1 || len(s.Rules) > 0) {
				t.Errorf("%q in %s: %v", src, word, errs)
			}
		}
		if f := Format(src); Placed(f) != Placed(src) {
			t.Errorf("%q is written as %q", src, f)
		}
	}
	for src, want := range map[string]string{
		"@rules 2.1\n@place MITM\na.example":                  "write @place app, @place policy",
		"@place\na.example":                                   "write @place app, @place policy",
		"@place mitm a.example":                               "write @place app, @place policy",
		"a.example\n@place mitm":                              "stands once",
		"@place policy\n@place policy":                        "stands once",
		"if port == 1 {\n@place policy\na.example\n}":         "stands once",
		"(a.example or\n@place policy\nb.example":             "is missing",
		"@place mitm\n!a.example":                             "for the MITM tab",
		"# a\n\n@rules 2.1\n@place mitm\na.example/x -> drop": "unexpected",
	} {
		_, errs := Compile(src, Connections)
		if !slices.ContainsFunc(errs, func(err error) bool { return strings.Contains(err.Error(), want) }) {
			t.Errorf("%q: %v", src, errs)
		}
	}
	if s, _ := Compile("@place mitm\n!a.example", Connections); !s.Lost {
		t.Error("a ! of a refused text is not told of")
	}
	if got := Format("@rules 2.1\n@place   mitm   # x\na.example->drop"); got != "@rules 2.1\n@place mitm  # x\na.example -> drop\n" {
		t.Errorf("%q", got)
	}
	items := func(src string) (out []string) {
		for _, i := range Complete(src, len(src), Connections, Known{}).Items {
			out = append(out, i.Text)
		}
		return
	}
	if got := items("@rules 2.1\n@place "); !slices.Equal(got, []string{"policy", "mitm"}) {
		t.Error(got)
	}
	if !slices.Contains(items("@rules 2.1\n@pl"), "@place") || slices.Contains(items("a.example\n"), "@place") || len(items("@place mitm ")) > 0 {
		t.Error("@place is suggested in the wrong lines")
	}
	if got := Spans("@place mitm", Connections); len(got) != 2 || got[0].Kind != SpanKeyword || got[1].Kind != SpanValue {
		t.Error(got)
	}
}
