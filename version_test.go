package hiss

import "testing"

// A text in 2.2 has all that 2.1 has, and only such a text, or one without its first
// line, has what 2.2 brought.
func TestVersion22(t *testing.T) {
	const body = "x.example and network(\"A\"|\"B\") -> drop"
	one, two := must(t, "@rules 2.1\n"+body, Connections), must(t, "@rules 2.2\n"+body, Connections)
	if a, b := ruleText(one.Rules[0]), ruleText(two.Rules[0]); a != b {
		t.Errorf("%s, in 2.2 %s", a, b)
	}
	if !Whole("@rules 2.2\n" + body) {
		t.Error("a text in 2.2 has the rules of both places")
	}
	for head, want := range map[string]bool{"": false, "@rules 2\n": true, "@rules 2.1\n": true, "\ufeff@rules 2.1 \n": true, "@rules 2.2\n": false, "\ufeff@rules 2.2\n": false} {
		if got := before22(head + body); got != want {
			t.Errorf("%q: %v", head, got)
		}
		if err := newer22(before22(head+body), token{}); (err != nil) != want || err != nil && err.Error() != "this came with version 2.2: write @rules 2.2 as the first line" {
			t.Errorf("%q: %v", head, err)
		}
	}
}
