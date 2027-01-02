package hiss

import (
	"slices"
	"strings"
	"testing"
)

func TestUpgrade22(t *testing.T) {
	for in, want := range map[string]string{
		"fn quiet() = -> drop\na.example -> quiet":                            "fn quiet() => drop\na.example -> quiet\n",
		"fn quiet() =\n  -> drop(reply: pretend)\na.example -> quiet":         "fn quiet() =>\n  drop(reply: pretend)\na.example -> quiet\n",
		"fn length(s: site) = **.$s\nlength(a.example) -> drop":               "fn my_length(s: site) = **.$s\nmy_length(a.example) -> drop\n",
		"fn my_length() = b.example\nfn length() = a.example\nlength -> drop": "fn my_length() = b.example\nfn my_length_2() = a.example\nmy_length_2 -> drop\n",
		"@place mitm {\nlocal fn x() = -> drop # = -> x\na.example/b -> x\n}": "@place mitm {\n  local fn x() => drop  # = -> x\n  a.example/b -> x\n}\n",
		"fn length() = a.example\nvar mode = length\nlength -> set($mode, x)": "fn my_length() = a.example\nvar mode = length\nmy_length -> set($mode, x)\n",
		"const a = a.example\n$a -> drop(reply: pretend)":                     "const a = a.example\n$a -> drop(reply: pretend)\n",
	} {
		u := Upgrade22("@rules 2.1\n" + in)
		if slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost }) || u.Text != "@rules 2.2\n"+want {
			t.Errorf("%s: %q %v", in, u.Text, u.Notes)
		}
		if again := Upgrade22(u.Text); again.Text != u.Text || len(again.Notes) > 0 {
			t.Errorf("%s changes again: %v", in, again)
		}
	}
	for _, in := range []string{"@rules 2\na.example", "a.example", "@rules 2.1\nfn length() = a.example\nfn x(a: text) = app($a)\nx(length) -> drop"} {
		if u := Upgrade22(in); !slices.ContainsFunc(u.Notes, func(n UpgradeNote) bool { return n.Lost }) {
			t.Errorf("%s: %v", in, u)
		}
	}
}

func TestUpgradeTellsOfCut(t *testing.T) {
	for src, want := range map[string]bool{"a.example -> drop": true, "if network('x') {\na.example -> drop(reply: pretend)\n}": true, "a.example": false, "@place mitm {\na.example -> drop\n}": false} {
		out := Upgrade22("@rules 2.1\n" + src)
		if told := slices.ContainsFunc(out.Notes, func(n UpgradeNote) bool { return strings.Contains(n.Text, "cut: false") && !n.Lost && n.Rule != "" }); told != want {
			t.Errorf("%s: %+v", src, out.Notes)
		}
	}
}

// cut is an action from 2.2 on: a fn of 2.1 with that name gets another one.
func TestUpgradeFnCut(t *testing.T) {
	up := Upgrade22("@rules 2.1\nfn cut() = -> drop(reply: pretend)\na.example -> cut()")
	if want := "@rules 2.2\nfn my_cut() => drop(reply: pretend)\na.example -> my_cut()"; strings.TrimSpace(up.Text) != want {
		t.Errorf("%q", up.Text)
	}
}

// A const or var of 2.1 keeps its name.
func TestUpgradeVarCut(t *testing.T) {
	for _, text := range []string{"var cut = false\na.example          -> set($cut, true)\nb.example and $cut -> drop", "const exclude = a.example\n$exclude -> route"} {
		if up := Upgrade22("@rules 2.1\n" + text); strings.TrimSpace(up.Text) != "@rules 2.2\n"+text || slices.ContainsFunc(up.Notes, func(n UpgradeNote) bool { return n.Lost }) {
			t.Errorf("%q, %v", up.Text, up.Notes)
		}
	}
}
