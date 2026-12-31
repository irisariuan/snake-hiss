package hiss

import (
	"slices"
	"strings"
)

// RenameExtensions gives the rules of a policy the names that to has for the
// extensions they ask, such as those that a router's have on a device. Nothing
// else of the text changes. Where a name cannot be told from the text, as that of a
// parameter, it is the one that to has for "": let no extension have that.
func RenameExtensions(src string, to func(name string) string) string {
	set, _ := Compile(src, Connections)
	other := false
	set.Walk(func(n *Node) {
		if n.Op == OpFact && n.Text == "extension" {
			name := n.Args[0].Value.Value().Text
			other = other || to(name) != name
		}
	})
	if !other {
		return src
	}
	toks, _ := lex(src)
	consts := map[string]string{}
	for i := 0; i+4 < len(toks); i++ {
		if t := toks[i : i+5]; t[0].kind == tWord && t[0].text == "const" && t[2].text == "=" && t[3].kind == tString && !t[3].fills && t[4].kind == tNewline {
			consts[t[1].text] = t[3].text
		}
	}
	var b strings.Builder
	at := 0
	var params []string // of the fn that the line is
	for i, t := range toks {
		if i == 0 || toks[i-1].kind == tNewline {
			params = nil
			if t.text == "fn" {
				for _, p := range toks[i:] {
					if p.kind == tNewline || p.text == ")" {
						break
					}
					name, _, _ := strings.Cut(p.text, ":")
					params = append(params, name)
				}
			}
		}
		if t.kind != tWord || t.text != "extension" || i+1 == len(toks) || toks[i+1].text != "(" || toks[i+1].kind != tPunct {
			continue
		}
		arg := nameArg(toks[i+2:])
		if len(arg) == 0 {
			continue
		}
		name, known := arg[0].text, len(arg) == 1 && arg[0].kind == tString && !arg[0].fills
		if ref := strings.Trim(name, "${}"); len(arg) == 1 && arg[0].kind == tWord && name[0] == '$' && !slices.Contains(params, ref) {
			name, known = consts[ref]
		}
		if !known {
			name = ""
		}
		if now := to(name); now != name || !known {
			b.WriteString(src[at:arg[0].pos])
			b.WriteString(quote(now, false))
			at = arg[len(arg)-1].end
		}
	}
	return b.String() + src[at:]
}

// nameArg are the tokens of the argument name, behind the ( of a call.
func nameArg(toks []token) (arg []token) {
	label, first, deep := "", true, 0
	for _, t := range toks {
		end := false
		switch {
		case t.kind == tEOF:
			return nil
		case t.kind == tNewline:
			continue
		case t.kind == tPunct && (t.text == "(" || t.text == "["):
			deep++
		case t.kind == tPunct && (t.text == ")" || t.text == "]"):
			deep--
			end = deep < 0
		case t.kind == tPunct && t.text == ",":
			end = deep == 0
		case t.kind == tWord && len(arg) == 0 && label == "":
			if name, rest, ok := strings.Cut(t.text, ":"); ok && nameRe.MatchString(name) {
				if label = name; rest == "" {
					continue
				}
				t.text, t.pos = rest, t.end-len(rest)
			}
		}
		if !end {
			arg = append(arg, t)
			continue
		}
		if label == "name" || label == "" && first {
			return arg
		}
		if deep < 0 {
			return nil
		}
		arg, label, first = nil, "", false
	}
	return nil
}
