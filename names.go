package hiss

import (
	"slices"
	"strings"
)

// RenameExtensions gives the rules of a policy the names that to has for the
// extensions they ask, such as those that a router's have on a device. Nothing
// else of the text changes. Where a name cannot be told from the text, as that of a
// parameter or a const made of others, it is the one that to has for "": let no extension have that.
func RenameExtensions(src string, to func(name string) string) string {
	if !strings.Contains(src, "extension") {
		return src
	}
	names := map[string]bool{} // that are asked for afterwards
	other := false
	for _, name := range asksExtensions(src) {
		now := to(name)
		names[now] = true
		other = other || now != name
	}
	if !other {
		return src
	}
	names[to("")] = true
	out := renameExtensions(src, to)
	if slices.ContainsFunc(asksExtensions(out), func(name string) bool { return !names[name] }) { // in a text with mistakes
		return renameExtensions(src, func(string) string { return to("") })
	}
	return out
}

func asksExtensions(src string) (names []string) {
	places := []*Place{Connections}
	if Whole(src) {
		places = append(places, Interception)
	}
	for _, place := range places {
		set, _ := compile(src, place, nil, nil) // also of a text for elsewhere: it can be corrected
		for _, u := range set.Uses {
			names = append(names, u.Extension)
		}
		set.Walk(func(n *Node) {
			if n.Op == OpFact && n.Text == "extension" {
				names = append(names, n.Args[0].Value.Value().Text)
			}
		})
	}
	return names
}

func renameExtensions(src string, to func(name string) string) string {
	toks, _ := lex(src)
	type name struct {
		text  string
		block int // that it is local to
	}
	consts, in := map[name]string{}, blocksOf(toks)
	for i := 0; i+4 < len(toks); i++ {
		if t := toks[i : i+5]; t[0].kind == tWord && t[0].text == "const" && t[2].text == "=" && t[3].kind == tString && !t[3].fills && (t[4].kind == tNewline || t[4].text == "}") {
			as := name{text: t[1].text}
			if i > 0 && toks[i-1].text == "local" {
				as.block = in[i]
			}
			if _, had := consts[as]; !had {
				consts[as] = t[3].text
			}
		}
	}
	var b strings.Builder
	at := 0
	var params []string // of the fn that the line is
	for i, t := range toks {
		if i == 0 || toks[i-1].kind == tNewline || toks[i-1].text == "{" || t.text == "fn" && (toks[i-1].text == "global" || toks[i-1].text == "local") {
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
		if t.kind == tWord && t.text == "from" && i+2 < len(toks) && toks[i+1].text == "extension" && toks[i+2].kind == tString && !toks[i+2].fills {
			if name := toks[i+2]; to(name.text) != name.text {
				b.WriteString(src[at:name.pos] + quote(to(name.text), false))
				at = name.end
			}
			continue
		}
		if t.kind != tWord || t.text != "extension" || i+1 == len(toks) || toks[i+1].text != "(" || toks[i+1].kind != tPunct {
			continue
		}
		arg := nameArg(toks[i+2:])
		if len(arg) == 0 {
			continue
		}
		asked, known := arg[0].text, len(arg) == 1 && arg[0].kind == tString && !arg[0].fills
		if ref := strings.Trim(asked, "${}"); len(arg) == 1 && arg[0].kind == tWord && asked[0] == '$' && !slices.Contains(params, ref) {
			if asked, known = consts[name{ref, in[i]}]; !known {
				asked, known = consts[name{text: ref}]
			}
		}
		if !known {
			asked = ""
		}
		if now := to(asked); now != asked || !known {
			b.WriteString(src[at:arg[0].pos])
			b.WriteString(quote(now, false))
			at = arg[len(arg)-1].end
		}
	}
	return b.String() + src[at:]
}

// nameArg are the tokens of the argument name, behind the ( of a call.
func nameArg(toks []token) (arg []token) {
	label, deep := "", 0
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
		if label == "name" || label == "" { // on_fail always has its label

			return arg
		}
		if deep < 0 {
			return nil
		}
		arg, label = nil, ""
	}
	return nil
}
