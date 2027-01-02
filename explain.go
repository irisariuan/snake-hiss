package hiss

import (
	"slices"
	"strings"
)

// Reason is what one rule said about a case, and why.
type Reason struct {
	Rule *Rule
	Fits Sure
	// Did: this rule was carried out. Not when another decided (By), or when
	// one that is stricter could still fit (Waits).
	Did   bool
	By    *Rule
	Waits bool
	Asked []Asked
}

// Asked is one condition of a rule and what it was held against.
type Asked struct {
	Text  string // as it is in the rule once its names are filled in
	Fits  Sure
	Found string // what the fact was; "": not known yet, or a site
	Known bool
}

// Explain decides and tells why: of each rule that could say something about
// the names of the case, what fitted and what did not. It asks every condition,
// also those a decision does not need, so it is for a person who looks, not for
// each connection.
func (s *Set) Explain(c *Case) (Decision, []Reason) {
	d := s.Decide(c)
	ask := &asking{Case: c}
	var out []Reason
	for _, i := range s.index.near(c.Names) {
		out = append(out, s.why(s.Rules[i], ask, &d))
	}
	return d, out
}

// Why tells it of one rule, also when no name comes near it.
func (s *Set) Why(r *Rule, c *Case) Reason {
	d := s.Decide(c)
	return s.why(r, &asking{Case: c}, &d)
}

func (s *Set) why(r *Rule, c *asking, d *Decision) Reason {
	x := Reason{Rule: r, Fits: No}
	if !s.starts(r, c.Case) {
		x.Asked = []Asked{{Text: "on " + r.Trigger, Found: s.trigger(c.Case), Known: true}}
		return x
	}
	x.Fits = s.fits(r, c)
	names := r.names(c.Case)
	if len(names) == 0 {
		names = []string{""}
	}
	s.asked(r.Target, c, names, false, &x.Asked)
	if x.Fits != YesSure {
		return x
	}
	switch {
	case d.Left != nil:
		x.Did, x.By = d.Left == r, d.Left
	case slices.Contains(d.All, r) && r.number == 0:
		x.Did, x.Waits = d.Sure(), !d.Sure()
	case d.One == r || slices.Contains(d.With, r):
		x.Did, x.Waits = d.Sure(), !d.Sure()
	default:
		x.By = d.One
	}
	if x.Did {
		x.By = nil
	}
	return x
}

func (s *Set) asked(n *Node, c *asking, names []string, neg bool, out *[]Asked) {
	switch n.Op {
	case OpAnd, OpOr:
		for _, k := range n.Kids {
			s.asked(k, c, names, neg, out)
		}
		return
	case OpNot:
		if k := n.Kids[0].Op; k == OpAnd || k == OpOr || k == OpNot {
			s.asked(n.Kids[0], c, names, !neg, out)
			return
		}
	}
	a := Asked{Text: n.String()}
	for _, name := range names {
		a.Fits = max(a.Fits, s.is(n, c, name, neg))
	}
	f := n
	if f.Op == OpNot {
		f = f.Kids[0]
	}
	if f.Op == OpCompare {
		f = f.Kids[0]
	}
	if f.Op == OpFact || f.Op == OpRef || f.Op == OpCall || f.Op == OpCalc {
		var v Value
		if v, a.Known = s.fact(f, c); a.Known {
			a.Found = v.String()
		}
	}
	*out = append(*out, a)
}

// String is the node as it would be written, with its names filled in.
func (n *Node) String() string {
	kids := func(sep string) string {
		var out []string
		for _, k := range n.Kids {
			s := k.String()
			if k.Op == OpAnd || k.Op == OpOr {
				s = "(" + s + ")"
			}
			out = append(out, s)
		}
		return strings.Join(out, sep)
	}
	switch n.Op {
	case OpAnd, OpOr:
		if n.any {
			return kids("|")
		}
		return kids(" " + string(n.Op) + " ")
	case OpNot:
		return "not " + kids("")
	case OpCompare:
		return kids(" " + n.Text + " ")
	case OpList:
		if n.any {
			return "(" + kids("|") + ")"
		}
		return "[" + kids(", ") + "]"
	case OpCalc:
		return n.written()
	case OpRef:
		return "$" + shown(n.Text)
	case OpText:
		return shown(quote(n.Text, n.Fills))
	case opLife:
		return n.Text + " " + kids("")
	case OpRegex:
		if n.Fold {
			return "/" + n.Text + "/i"
		}
		return "/" + n.Text + "/"
	case OpCall:
		if len(n.Args) == 0 {
			return shown(n.Text) + "()"
		}
		fallthrough
	case OpFact, OpStart:
		if len(n.Args) == 0 {
			return shown(n.Text)
		}
		var out []string
		for _, a := range n.Args {
			out = append(out, a.String())
		}
		return shown(n.Text) + "(" + strings.Join(out, ", ") + ")"
	}
	return n.Text
}

func (a Arg) String() string {
	if a.Name == "" || a.first {
		return a.Value.String()
	}
	return a.Name + ": " + a.Value.String()
}

func (d *Do) String() string {
	if len(d.Args) == 0 {
		return d.Name
	}
	var out []string
	for _, a := range d.Args {
		out = append(out, a.String())
	}
	return d.Name + "(" + strings.Join(out, ", ") + ")"
}

// quote writes a text so that it reads as the same one.
func quote(s string, fills bool) string {
	if !fills && !strings.ContainsAny(s, "'\n\r\t") && strings.ContainsAny(s, `"\$`) {
		return "'" + s + "'"
	}
	r := []string{`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`}
	if fills {
		r = append(r, "$$", `\$`)
	} else {
		r = append(r, "$", `\$`)
	}
	return `"` + strings.NewReplacer(r...).Replace(s) + `"`
}
