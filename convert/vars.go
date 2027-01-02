package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// A variable has a value for each device, and version 1 has only one thing that is asked
// for a device: if:. So what a rule asks of a variable stands there as a site that there
// is not, and who carries the rules out asks Conditions instead of looking for
// connections to it:
//
//	chat.example and $work -> drop   ==>  if:=5ab3...var.invalid;then:drop:chat.example
//	                                      Conditions: =5ab3...var.invalid is $work
//
// What a rule sets is not in the lines: see ruleset.SettersOf.

// condEnd is behind the name that stands for a condition (.invalid: RFC 6761).
const condEnd = ".var.invalid"

// IsCondition reports whether an atom of an if: rule stands for a condition.
func IsCondition(atom string) bool { return strings.HasSuffix(atom, condEnd) }

// condition is the atom for it. It stays the same when other rules change.
func condition(n *hiss.Node) string {
	h := sha256.Sum256([]byte(hiss.NodeKey(n)))
	return "=" + hex.EncodeToString(h[:12]) + condEnd
}

// Conditions are what the rules ask of variables, by the atoms in the lines of ForRouter.
func Conditions(s *hiss.Set) map[string]*hiss.Node {
	out := map[string]*hiss.Node{}
	var find func(n *hiss.Node)
	find = func(n *hiss.Node) {
		if asksVar(n) {
			out[condition(n)] = n
			return
		}
		for _, k := range n.Kids {
			find(k)
		}
	}
	for _, r := range s.Rules {
		if r.Target != nil && (r.Does("drop") != nil || r.Does("route") != nil) {
			find(r.Target)
		}
	}
	return out
}

// asksVar: it is a question about a variable, not several with and, or, not.
func asksVar(n *hiss.Node) bool {
	return n.Op == hiss.OpRef || n.Op == hiss.OpCompare && len(n.Kids[0].Within()) > 0
}

// anyVar: some part of it is.
func anyVar(n *hiss.Node) bool {
	return n != nil && (asksVar(n) || slices.ContainsFunc(n.Kids, anyVar))
}

// sets takes the set(...) and cut(...) out of what a rule does.
func sets(r *hiss.Rule) (set []*hiss.Do, rest *hiss.Rule) {
	var other []*hiss.Do
	for _, do := range r.Do {
		if do.Name == "set" || do.Name == "cut" {
			set = append(set, do)
		} else {
			other = append(other, do)
		}
	}
	if len(set) == 0 {
		return nil, r
	}
	x := *r
	x.Do = other
	return set, &x
}

// canSet says why a router cannot set variables as a rule says. It does when a device looks
// a site up, or by the clock.
func canSet(r *hiss.Rule, set []*hiss.Do) error {
	for _, do := range r.Do {
		if do.After != nil {
			return fmt.Errorf("on a router then does not go with %s(...): write a line for each", set[0].Name)
		}
	}
	for _, do := range set {
		if to := do.Arg("to"); to != nil && (to.Op != hiss.OpFact || to.Asks()) {
			if err := canAsk(to); err != nil {
				return err
			}
			if asksLive(to) {
				return errLive(set)
			}
		}
	}
	if r.Target == nil {
		return nil
	}
	if asksLive(r.Target) {
		return errLive(set)
	}
	if r.Trigger != "time" && (has(r.Target, hiss.OpAddr, hiss.OpNet) || !namesSite(r.Target)) {
		if set[0].Name == "cut" {
			return errors.New("on a router cut(...) counts when a device looks a site up: name the site, as in a.example -> cut")
		}
		return errors.New("on a router a variable is set when a device looks a site up: name the site, as in a.example -> set($work, yes)")
	}
	return nil
}

func errLive(set []*hiss.Do) error {
	return fmt.Errorf("on a router a line with %s(...) cannot ask connected(...) or extension(...)", set[0].Name)
}

func asksLive(n *hiss.Node) bool {
	return n.Op == hiss.OpFact && (n.Text == "connected" || n.Text == "extension") || slices.ContainsFunc(n.Kids, asksLive)
}

// namesSite: it can only fit for a site that it names.
func namesSite(n *hiss.Node) bool {
	switch n.Op {
	case hiss.OpAnd:
		return slices.ContainsFunc(n.Kids, namesSite)
	case hiss.OpOr:
		return !slices.ContainsFunc(n.Kids, func(k *hiss.Node) bool { return !namesSite(k) })
	}
	return n.Op == hiss.OpSite
}

// asked are the atoms that stand for sites.
func asked(rt *match.Route) []*match.Expr {
	return slices.DeleteFunc(slices.Clone(rt.If.Positive()), func(p *match.Expr) bool { return IsCondition(p.Atom.Raw) })
}
