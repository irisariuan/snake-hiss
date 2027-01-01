package hiss

import (
	"slices"
	"strings"
)

// weekday is the day on the calendar, so "weekday == fri and time in 22:00..07:00" means
// Friday from 00:00 to 07:00 and from 22:00 on, which hardly anybody wants. Version 2.1
// has night_of for the night that begins on that day, and refuses the other one.

// nightly are the conditions of a rule that say something of days and nights.
type nightly struct {
	weekday, night *Node
	past           *Value // a time that goes past midnight
	noon           *Node  // a time that noon is in
}

const noon = 12 * 60

// twice is something that is hard to read, if the rule can hold at both times.
type twice struct {
	times [2]float64
	in    *Node // where both stand
	no    bool  // it is in a not
	err   error
}

// nights refuses a rule of which it cannot be seen which day it means.
func (c *checker) nights(n *Node) error {
	var found []twice
	nights(n, false, &found)
	for _, x := range found {
		if !slices.ContainsFunc(x.times[:], func(at float64) bool { // another time there can rule it out
			in := atTime(x.in, at)
			if x.no {
				in = not(in)
			}
			return in == No || atTime(n, at) == No
		}) {
			return x.err
		}
	}
	return nil
}

// nights finds what holds at the same time and may not go together. no: n is in a not.
func nights(n *Node, no bool, found *[]twice) (x nightly) {
	switch n.Op {
	case OpNot:
		return nights(n.Kids[0], !no, found)
	case OpAnd, OpOr:
		for _, k := range n.Kids {
			y := nights(k, no, found)
			if (n.Op == OpAnd) != no && len(*found) < 100 { // both hold
				if past := first(x.past, y.past); past != nil && (x.past != nil && y.weekday != nil || y.past != nil && x.weekday != nil) {
					from, to := Value{Kind: Time, Num: past.Num}, Value{Kind: Time, Num: past.To}
					*found = append(*found, twice{[2]float64{24*60 - 1, 0}, n, no, errAt(first(x.weekday, y.weekday).tok, "weekday is the day on the calendar, and %s goes past midnight. For the night that begins on that day write night_of in place of weekday. For the day on the calendar write (time >= %s or time <= %s)", from.String()+".."+to.String(), from.String(), to.String())})
				}
				if x.noon != nil && y.night != nil || y.noon != nil && x.night != nil {
					*found = append(*found, twice{[2]float64{noon - 1, noon}, n, no, errAt(first(x.night, y.night).tok, "a night goes from noon to noon, and noon is in this time, so it is in two nights. For the day on the calendar write weekday in place of night_of")})
				}
			}
			x = nightly{first(x.weekday, y.weekday), first(x.night, y.night), first(x.past, y.past), first(x.noon, y.noon)}
		}
	case OpCompare:
		if n.Kids[0].Op != OpFact {
			return x
		}
		switch n.Kids[0].Text {
		case "weekday":
			x.weekday = n
		case "night_of":
			x.night = n
		case "time":
			list := n.m.value.List
			if list == nil {
				list = []Value{n.m.value}
			}
			wide := strings.ContainsAny(n.Text, "<>")
			for i, v := range list {
				wide = wide || v.Range
				if v.Range && v.Num > v.To && !no && x.past == nil {
					x.past = &list[i]
				}
			}
			_, v, ok := valuesOf(n)
			if no {
				v = v.others()
			}
			for _, s := range v.spans {
				if ok && wide && s[0] <= noon-1 && s[1] >= noon {
					x.noon = n
				}
			}
		}
	}
	return x
}

func first[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

// atTime: whether n holds at this time, as far as only the time says it.
func atTime(n *Node, at float64) Sure {
	switch n.Op {
	case OpNot:
		return not(atTime(n.Kids[0], at))
	case OpAnd, OpOr:
		end := No
		if n.Op == OpOr {
			end = YesSure
		}
		out := not(end)
		for _, k := range n.Kids {
			switch is := atTime(k, at); is {
			case end:
				return end
			case Maybe:
				out = Maybe
			}
		}
		return out
	case OpCompare:
		if n.Kids[0].Op == OpFact && n.Kids[0].Text == "time" {
			if compare(Value{Kind: Time, Num: at}, n.Text, n.m.value) {
				return YesSure
			}
			return No
		}
	}
	return Maybe
}
