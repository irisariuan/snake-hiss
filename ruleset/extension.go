package ruleset

import (
	"strings"
	"time"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/match"
)

// Says is what an extension answered about a flow (package extension).
type Says struct {
	Yes   bool
	Block bool
	Word  string
	// Failed: it gave no answer.
	Failed bool
}

// Said holds what extensions said about one flow. Match does not wait for a
// script: it notes which extension it needs to know about, and whoever decides
// asks that one and calls again (Needs and Set, Asks and Tell), without Flow.Opening
// until nothing is missing: with it each call does what the rules say. An extension that nobody has asked
// counts as one that failed. A Said is for one goroutine.
type Said struct {
	by    map[string]Says // by match.ExtensionKey
	needs string
	told  map[string]Told // by hiss.Call.Key
	call  *hiss.Call
	full  bool
}

const (
	// MaxAsks is how many different questions extensions are asked about one
	// connection, or one request, and MaxAsking how long all of them take. The rest
	// count as not answered.
	MaxAsks   = 16
	MaxAsking = 250 * time.Millisecond
)

// Told is what a function of an extension answered.
type Told struct {
	Value hiss.Value
	// Failed: it gave no answer.
	Failed bool
	// Watches: the extension only watches, so rules that go by its answer count as if
	// they were not there.
	Watches bool
}

// Of is t as an answer to q: one of another type is none.
func (t Told) Of(q *hiss.Call) Told {
	switch {
	case t.Watches:
		return Told{Watches: true}
	case t.Failed || !q.Takes(t.Value):
		return Told{Failed: true}
	}
	return t
}

// Tell keeps what a function answered.
func (s *Said) Tell(q *hiss.Call, t Told) {
	if s.told == nil {
		s.told = map[string]Told{}
	}
	s.told[q.Key()] = t
	s.full = s.full || len(s.told) >= MaxAsks
}

// Full says that no function is asked any more, as the time for it is over: those
// without an answer have none. It is so after MaxAsks answers.
func (s *Said) Full() { s.full = true }

// Asks is the first question to a function of an extension that Match met since the
// last call and that has no answer here; nil: there was none.
func (s *Said) Asks() *hiss.Call {
	q := s.call
	s.call = nil
	return q
}

// answer is what was told of a question. asked: that is known, or nobody can be asked.
func (s *Said) answer(q *hiss.Call) (t Told, asked bool) {
	if s != nil && !q.Gone {
		t, asked = s.told[q.Key()]
	}
	if !asked {
		return Told{Failed: true}, q.Gone || s == nil || s.full
	}
	return t.Of(q), true
}

// Set keeps the answer of an extension.
func (s *Said) Set(name string, a Says) {
	if s.by == nil {
		s.by = map[string]Says{}
	}
	s.by[match.ExtensionKey(name)] = a
}

// Needs is the first extension that Match met since the last call and that has
// no answer here, "" if there was none.
func (s *Said) Needs() string {
	n := s.needs
	s.needs = ""
	return n
}

// of is what the extension said, Failed if that is not known.
func (s *Said) of(name string) Says {
	if s == nil {
		return Says{Failed: true}
	}
	a, ok := s.by[match.ExtensionKey(name)]
	if !ok {
		if s.needs == "" {
			s.needs = name
		}
		return Says{Failed: true}
	}
	return a
}

// get is what the extension said, if it was asked.
func (s *Said) get(name string) (a Says, ok bool) {
	if s != nil {
		a, ok = s.by[match.ExtensionKey(name)]
	}
	return a, ok
}

// note says that the answer of an extension is needed.
func (s *Said) note(name string) {
	if s != nil && s.needs == "" {
		s.needs = name
	}
}

// extensions is what the extension: rules say about f, None with Unsure if a
// yes of one of them that failed would take f.
func extensions(ds []*Rules, f Flow) (a Answer) {
	if f.NoSteps {
		return Answer{}
	}
	for _, d := range ds {
		for i := range d.set.Extensions {
			p := &d.set.Extensions[i]
			x := f.Extensions.of(p.Value)
			switch {
			case !f.PastDrops && (x.Block || x.Failed && p.OnFailBlock):
				return Answer{What: Drop, Rule: d.prefix + p.Raw}
			case x.Failed:
				if a.Unsure == "" {
					a.Unsure = d.prefix + p.Raw
				}
			case a.What == None && (p.Is == "" && x.Yes || p.Is != "" && strings.EqualFold(x.Word, p.Is)):
				a.What, a.Rule = Route, d.prefix+p.Raw
			}
		}
	}
	return a
}

// Extensions are the names of the extensions that the rules ask, or whose triggers
// they wait for.
func (d *Rules) Extensions() []string {
	if d.hiss != nil {
		return d.hiss.extensions
	}
	var out []string
	for _, p := range d.set.Extensions {
		out = append(out, p.Value)
	}
	return out
}
