package content

import (
	"bytes"
	"errors"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/irisariuan/snake-hiss/protobuf"
)

// ErrBlocked ends a message a block rule matched.
var ErrBlocked = errors.New("blocked by a content rule")

// maxWindow bounds how long a stage waits for a match to end.
const maxWindow = 64 << 10

// stage applies one rule to a stream, or several that look at the same text
// (Rule.Together). Write feeds it; what it lets through goes to out.
type stage struct {
	rules []*Rule
	out   func([]byte) error
	hit   func(*Rule) // called once per match
	buf   []byte
	low   []byte // buf in ASCII lower case, for a plain pattern
	seen  int    // bytes taken so far
	done  bool
	block bool
	led   bool // one that others wait for did something
}

// write takes more of the stream. eof: nothing follows.
func (s *stage) write(p []byte, eof bool) error {
	if s.block {
		return ErrBlocked
	}
	if s.done {
		if len(p) == 0 {
			return nil
		}
		return s.out(p)
	}
	s.seen += len(p)
	if s.rules[0].Waits() { // it begins behind what it waits for
		s.done = s.seen >= ScanLimit
		if len(p) == 0 {
			return nil
		}
		return s.out(p)
	}
	s.buf = append(s.buf, p...)
	over := s.seen >= ScanLimit
	regex := false
	s.low = s.low[:0]
	for _, r := range s.rules {
		if regex = regex || r.Regex; r.plain != nil && len(s.low) == 0 {
			s.low = lowerASCII(s.low, s.buf)
		}
	}
	limit := len(s.buf)
	if !eof && !over {
		for _, r := range s.rules {
			limit = min(limit, len(s.buf)-r.held(s.buf, s.low))
		}
	}
	if limit <= 0 {
		return nil
	}
	pos := 0
	var outb []byte
	final := eof || over || !regex // a match of a plain text cannot become longer
	f := finder{rules: s.rules, b: s.buf, low: s.low}
	for pos < limit {
		r, loc := f.next(pos)
		if r == nil || loc[0] >= limit {
			break
		}
		if !final && loc[1] > limit && len(s.buf)-loc[0] < maxWindow {
			// The match reaches into the held end: more data may make
			// it longer ("id-12" before "345" arrives). Wait for it.
			limit = loc[0]
			break
		}
		if r.Then != nil && !s.led { // what stands before it is not for those that wait
			s.led = true
			if outb = append(outb, s.buf[pos:loc[0]]...); len(outb) > 0 {
				if err := s.out(outb); err != nil {
					return err
				}
			}
			outb, pos = nil, loc[0]
		}
		s.hit(r)
		switch r.Action {
		case Block:
			s.block = true
			s.buf = nil
			return ErrBlocked
		case Replace:
			outb = append(outb, s.buf[pos:loc[0]]...)
			outb = r.expand(outb, s.buf, loc)
		default:
			outb = append(outb, s.buf[pos:loc[1]]...)
		}
		pos = loc[1]
	}
	if pos < limit {
		outb = append(outb, s.buf[pos:limit]...)
		pos = limit
	}
	s.buf = append(s.buf[:0], s.buf[pos:]...)
	if over || eof {
		s.done = true
		outb = append(outb, s.buf...)
		s.buf = nil
	}
	if len(outb) == 0 {
		return nil
	}
	return s.out(outb)
}

// finder looks for the texts of several rules in b: none sees what another one makes of
// it. low is b in lower case, for those with a plain pattern.
type finder struct {
	rules  []*Rule
	b, low []byte
	found  [][]int // of each rule, the next match that is known; nil: look
	live   []int   // those of which there can be more
}

// skip goes on for one of the rules from a place behind the match that next gave.
func (f *finder) skip(r *Rule, from int) { f.look(slices.Index(f.rules, r), from) }

// look finds the next match of the rule i.
func (f *finder) look(i, pos int) {
	at := f.rules[i].find(f.b, f.low, pos)
	for k := range at {
		if at[k] >= 0 {
			at[k] += pos
		}
	}
	f.found[i] = at
}

// next is the match at or after pos that begins first, and of those the longest one. Its
// places are those in b. nil: there is none.
func (f *finder) next(pos int) (r *Rule, loc []int) {
	if f.found == nil {
		f.found = make([][]int, len(f.rules))
		for i := range f.rules {
			f.look(i, pos)
			f.live = append(f.live, i)
		}
	}
	live := f.live[:0]
	for _, i := range f.live {
		if at := f.found[i]; at != nil && at[0] < pos {
			f.look(i, pos)
		}
		x, at := f.rules[i], f.found[i]
		if at == nil {
			continue
		}
		live = append(live, i)
		if loc == nil || at[0] < loc[0] || at[0] == loc[0] && at[1] > loc[1] {
			r, loc = x, at
		}
	}
	f.live = live
	return r, loc
}

// together is b with the matches of several rules replaced at once, and the rule of each.
// A match that ok refuses is none, so it does not keep another one from being made. It is
// told where the match is and what is put there.
func together(rules []*Rule, b []byte, ok func(from, to int, put []byte) bool) (out string, hits []*Rule) {
	f := finder{rules: rules, b: b, low: lowerASCII(nil, b)}
	var to []byte
	pos := 0
	if r := rules[0]; r.Regex { // it is alone, and looks at all of it, as for ^
		for _, loc := range r.all(b) {
			if put := r.expand(nil, b, loc); ok(loc[0], loc[1], put) {
				hits = append(hits, r)
				to = append(append(to, b[pos:loc[0]]...), put...)
				pos = loc[1]
			}
		}
		return string(append(to, b[pos:]...)), hits
	}
	for pos < len(b) {
		r, loc := f.next(pos)
		if r == nil {
			break
		}
		put := r.expand(nil, b, loc)
		if !ok(loc[0], loc[1], put) {
			f.skip(r, loc[0]+1)
			continue
		}
		hits = append(hits, r)
		to = append(append(to, b[pos:loc[0]]...), put...)
		pos = loc[1]
	}
	return string(append(to, b[pos:]...)), hits
}

// group is how many of the first rules look at the same text.
func group(rules []*Rule) int {
	n := 1
	for n < len(rules) && rules[0].Together > 0 && rules[n].Together == rules[0].Together {
		n++
	}
	return n
}

// chain runs a stream through the stages of several rules, in order.
type chain struct {
	first func(p []byte, eof bool) error
	cut   bool // it ends before its end: nothing is put there
	frees []func()
}

// newChain builds the stages for rules; sink receives the result.
func newChain(rules []*Rule, hit func(*Rule), sink func([]byte) error) *chain {
	return chainOf(rules, protobuf.None, "", hit, sink)
}

// chainOf is newChain for a body that is Protobuf in this format, whose frames
// are compressed with encoding.
func chainOf(rules []*Rule, format protobuf.Format, encoding string, hit func(*Rule), sink func([]byte) error) *chain {
	// Built from the last stage to the first: each one's output is the
	// next one's input.
	c := &chain{}
	hit = telling(hit)
	var groups [][]*Rule
	for len(rules) > 0 {
		n := group(rules)
		groups, rules = append(groups, rules[:n]), rules[n:]
	}
	stages := make([]func(p []byte, eof bool) error, len(groups))
	next := sink
	for i := len(groups) - 1; i >= 0; i-- {
		st := &stage{rules: groups[i], hit: hit, out: next}
		stages[i] = st.write
		if r := groups[i][0]; r.Field != nil {
			d := &documents{r: r, hit: hit, cut: &c.cut, out: next, last: len(c.frees) == 0}
			if stages[i] = d.write; format != protobuf.None {
				m := &messages{documents: *d, format: format, unzip: protobuf.Unzipper{Encoding: encoding}}
				d, stages[i] = &m.documents, m.write
			}
			c.frees = append(c.frees, d.free)
		} else if r.Action == Append {
			stages[i] = behind(r, hit, &c.cut, next)
		} else if r.Action != Block && r.Action != Replace {
			// It only counts: nothing waits for it.
			on := next
			st.out = func([]byte) error { return nil }
			stages[i] = func(p []byte, eof bool) error {
				_ = st.write(p, eof)
				if len(p) == 0 {
					return nil
				}
				err := on(p)
				if err != nil {
					_ = st.write(nil, true) // nothing follows: count what it still holds
				}
				return err
			}
		}
		write := stages[i]
		next = func(p []byte) error { return write(p, false) }
	}
	c.first = func(p []byte, eof bool) error {
		if err := next(p); err != nil || !eof {
			return err
		}
		for _, write := range stages { // what each one held back goes to the next
			if err := write(nil, true); err != nil {
				return err
			}
		}
		return nil
	}
	return c
}

func (c *chain) write(p []byte) error { return c.first(p, false) }
func (c *chain) close() error         { return c.first(nil, true) }

// end closes a stream that did not come whole.
func (c *chain) end() error {
	c.cut = true
	return c.close()
}

// free gives back what the stages keep, when nothing more comes.
func (c *chain) free() {
	for _, f := range c.frees {
		f()
	}
	c.frees = nil
}

// held is how much of the end of b may be the start of a match. low is b in lower case.
func (r *Rule) held(b, low []byte) int {
	switch {
	case r.Regex:
		return r.hold
	case r.plain == nil:
		for i := max(0, len(b)-r.hold); i < len(b); i++ {
			if startsFold(b[i:], r.Pattern) {
				return len(b) - i
			}
		}
		return 0
	}
	n := min(len(r.plain)-1, len(low))
	for n > 0 && !bytes.HasSuffix(low, r.plain[:n]) {
		n--
	}
	return n
}

// startsFold reports whether b, which may end within a letter, is the start
// of pattern, without regard to case, but not all of it.
func startsFold(b []byte, pattern string) bool {
	for _, want := range pattern {
		if !utf8.FullRune(b) {
			return true
		}
		r, n := utf8.DecodeRune(b)
		if r != want {
			f := unicode.SimpleFold(want)
			for f != want && f != r {
				f = unicode.SimpleFold(f)
			}
			if f != r {
				return false
			}
		}
		b = b[n:]
	}
	return false
}

// find returns the next match in b at or after pos, relative to pos.
func (r *Rule) find(b, low []byte, pos int) []int {
	if r.plain == nil {
		if loc := r.re.FindSubmatchIndex(b[pos:]); loc == nil || loc[0] < loc[1] {
			return loc
		}
		// An empty match is nothing to act on: the first one that is not.
		for n := 2; ; n *= 2 {
			all := r.re.FindAllSubmatchIndex(b[pos:], n)
			for _, loc := range all[min(len(all), n/2):] {
				if loc[0] < loc[1] {
					return loc
				}
			}
			if len(all) < n {
				return nil
			}
		}
	}
	i := bytes.Index(low[pos:], r.plain)
	if i < 0 {
		return nil
	}
	return []int{i, i + len(r.plain)}
}

// lowerASCII appends src to dst with the letters A-Z in lower case.
func lowerASCII(dst, src []byte) []byte {
	dst = append(dst, src...)
	for i, c := range dst {
		if c >= 'A' && c <= 'Z' {
			dst[i] = c + 'a' - 'A'
		}
	}
	return dst
}
