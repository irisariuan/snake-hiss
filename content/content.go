// Package content matches and edits the content of HTTP messages of
// intercepted connections against content rules: the address, the headers
// and the bodies, in each direction. Which rules apply to whom, and what is
// shown of the traffic, is up to those who use it.
//
// Bodies are matched as a stream. A stage keeps the end of what it has
// seen (the hold) until more arrives, so a match is found whole however the
// bytes were split. For a plain text that is what may be the start of a
// match; for a regular expression it is 4 KB: a longer match at a boundary
// can be missed.
//
// Rules that replace or block also keep the hold back from the receiver: of
// an answer that is a live stream, the newest bytes arrive with the next
// ones. What a block rule matched is never passed on; what came before it may
// have been.
package content

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/irisariuan/snake-hiss/match"
)

// The directions, places and actions of rules.
const (
	Upload   = "upload"   // what the device sends
	Download = "download" // what the site answers

	URL     = "url"     // the request's address
	Headers = "headers" // each header, as "name: value"
	Body    = "body"    // the body, if it is text

	Block   = "block"   // refuse the message
	Replace = "replace" // put Rule.Replace in place of every match
	Route   = "route"   // the caller routes the site's address
	// Route and any other action only count the matches here.
)

// ErrEmptyMatch is Rule.Compile's error for a pattern that matches nothing at
// all, everywhere.
var ErrEmptyMatch = errors.New("the pattern matches the empty text")

// ScanLimit is how much of a body is matched; the rest passes unchanged.
const ScanLimit = 1 << 20

const regexHold = 4096

// Rule is a content rule.
type Rule struct {
	Name  string
	Index int // position in its list, from 1
	// Sites it is for, see CoversPath. Empty: every site.
	Sites []string
	// Host, if set, says which sites it is for in place of Sites, and Path
	// is the path on them ("": every one), written as in an entry of Sites, and
	// with * and ** also in front of its end (see path.go).
	Host      func(name string) bool
	Path      string
	Direction string // Upload or Download
	Where     string // URL, Headers or Body
	// Pattern is plain text (matched without regard to case) or, with
	// Regex, a regular expression (RE2 syntax, as Go's regexp).
	Pattern string
	Regex   bool
	Action  string
	// Replace is what the action Replace puts in place of a match. With
	// Regex, $1 or ${name} stand for the pattern's groups.
	Replace string
	// Fake is what the action Fake answers.
	Fake *Answer
	// Methods and Statuses it is for; none: all.
	Methods  []string // in upper case
	Statuses []Range
	// What the request must have besides, all of it: parameters of its address,
	// headers, and headers of the answer.
	Params, Asked, Answered []Condition
	// Field, if set, is what Replace and Append change in place of a text, in
	// bodies that are JSON. Replace is then the value, as JSON. Append puts it
	// at the end of an array, or adds the field if there is none.
	Field *Field
	// Remove: the action Replace takes the Field out.
	Remove bool
	// Into, if set, is the path that the action Replace puts in place of Path
	// in the address, written as Path is: both end in "*", or neither. It has
	// the same stars in front of that, which keep their texts, or none. Site, if
	// set, is another site that gets the request in place of its own: a name in
	// small letters, or an address.
	Into   *string
	Site   string
	Header *HeaderEdit // of the action Header
	Slow   *Pace       // of the action Slow
	Run    *Run        // of the action Extension
	// Together, above 0: the rules with the same number that stand one after the other
	// look at the same text and change it at once, so none sees what another one put
	// there. Of two matches the one that begins first counts, then the longer one. They
	// have the action Replace, and only one of several could have Regex or a Field.
	Together int
	// Spare, if set, is how many bytes the rule may still write in place of
	// texts it found; those after that stay as they are, and it is below 0.
	Spare *atomic.Int64

	// Make, if set, gives the rule for a request that has all of the above, or
	// nil if it is not for that one. It is asked at each place and changes
	// nothing: that is up to Did.
	Make func(q Request) *Rule
	// Some, with Make: it may be for some of the requests only. Late: it asks
	// for a header of the answer.
	Some, Late bool
	// Did, if set, is to be called by whoever is told of a hit.
	Did func()
	// Then, if set, is to be called once the rule did something, for what was waiting for
	// that (see Succeeded): it gives the rules that are done now, which only count. Ready,
	// if set, says whether the one that this rule waits for did: asked at the moment when
	// it is its turn, as both change the same text. Those with the same number in Together
	// have the same.
	Then  func() []*Rule
	Ready func() bool

	re    *regexp.Regexp
	parts []string       // of Path, if it has a * in front of its end
	path  *regexp.Regexp // the same, to find what the stars stand for
	hold  int
	// plain is the pattern in lower case when it is plain ASCII text: a
	// stream is then searched without the regular expression engine.
	plain []byte
}

// Regexp returns a rule's pattern as a regular expression.
func Regexp(pattern string, regex bool) (*regexp.Regexp, error) {
	if regex {
		return match.CompileRegexp("", pattern)
	}
	return regexp.Compile("(?i)" + regexp.QuoteMeta(pattern))
}

// Compile returns the rule ready for use: the functions of this package
// take no other. A pattern that matches the empty text is an error.
func (r Rule) Compile() (*Rule, error) {
	var err error
	if innerStar(r.Path) {
		r.parts = StarParts(strings.TrimRight(r.Path, "*"))
	}
	if r.path, err = pathRegexp(r.Path); err != nil {
		return nil, err
	}
	if r.Pattern == "" && (r.Where == Whole || r.Field != nil || r.Into != nil || r.Action == Append || r.Action == Header || r.Action == Extension) {
		return &r, nil // it looks for no text
	}
	re, err := Regexp(r.Pattern, r.Regex)
	if err != nil {
		return nil, err
	}
	if re.MatchString("") {
		return nil, ErrEmptyMatch
	}
	r.re, r.plain, r.hold = re, nil, regexHold
	if !r.Regex {
		r.hold = max(4*len(r.Pattern), 256)
		if isASCII(r.Pattern) {
			r.plain = lowerASCII(nil, []byte(r.Pattern))
		}
	}
	return &r, nil
}

// Covers reports whether the rule can apply to a site: to some request to
// it, whatever the path. Known before the connection is decrypted.
func (r *Rule) Covers(name string) bool {
	if r.Host != nil {
		return r.Host(name)
	}
	return Covers(r.Sites, name)
}

// CoversPath reports whether the rule applies to a request to a site with
// this path (as in the request, without the query).
func (r *Rule) CoversPath(name, path string) bool {
	if r.Host != nil {
		return r.Host(name) && r.under(path)
	}
	return CoversPath(r.Sites, name, path)
}

// Succeeded tells that a rule did something: hit is called for it, and for those that were
// waiting only for that. The functions of this package do so; for the action Extension it is
// up to who carries it out, when the extension has answered.
func Succeeded(r *Rule, hit func(*Rule)) {
	hit(r)
	if r.Then != nil {
		for _, f := range r.Then() {
			hit(f)
		}
	}
}

// Waits: what the rule waits for did nothing so far, so it changes nothing.
func (r *Rule) Waits() bool { return r.Ready != nil && !r.Ready() }

// telling is hit by Succeeded.
func telling(hit func(*Rule)) func(*Rule) {
	return func(r *Rule) { Succeeded(r, hit) }
}

// Label names the rule for the viewer.
func (r *Rule) Label() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Pattern
}

// all returns the matches in b, without empty ones: nothing is not a match.
func (r *Rule) all(b []byte) [][]int {
	return slices.DeleteFunc(r.re.FindAllSubmatchIndex(b, -1), func(loc []int) bool { return loc[0] == loc[1] })
}

// expand returns what replaces one match.
func (r *Rule) expand(dst, src []byte, loc []int) (out []byte) {
	if r.Spare != nil {
		most := len(r.Replace)
		if r.Regex { // each $1 is at most all that was found
			most += strings.Count(r.Replace, "$") * (loc[1] - loc[0])
		}
		if r.Spare.Load() < int64(most) {
			r.Spare.Store(-1)
			return append(dst, src[loc[0]:loc[1]]...)
		}
		from := len(dst)
		defer func() { r.Spare.Add(int64(from - len(out))) }()
	}
	if !r.Regex {
		return append(dst, r.Replace...)
	}
	return r.re.Expand(dst, []byte(r.Replace), src, loc)
}

// replaced is b with the matches at locs replaced.
func (r *Rule) replaced(b []byte, locs [][]int) string {
	var out []byte
	pos := 0
	for _, loc := range locs {
		out = append(out, b[pos:loc[0]]...)
		out = r.expand(out, b, loc)
		pos = loc[1]
	}
	return string(append(out, b[pos:]...))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// All in place of a host name stands for every site.
const All = "*"

// Covers reports whether a rule for these sites can apply to a site: to
// some request to it, whatever the path. Known before the connection is
// decrypted.
func Covers(sites []string, name string) bool { return covers(sites, name, nil) }

// CoversPath reports whether a rule for these sites applies to a request to
// a site with this path (as in the request, without the query). An entry is
// "example.com" with its subdomains, or "*", or "!name" to leave one out,
// each optionally with a path: "example.com/shop" is that path and
// everything below it, "example.com/shop*" every path starting so, "*/api"
// the path on every site, "!example.com/shop/private" leaves that part out.
func CoversPath(sites []string, name, path string) bool { return covers(sites, name, &path) }

func covers(sites []string, name string, path *string) bool {
	under := func(d string) bool { return d == All || name == d || strings.HasSuffix(name, "."+d) }
	in, only := false, true
	for _, s := range sites {
		not, host, pat := SplitSite(s)
		if not {
			// An exclusion with a path leaves the rest of the site in.
			if under(host) && (pat == "" || path != nil && pathUnder(pat, *path)) {
				return false
			}
			continue
		}
		only = false
		if under(host) && (pat == "" || path == nil || pathUnder(pat, *path)) {
			in = true
		}
	}
	return in || only // only exclusions, or nothing: everything but those
}

// SplitSite splits an entry of Rule.Sites: "example.com",
// "example.com/shop", "!example.com/shop/private", "*/api", "*".
func SplitSite(s string) (not bool, host, path string) {
	s, not = strings.CutPrefix(s, "!")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return not, s[:i], s[i:]
	}
	return not, s, ""
}

// pathUnder: a path pattern covers the path itself and everything below
// it ("/shop" covers "/shop" and "/shop/cart", not "/shopping"); ending
// in "*" it covers every path that starts with it ("/shop*").
func pathUnder(pat, path string) bool {
	if p, ok := strings.CutSuffix(pat, "*"); ok {
		return strings.HasPrefix(path, p)
	}
	return path == pat || strings.HasPrefix(path, pat+"/")
}

// Pick returns the rules for a request, direction and place, in order. Those
// of FakeFor are not among them.
func Pick(rules []*Rule, q Request, direction, where string) []*Rule {
	var out []*Rule
	q.Asked = &Done{}
	for _, r := range rules {
		if r.Direction == direction && r.Where == where && r.Action != Fake {
			if r = r.of(q); r != nil {
				out = append(out, r)
			}
		}
	}
	return out
}

// EditURL applies the picked rules to a request's address. It may change
// the path and query of u. hit is called once per match. led is the rule that
// leads the request to another site (Rule.Site), if one does.
func EditURL(rules []*Rule, u *url.URL, host string, hit func(*Rule)) (led *Rule, blocked bool) {
	moved := false
	hit = telling(hit)
	for len(rules) > 0 {
		r, n := rules[0], group(rules)
		at := rules[:n]
		if rules = rules[n:]; r.Waits() {
			continue
		}
		if r.Into != nil { // the first one that fits counts
			if !moved && r.rewrite(u, host) {
				moved = true
				if hit(r); r.leaves(host) {
					led, host = r, hostText(r.Site)
				}
			}
			continue
		}
		full := []byte(begins(u) + host + u.RequestURI())
		put := func(to string) bool {
			// The request stays with this site: only the path and
			// query of the result are used.
			n, err := url.Parse(to)
			if err != nil || !strings.HasPrefix(n.Path, "/") {
				return false
			}
			u.Path, u.RawPath, u.RawQuery = n.Path, n.RawPath, n.RawQuery
			return true
		}
		if r.Together > 0 {
			to, hits := togetherURL(at, full, len(begins(u))+len(host))
			if len(hits) > 0 && put(to) {
				for _, r := range hits {
					hit(r)
				}
			}
			continue
		}
		locs := r.all(full)
		if len(locs) == 0 {
			continue
		}
		for range locs {
			hit(r)
		}
		switch r.Action {
		case Block:
			return led, true
		case Replace:
			put(r.replaced(full, locs))
		}
	}
	return led, false
}

// togetherURL is together for an address, of which the first bytes are the site: that one
// stays, so a match that changes it is none.
func togetherURL(rules []*Rule, full []byte, site int) (string, []*Rule) {
	with := func(from, to int, put []byte) string { return string(full[:from]) + string(put) + string(full[to:]) }
	stays := func(from, to int, put []byte) bool {
		return from >= site || strings.HasPrefix(with(from, to, put), string(full[:site]))
	}
	to, hits := together(rules, full, stays)
	good := func(to string) bool {
		n, err := url.Parse(to)
		return err == nil && strings.HasPrefix(n.Path, "/") && strings.HasPrefix(to[min(site, len(to)):], "/")
	}
	if good(to) || len(hits)*len(full) > maxURLs {
		return to, hits
	}
	// Something that was put there is no address, beside what was put before it: only that
	// is left out.
	var made []byte
	pos := 0
	return together(rules, full, func(from, to int, put []byte) bool {
		now := append(append(slices.Clone(made), full[pos:from]...), put...)
		if all := string(now) + string(full[to:]); !strings.HasPrefix(all, string(full[:site])) || !good(all) {
			return false
		}
		made, pos = now, to
		return true
	})
}

// maxURLs is how many bytes are read to find out which change makes no address.
const maxURLs = 1 << 24

// EditHeaders applies the picked rules to h in place and reports a block.
// hit is called once per match.
func EditHeaders(rules []*Rule, h http.Header, hit func(*Rule)) (blocked bool) {
	hit = telling(hit)
	for len(rules) > 0 {
		r, n := rules[0], group(rules)
		at := rules[:n]
		if rules = rules[n:]; r.Waits() {
			continue
		}
		if r.Action == Header {
			if r.Header.apply(h) {
				hit(r)
			}
			continue
		}
		for k, vs := range h {
			name := strings.ToLower(k)
			for i, v := range vs {
				line := []byte(name + ": " + v)
				// Only the value may change; a result that is no
				// longer this header's line is not applied.
				value := func(to string) (string, bool) {
					nv, ok := strings.CutPrefix(to, name+": ")
					return nv, ok && !strings.ContainsAny(nv, "\r\n\x00")
				}
				if r.Together > 0 {
					to, hits := together(at, line, func(from, to int, put []byte) bool {
						if from >= len(name)+2 {
							return !bytes.ContainsAny(put, "\r\n\x00")
						}
						_, ok := value(string(line[:from]) + string(put) + string(line[to:]))
						return ok
					})
					if nv, ok := value(to); ok && len(hits) > 0 {
						h[k][i] = nv
						for _, r := range hits {
							hit(r)
						}
					}
					continue
				}
				locs := r.all(line)
				if len(locs) == 0 {
					continue
				}
				for range locs {
					hit(r)
				}
				switch r.Action {
				case Block:
					return true
				case Replace:
					if nv, ok := value(r.replaced(line, locs)); ok {
						h[k][i] = nv
					}
				}
			}
		}
	}
	return false
}

// HeaderLines is the headers as the viewer shows them.
func HeaderLines(h http.Header) []string {
	var out []string
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, strings.ToLower(k)+": "+v)
		}
	}
	sort.Strings(out)
	return out
}
