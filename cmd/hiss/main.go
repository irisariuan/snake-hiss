// Command hiss checks, formats and tries rules in Hiss, and is its language
// server for editors.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	hiss "github.com/irisariuan/snake-hiss"
	"github.com/irisariuan/snake-hiss/convert"
	_ "github.com/irisariuan/snake-hiss/interception" // what a MITM rule can be
	"github.com/irisariuan/snake-hiss/lsp"
)

const usage = `hiss check FILE...            tells what is wrong, and what is good to know;
                              exit code 1 if anything is wrong
hiss format [-w] FILE...      prints the usual form; -w writes it to the file
hiss try FILE SITE [KEY=VALUE...]
                              what the rules do with a site, and why
hiss convert [-mitm] [-session 10m] FILE
                              writes rules of version 1 in Hiss, and tells what
                              changed; exit code 1 if a rule has no form there.
                              -session is how long a session lasts in the settings
hiss upgrade FILE [MITM FILE] writes rules of version 2 in version 2.1, and those of 2.1 in 2.2, so that they
                              mean the same, and tells what changed; exit code 1
                              if something has no form there. A policy and its MITM
                              tab become one text
hiss lsp                      language server on standard input and output

FILE is - for standard input. NAME.mitm.hiss has rules of the MITM tab, any
other file those of a policy; -mitm says so for all. That is for version 2:
from @rules 2.1 on the text says itself where its rules go, with @place.

try takes what is known as KEY=VALUE: port=443 time=22:30 path=/news on=lookup
address=192.0.2.1 $guests=true network(Home)=true. What is left out counts as
not known yet.
`

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout)
	if errors.Is(err, errWrong) || errors.Is(err, lsp.ErrExit) {
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hiss:", err)
		os.Exit(2)
	}
}

// notes is where convert tells what changed.
var notes io.Writer = os.Stderr

var errWrong = errors.New("mistakes were found")

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, usage)
		return nil
	}
	set := flag.NewFlagSet("hiss "+args[0], flag.ContinueOnError)
	mitm := set.Bool("mitm", false, "the rules are for the MITM tab")
	write := set.Bool("w", false, "write the file")
	session := set.Duration("session", 0, "how long a session lasts")
	if err := set.Parse(args[1:]); err != nil {
		return err
	}
	files := set.Args()
	place := func(name, src string) *hiss.Place {
		if *mitm {
			return hiss.Interception
		}
		return lsp.PlaceOf(name, src)
	}
	load := func(name string) (string, error) {
		if name == "-" {
			b, err := io.ReadAll(in)
			return string(b), err
		}
		b, err := os.ReadFile(name)
		return string(b), err
	}
	switch args[0] {
	case "lsp":
		return lsp.Serve(in, out)
	case "check", "format":
		if len(files) == 0 {
			return errors.New("name a file, or - for standard input")
		}
		wrong := false
		for _, name := range files {
			src, err := load(name)
			if err != nil {
				return err
			}
			errs := hiss.Check(src, place(name, src))
			at := where(src)
			for _, e := range errs {
				fmt.Fprintf(out, "%s:%s: %v\n", name, at(e), e)
			}
			wrong = wrong || len(errs) > 0
			if args[0] == "check" {
				for _, n := range hiss.Notes(src, place(name, src)) {
					fmt.Fprintf(out, "%s:%s: note: %s\n", name, at(&hiss.Error{Pos: n.Pos, End: n.End}), n.Text)
				}
			}
			if args[0] == "check" || len(errs) > 0 {
				continue
			}
			to := hiss.Format(src)
			if !*write || name == "-" {
				fmt.Fprint(out, to)
			} else if to != src {
				info, err := os.Stat(name)
				if err != nil {
					return err
				}
				if err := os.WriteFile(name, []byte(to), info.Mode().Perm()); err != nil {
					return err
				}
			}
		}
		if wrong {
			return errWrong
		}
		return nil
	case "convert":
		if len(files) != 1 {
			return errors.New("convert takes one file, or - for standard input")
		}
		src, err := load(files[0])
		if err != nil {
			return err
		}
		do := convert.Policy
		if place(files[0], src) == hiss.Interception {
			do = convert.Interception
		}
		r := do(strings.Split(strings.TrimSuffix(src, "\n"), "\n"), convert.Options{Session: *session})
		fmt.Fprint(out, r.Text)
		for _, n := range r.Notes {
			fmt.Fprintf(notes, "%s:%d: %s\n", files[0], n.Line, n.Text)
		}
		if slices.ContainsFunc(r.Notes, func(n convert.Note) bool { return n.Lost }) {
			return errWrong
		}
		return nil
	case "upgrade":
		if len(files) != 1 && len(files) != 2 {
			return errors.New("upgrade takes the file of a policy, that of its MITM tab, or both")
		}
		var text [2]string
		for i, name := range files {
			src, err := load(name)
			if err != nil {
				return err
			}
			if i == 0 && len(files) == 1 && place(name, src) == hiss.Interception {
				i = 1
			}
			text[i] = src
		}
		u := hiss.Upgraded{}
		if len(files) == 1 && hiss.Whole(text[0]+text[1]) {
			u = hiss.Upgrade22(text[0] + text[1])
		} else {
			u = hiss.Upgrade(text[0], text[1])
		}
		fmt.Fprint(out, u.Text)
		for _, n := range u.Notes {
			fmt.Fprintf(notes, "%s\n  %s\n", n.Rule, n.Text)
		}
		if slices.ContainsFunc(u.Notes, func(n hiss.UpgradeNote) bool { return n.Lost }) {
			return errWrong
		}
		return nil
	case "try":
		if len(files) < 2 {
			return errors.New("try takes a file and a site")
		}
		src, err := load(files[0])
		if err != nil {
			return err
		}
		return try(src, place(files[0], src), files[1], files[2:], out)
	}
	return fmt.Errorf("%q is not known\n\n%s", args[0], usage)
}

// where gives the line and column of mistakes, which mostly come in order.
func where(src string) func(error) string {
	last, line, begin := 0, 1, 0
	return func(err error) string {
		at := 0
		if e := (*hiss.Error)(nil); errors.As(err, &e) {
			at = min(e.Pos, len(src))
		}
		if at < last {
			last, line, begin = 0, 1, 0
		}
		if n := strings.Count(src[last:at], "\n"); n > 0 {
			line += n
			begin = strings.LastIndexByte(src[:at], '\n') + 1
		}
		last = at
		return fmt.Sprintf("%d:%d", line, len([]rune(src[begin:at]))+1)
	}
}

func try(src string, place *hiss.Place, site string, known []string, out io.Writer) error {
	s, errs := hiss.Compile(src, place)
	at := where(src)
	for _, e := range errs {
		fmt.Fprintf(out, "%s: %v\n", at(e), e)
	}
	if len(errs) > 0 {
		return errWrong
	}
	c := &hiss.Case{}
	if a, err := netip.ParseAddr(site); err == nil {
		c.Addr = a
	} else {
		c.Names = []string{strings.ToLower(strings.TrimSuffix(site, "."))}
	}
	facts, vars := map[string]string{}, map[string]string{}
	for _, k := range known {
		name, v, ok := strings.Cut(k, "=")
		if !ok {
			return fmt.Errorf("%q is not KEY=VALUE", k)
		}
		switch {
		case name == "on":
			c.Trigger = v
		case name == "path":
			p, err := url.PathUnescape(v)
			if err != nil {
				return err
			}
			c.Path = p
		case name == "address":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return err
			}
			c.Addr = a
		case strings.HasPrefix(name, "$"):
			vars[name[1:]] = v
		default:
			facts[name] = v
		}
	}
	var bad error
	c.Ask = func(fact string, in map[string]*hiss.Node) (hiss.Value, bool) {
		name := fact
		for _, k := range []string{"name", "to"} {
			if in[k] != nil {
				name = fact + "(" + in[k].Text + ")"
			}
		}
		v, ok := facts[name]
		if !ok {
			return hiss.Value{}, false
		}
		x, err := hiss.ParseValue(v, place.KindOf(fact))
		if err != nil && bad == nil {
			bad = fmt.Errorf("%s: %w", name, err)
		}
		return x, err == nil
	}
	c.Var = func(name string) (hiss.Value, bool) {
		v, ok := vars[hiss.Shown(name)]
		if !ok {
			return hiss.Value{}, false
		}
		x, err := hiss.ParseValue(v, s.Vars[name].Kind)
		if err != nil && bad == nil {
			bad = fmt.Errorf("$%s: %w", name, err)
		}
		return x, err == nil
	}
	d, reasons := s.Explain(c)
	if bad != nil {
		return bad
	}
	line := func(r *hiss.Rule) string {
		return "line " + strconv.Itoa(strings.Count(src[:r.Pos], "\n")+1)
	}
	switch {
	case d.Left != nil:
		fmt.Fprintf(out, "left out by %s\n", line(d.Left))
	case !d.Sure():
		fmt.Fprintln(out, "not decided yet: a rule waits for more")
	case d.One == nil && len(d.All) == 0 && !d.Settled():
		fmt.Fprintln(out, "nothing to do yet: a rule waits for more")
	case d.One == nil && len(d.All) == 0:
		fmt.Fprintln(out, "no rule fits")
	default:
		for _, x := range s.Steps(&d) {
			fmt.Fprintf(out, "%s: %s\n", line(x.Rule), x.Do)
		}
	}
	for _, r := range reasons {
		fmt.Fprintf(out, "\n%s: %s\n", line(r.Rule), strings.Join(strings.Fields(src[r.Rule.Pos:r.Rule.End]), " "))
		switch {
		case r.Did:
			fmt.Fprintln(out, "  it was used")
		case r.By != nil:
			fmt.Fprintf(out, "  it fits, but %s decides\n", line(r.By))
		case r.Waits:
			fmt.Fprintln(out, "  it fits, but a stricter rule could still fit")
		}
		for _, a := range r.Asked {
			says := map[hiss.Sure]string{hiss.No: "no", hiss.Maybe: "not known yet", hiss.YesSure: "yes"}[a.Fits]
			if a.Known {
				says += ", it is " + a.Found
			}
			fmt.Fprintf(out, "  %s: %s\n", a.Text, says)
		}
	}
	return nil
}
