// Package lsp is a language server for Hiss: it speaks the Language Server
// Protocol 3.17 on two streams, so any editor that knows the protocol shows
// mistakes, colours, suggestions, what a word means and where it is defined,
// and formats a text. It works nothing out by itself: all of it is package hiss.
//
// It reads and writes only those two streams: no files, no network.
package lsp

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	hiss "github.com/irisariuan/snake-hiss"
	_ "github.com/irisariuan/snake-hiss/interception" // what a MITM rule can be
	"github.com/irisariuan/snake-hiss/suggest"
)

// maxMessage is the most that one message may have.
const maxMessage = 64 << 20

// The kinds of hiss.Span that the server names, in this order, by the names of
// the protocol where it has one.
var kinds = []struct{ span, name string }{
	{hiss.SpanComment, "comment"}, {hiss.SpanKeyword, "keyword"}, {hiss.SpanSign, "operator"},
	{hiss.SpanSite, "namespace"}, {hiss.SpanAddress, "namespace"}, {hiss.SpanRegex, "regexp"},
	{hiss.SpanValue, "number"}, {hiss.SpanText, "string"}, {hiss.SpanEscape, "string"},
	{hiss.SpanName, "variable"}, {hiss.SpanFunction, "function"}, {hiss.SpanType, "type"},
	{hiss.SpanTrigger, "event"}, {hiss.SpanFact, "property"}, {hiss.SpanAction, "method"},
	{hiss.SpanArgument, "parameter"},
}

// PlaceOf is the place that a file is for: NAME.mitm.hiss has the rules of
// the MITM tab, any other those of the place that it names with @place, or else
// of a policy.
func PlaceOf(name, src string) *hiss.Place {
	if strings.HasSuffix(name, ".mitm.hiss") {
		return hiss.Interception
	}
	if p := hiss.Placed(src); p != nil {
		return p
	}
	return hiss.Connections
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type failure struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type position struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

type area struct {
	Start position `json:"start"`
	End   position `json:"end"`
}

type server struct {
	out  io.Writer
	docs map[string]string
	set  bool // initialize was asked
	bye  bool // shutdown was asked
}

// ErrExit: the editor went away without saying shutdown first.
var ErrExit = errors.New("exit without shutdown")

// Serve answers until the editor says exit or in ends.
func Serve(in io.Reader, out io.Writer) error {
	s := &server{out: out, docs: map[string]string{}}
	r := bufio.NewReader(in)
	for {
		b, err := read(r)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var m message
		if json.Unmarshal(b, &m) != nil {
			if err := s.fail(json.RawMessage("null"), -32700, "this is no JSON"); err != nil {
				return err
			}
			continue
		}
		if m.Method == "exit" {
			if !s.bye {
				return ErrExit
			}
			return nil
		}
		if err := s.take(m); err != nil {
			return err
		}
	}
}

func read(r *bufio.Reader) ([]byte, error) {
	n := -1
	for first := true; ; first = false {
		line, err := header(r)
		if err != nil {
			if first && err == io.EOF && line == "" {
				return nil, io.EOF
			}
			return nil, fmt.Errorf("a header was cut short: %w", err)
		}
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			if n, err = strconv.Atoi(strings.TrimSpace(v)); err != nil {
				return nil, err
			}
		}
	}
	if n < 0 || n > maxMessage {
		return nil, fmt.Errorf("a message has no length, or one over %d", maxMessage)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// header is a line of at most 4 KB, which is as much as the buffer holds.
func header(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	return strings.TrimRight(string(b), "\r\n"), err
}

func (s *server) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(s.out, "Content-Length: %d\r\n\r\n%s", len(b), b)
	return err
}

func (s *server) answer(id json.RawMessage, v any) error {
	return s.send(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{"2.0", id, v})
}

func (s *server) fail(id json.RawMessage, code int, text string) error {
	return s.send(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   failure         `json:"error"`
	}{"2.0", id, failure{code, text}})
}

func (s *server) take(m message) error {
	asks := len(m.ID) > 0
	switch {
	case m.Method == "": // an answer to something: nothing is ever asked
		return nil
	case m.Method == "initialize":
		s.set = true
		return s.answer(m.ID, about())
	case !s.set && asks:
		return s.fail(m.ID, -32002, "initialize comes first")
	case !s.set:
		return nil
	case s.bye && asks:
		return s.fail(m.ID, -32600, "it was shut down")
	}
	var p struct {
		TextDocument struct {
			URI  string `json:"uri"`
			Text string `json:"text"`
		} `json:"textDocument"`
		ContentChanges []struct {
			Text string `json:"text"`
		} `json:"contentChanges"`
		Position position `json:"position"`
	}
	if len(m.Params) > 0 && json.Unmarshal(m.Params, &p) != nil {
		if asks {
			return s.fail(m.ID, -32602, "these are no parameters for "+m.Method)
		}
		return nil
	}
	uri := p.TextDocument.URI
	src := s.docs[uri]
	place := PlaceOf(uri, src)
	switch m.Method {
	case "shutdown":
		s.bye = true
		return s.answer(m.ID, nil)
	case "textDocument/didOpen":
		s.docs[uri] = p.TextDocument.Text
		return s.check(uri)
	case "textDocument/didChange": // the whole text each time (sync 1)
		if n := len(p.ContentChanges); n > 0 {
			s.docs[uri] = p.ContentChanges[n-1].Text
			return s.check(uri)
		}
		return nil
	case "textDocument/didClose":
		delete(s.docs, uri)
		return s.tell(uri, []any{})
	case "textDocument/completion":
		return s.answer(m.ID, complete(src, p.Position, place))
	case "textDocument/hover":
		return s.answer(m.ID, hover(src, p.Position, place))
	case "textDocument/definition":
		l := newLines(src)
		if i := hiss.At(src, l.byteAt(p.Position), place); i != nil && i.Defined != nil {
			return s.answer(m.ID, map[string]any{"uri": uri, "range": l.area(i.Defined.Start, i.Defined.End)})
		}
		return s.answer(m.ID, nil)
	case "textDocument/documentSymbol":
		l, out := newLines(src), []any{}
		for _, d := range hiss.Definitions(src) {
			kind := map[string]int{"const": 14, "var": 13, "fn": 12, "use": 12}[d.Kind]
			out = append(out, map[string]any{"name": d.Name, "detail": d.Line, "kind": kind, "range": l.area(d.Start, d.End), "selectionRange": l.area(d.Start, d.End)})
		}
		return s.answer(m.ID, out)
	case "textDocument/formatting":
		to := hiss.Format(src)
		if to == src {
			return s.answer(m.ID, []any{})
		}
		return s.answer(m.ID, []any{map[string]any{"range": newLines(src).area(0, len(src)), "newText": to}})
	case "textDocument/semanticTokens/full":
		return s.answer(m.ID, map[string]any{"data": colours(src, place)})
	}
	if asks {
		return s.fail(m.ID, -32601, m.Method+" is not known here")
	}
	return nil
}

func about() any {
	names := make([]string, 0, len(kinds))
	for _, k := range kinds {
		if !slices.Contains(names, k.name) {
			names = append(names, k.name)
		}
	}
	return map[string]any{
		"serverInfo": map[string]any{"name": "hiss"},
		"capabilities": map[string]any{
			"positionEncoding":           "utf-16",
			"textDocumentSync":           map[string]any{"openClose": true, "change": 1},
			"completionProvider":         map[string]any{"triggerCharacters": []string{"$", "(", ":", "\""}},
			"hoverProvider":              true,
			"definitionProvider":         true,
			"documentSymbolProvider":     true,
			"documentFormattingProvider": true,
			"semanticTokensProvider":     map[string]any{"legend": map[string]any{"tokenTypes": names, "tokenModifiers": []string{}}, "full": true},
		},
	}
}

func (s *server) check(uri string) error {
	src := s.docs[uri]
	errs := hiss.Check(src, PlaceOf(uri, src))
	l, out := newLines(src), []any{}
	for _, err := range errs {
		d := map[string]any{"severity": 1, "source": "hiss", "message": err.Error(), "range": l.area(0, 0)}
		if e := (*hiss.Error)(nil); errors.As(err, &e) {
			d["range"] = l.area(e.Pos, e.End)
		}
		out = append(out, d)
	}
	for _, n := range hiss.Notes(src, PlaceOf(uri, src)) {
		out = append(out, map[string]any{"severity": 3, "source": "hiss", "message": n.Text, "range": l.area(n.Pos, n.End)})
	}
	return s.tell(uri, out)
}

func (s *server) tell(uri string, list []any) error {
	return s.send(map[string]any{"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": map[string]any{"uri": uri, "diagnostics": list}})
}

func complete(src string, at position, place *hiss.Place) any {
	l := newLines(src)
	c := hiss.Complete(src, l.byteAt(at), place, hiss.Known{})
	where := l.area(suggest.ByteAt(src, c.Start), suggest.ByteAt(src, c.End))
	out := []any{}
	for i, it := range c.Items {
		kind := map[string]int{"keyword": 14, "value": 12, "name": 6}[it.Kind]
		if kind == 0 {
			kind = 1
		}
		out = append(out, map[string]any{"label": it.Text, "detail": it.Detail, "kind": kind, "sortText": fmt.Sprintf("%03d", i), "filterText": it.Text, "textEdit": map[string]any{"range": where, "newText": it.Text}})
	}
	return map[string]any{"isIncomplete": true, "items": out}
}

func hover(src string, at position, place *hiss.Place) any {
	l := newLines(src)
	i := hiss.At(src, l.byteAt(at), place)
	if i == nil {
		return nil
	}
	text := "```hiss\n" + i.Text + "\n```"
	if i.Doc != "" {
		text += "\n\n" + i.Doc
	}
	if i.Number > 0 {
		text += fmt.Sprintf("\n\nBuilt-in number: %d", i.Number)
	}
	return map[string]any{"contents": map[string]any{"kind": "markdown", "value": text}, "range": l.area(i.Start, i.End)}
}

func colours(src string, place *hiss.Place) []int {
	names := about().(map[string]any)["capabilities"].(map[string]any)["semanticTokensProvider"].(map[string]any)["legend"].(map[string]any)["tokenTypes"].([]string)
	number := map[string]int{}
	for _, k := range kinds {
		number[k.span] = slices.Index(names, k.name)
	}
	out := []int{}
	l, last := newLines(src), position{}
	for _, s := range hiss.Spans(src, place) {
		n, ok := number[s.Kind]
		if !ok {
			continue
		}
		p := l.position(s.Start)
		from := p.Character
		if p.Line == last.Line {
			from -= last.Character
		}
		out = append(out, p.Line-last.Line, from, suggest.Units(src[s.Start:s.End]), n, 0)
		last = p
	}
	return out
}

// lines turns bytes into lines and UTF-16 units, and back.
type lines struct {
	src    string
	starts []int
	last   int // the place told last, and its position: the next is often near
	at     position
}

func newLines(src string) *lines {
	l := &lines{src: src, starts: []int{0}}
	for i := 0; i < len(src); i++ {
		// A lone \r ends a line too in the protocol.
		if src[i] == '\n' || src[i] == '\r' && (i+1 == len(src) || src[i+1] != '\n') {
			l.starts = append(l.starts, i+1)
		}
	}
	return l
}

func (l *lines) position(at int) position {
	at = max(0, min(at, len(l.src)))
	for at < len(l.src) && !utf8.RuneStart(l.src[at]) {
		at--
	}
	i, found := slices.BinarySearch(l.starts, at)
	if !found {
		i--
	}
	if l.last <= at && l.at.Line == i && l.starts[i] <= l.last {
		l.at.Character += suggest.Units(l.src[l.last:at])
	} else {
		l.at = position{i, suggest.Units(l.src[l.starts[i]:at])}
	}
	l.last = at
	return l.at
}

func (l *lines) area(from, to int) area { return area{l.position(from), l.position(to)} }

func (l *lines) byteAt(p position) int {
	if p.Line < 0 {
		return 0
	}
	if p.Line >= len(l.starts) {
		return len(l.src)
	}
	from, to := l.starts[p.Line], len(l.src)
	if p.Line+1 < len(l.starts) {
		to = l.starts[p.Line+1] - 1
	}
	return from + suggest.ByteAt(l.src[from:to], p.Character)
}
