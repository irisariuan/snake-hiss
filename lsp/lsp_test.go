package lsp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

// talk sends messages and gives back all that is answered.
func talk(t *testing.T, msgs ...string) ([]map[string]any, error) {
	t.Helper()
	var in, out bytes.Buffer
	for _, m := range msgs {
		fmt.Fprintf(&in, "Content-Length: %d\r\n\r\n%s", len(m), m)
	}
	err := Serve(&in, &out)
	var got []map[string]any
	r := bufio.NewReader(&out)
	for {
		b, err := read(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	return got, err
}

func text(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

const hello = `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`

func TestTalk(t *testing.T) {
	open := `{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///x.hiss","text":"# 😀é\nconst a = b.example\n$a -> dorp"}}}`
	ask := func(id int, method, at string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"textDocument/%s","params":{"textDocument":{"uri":"file:///x.hiss"}%s}}`, id, method, at)
	}
	got, err := talk(t, ask(9, "hover", ""), hello, open,
		ask(1, "hover", `,"position":{"line":2,"character":1}`),
		ask(2, "definition", `,"position":{"line":2,"character":1}`),
		ask(3, "completion", `,"position":{"line":2,"character":7}`),
		ask(4, "semanticTokens/full", ""),
		`{"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":"file:///x.hiss"},"contentChanges":[{"text":"a.example->drop"}]}}`,
		ask(5, "formatting", ""), ask(6, "rename", ""),
		`{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":1}}`,
		`{"jsonrpc":"2.0","id":"z","method":"shutdown"}`, `{"jsonrpc":"2.0","method":"exit"}`)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		`-32002`, `"hoverProvider":true`,
		`"message":"\"dorp\" is nothing that can be done here (exclude, drop, redirect, route, cut, set, prioritize, turn_on, turn_off)","range":{"end":{"character":10,"line":2},"start":{"character":6,"line":2}}`,
		"```hiss\\nconst a = b.example\\n```",
		`"range":{"end":{"character":7,"line":1},"start":{"character":6,"line":1}}`,
		`"newText":"drop","range":{"end":{"character":7,"line":2},"start":{"character":6,"line":2}}`,
		`"data":[0,0,5,0,0,1,0,5,1,0,0,6,1,`,
		`"diagnostics":[]`, `"newText":"a.example -\u003e drop\n"`, `-32601`, `"id":"z","jsonrpc":"2.0","result":null`,
	} {
		if i >= len(got) {
			t.Fatalf("only %d answers", len(got))
		}
		if s := text(got[i]); !strings.Contains(s, want) {
			t.Errorf("%d: %s\nhas no %s", i, s, want)
		}
	}
	if len(got) != 11 {
		t.Errorf("%d answers", len(got))
	}
}

func TestBadStreams(t *testing.T) {
	if got, err := talk(t, hello, `{nonsense`, `{"jsonrpc":"2.0","method":"exit"}`); err != ErrExit || !strings.Contains(text(got), "-32700") {
		t.Errorf("%v %v", got, err)
	}
	for _, s := range []string{"Content-Length: 99999999999\r\n\r\n", "Content-Length: -4\r\n\r\n", "X: 1\r\n\r\n", "Content-Length: 5\r\n\r\nab", "Content-Length: 5", strings.Repeat("x", 9000)} {
		if err := Serve(strings.NewReader(s), io.Discard); err == nil {
			t.Errorf("%.40q is taken", s)
		}
	}
}
