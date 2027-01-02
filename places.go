package hiss

// The two places that have rules today. A new command or condition is a line
// here, and what carries it out.

var directions = []string{"request_url", "request_headers", "request_body", "response_headers", "response_body", "messages", "messages_sent", "messages_received"}

var appParams = []Param{
	{Name: "name", Doc: "its name", Kind: Text, Several: true}, {Name: "id", Doc: "its id, as com.apple.Safari", Kind: Text, Several: true, Named: true}, {Name: "folder", Doc: "every app in this folder", Kind: Text, Several: true, Named: true},
	{Name: "exact", Doc: "only this name or path, capital letters count", Kind: Text, Several: true, Named: true}, {Name: "where", Doc: "the folder it stands in", Kind: Text, Several: true, Named: true}, {Name: "pid", Doc: "the number of the process", Kind: Number, Named: true},
	{Name: "children", Doc: "also what the app starts", Kind: Any, Named: true},
}

var connectionFacts = []Fact{
	{Name: "app", Doc: "the app that connects", Kind: Bool, Params: appParams},
	{Name: "device", Doc: "the device that connects", Kind: Bool, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Several: true, Must: true}}},
	{Name: "group", Doc: "the group of devices, on a router, that the device is in", Kind: Bool, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Several: true, Must: true}}},
	{Name: "network", Doc: "the Wi-Fi or other network the device is on", Kind: Bool, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Several: true, Must: true}}},
	{Name: "port", Doc: "the port of the connection", Kind: Number, Max: 65535},
	{Name: "protocol", Doc: "how it connects", Kind: Word, Words: []string{"tcp", "udp", "quic"}},
	{Name: "time", Doc: "the time of day on the device", Kind: Time},
	{Name: "weekday", Doc: "the day of the week on the device", Kind: Word, Words: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}},
	{Name: "night_of", Doc: "the day on which the night began: that of fri goes from noon on Friday to noon on Saturday", Kind: Word, Words: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}, New: true},
	{Name: "connected", Doc: "the device has a connection to that site now", Kind: Bool, Params: []Param{{Name: "to", Doc: "the site", Kind: Site, Several: true, Must: true}}},
}

// parts of the request that "..." can have in it. No text gives these names to
// something else.
var parts = []string{"url", "host", "path", "query", "method"}

var set = Action{Name: "set", Doc: "gives a variable a value", All: true, Params: []Param{
	{Name: "var", Doc: "the variable", Kind: Var, Must: true}, {Name: "to", Doc: "its new value", Kind: Any, Must: true}, {Name: "for", Doc: "how long it holds", Kind: Life, Named: true}}}

var priority = Action{Name: prioritize, Doc: "says which line counts where two do not go together: the one with the higher number", All: true, New: true, Params: []Param{
	{Name: "number", Doc: "from -1000 to 1000. A line without it has 0", Kind: Number, Must: true}}}

// exclude is the action that leaves out what its trigger names. !SITE is its short form.
const exclude = "exclude"

// cutWord is the action that ends open connections, and the parameter of drop that says
// whether it does so.
const cutWord = "cut"

func lasting(more ...Param) []Param {
	return append(more,
		Param{Name: "for", Doc: "how long it holds, and from when", Kind: Life, Named: true},
		Param{Name: "share", Doc: "who else it holds for", Kind: Any, Named: true})
}

// turns are the actions that no connection starts: simple ones, that a person
// does with one tap and can take back.
func turns(name, doc string) Action {
	return Action{Name: name, Doc: doc, All: true, On: []string{"time", "join", "leave"}, Params: []Param{{Name: "policy", Doc: "the name of the policy", Kind: Text, Must: true}}}
}

// noConnection are the facts that only a connection has.
var noConnection = []string{"app", "device", "group", "port", "protocol", "extension"}

// Connections are the rules of a policy.
var Connections = &Place{
	Name: "connections", Word: "policy", Default: "route",
	Names: []string{"route", "redirect"},
	Triggers: []Trigger{
		{Name: "connect", Doc: "an app connects", Of: Target},
		{Name: "lookup", Doc: "an app looks the name up", Of: Site, Actions: []string{"route", "drop", "set", cutWord}, Lasting: []string{"route", "drop"}, Without: []string{"port", "protocol", "extension"}},
		{Name: "join", Doc: "the device comes onto a network", Of: Text, Fact: "network", Actions: []string{"set", "turn_on", "turn_off", cutWord}, Old: []string{"set"}, Without: noConnection},
		{Name: "leave", Doc: "the device leaves a network", Of: Text, Fact: "network", Actions: []string{"set", "turn_on", cutWord}, Old: []string{"set"}, Without: noConnection},
		{Name: "time", Doc: "the clock comes to a time of day, as 22:00", Of: Time, Fact: "time", Actions: []string{"set", "turn_on", "turn_off", cutWord}, Without: append([]string{"connected"}, noConnection...)},
	},
	Facts: append([]Fact{{Name: "extension", Doc: "what an extension answers", Kind: Text, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}, {Name: "on_fail", Doc: "what happens when the extension gives no answer", Kind: Word, Words: []string{"drop"}, Named: true}}}}, connectionFacts...),
	Actions: []Action{
		{Name: exclude, Doc: "leaves it to the other policies", Number: 40, New22: true, Params: []Param{{Name: "action", Doc: "route: nothing but route is stopped, so a drop or a redirect still counts", Kind: Word, Words: []string{"route"}}, onSites(true), forSites}},
		{Name: "drop", Doc: "blocks it", Number: 30, Params: lasting(onSites(false), Param{Name: "reply", Doc: "what the app sees: refuse, or pretend that nothing answers", Kind: Word, Named: true, Words: []string{"refuse", "pretend"}}, Param{Name: "dns", Doc: "lookups of the name are blocked too", Kind: Bool, Named: true}, Param{Name: cutWord, Doc: "connections that are open already end at once: true, if it is left out", Kind: Bool, Named: true, New22: true})},
		{Name: "redirect", Doc: "connects to another site or address instead", Number: 20, Asked: true, Params: []Param{{Name: "to", Doc: "the site or address, and with else those to try if it fails", Kind: Target, Must: true, Order: true}, {Name: "port", Doc: "the port to connect to there", Kind: Number, Named: true, Max: 65535, New: true}, onSites(true), forSites}},
		{Name: "route", Doc: "sends it through this policy", Number: 10, Params: lasting(onSites(false), Param{Name: "reverse_dns", Doc: "an address counts by its own name too", Kind: Bool, Named: true})},
		{Name: cutWord, Doc: "ends the connections that are open now, and blocks none", All: true, New22: true, Params: []Param{onSites(false)}},
		set,
		priority,
		turns("turn_on", "turns a policy on"),
		turns("turn_off", "turns a policy off"),
	},
}

func where(must Kind, words []string, name string) Param {
	return Param{Name: name, Doc: "where", Kind: must, Words: words, Named: true}
}

// Interception are the rules for what is inside of a site's traffic.
var Interception = &Place{
	Name: "interception", Word: "mitm", Default: "inspect",
	Parts: parts, Paths: true,
	// What the site answers starts nothing of its own: status, response_body
	// and the like say that a rule waits for it.
	Triggers: []Trigger{{Name: "request", Doc: "a request is sent", Of: Target}},
	Facts: append([]Fact{
		{Name: "method", Doc: "the method of the request, as GET", Kind: Word, Capitals: true},
		{Name: "status", Doc: "the status of the answer, as 404", Kind: Number},
		{Name: "param", Doc: "a parameter of the address, behind the ?", Kind: Text, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}}},
		{Name: "request_header", Doc: "a header of the request", Kind: Text, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}}},
		{Name: "response_header", Doc: "a header of the answer", Kind: Text, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}}},
		{Name: "anywhere", Doc: "all of the request and the answer", Kind: Text},
		{Name: "request_url", Doc: "the whole address asked for", Kind: Text}, {Name: "request_headers", Doc: "all headers of the request", Kind: Text}, {Name: "request_body", Doc: "what is sent", Kind: Text},
		{Name: "response_headers", Doc: "all headers of the answer", Kind: Text}, {Name: "response_body", Doc: "what is answered", Kind: Text},
		{Name: "messages", Doc: "WebSocket messages, both ways", Kind: Text}, {Name: "messages_sent", Doc: "WebSocket messages that are sent", Kind: Text}, {Name: "messages_received", Doc: "WebSocket messages that come back", Kind: Text},
	}, connectionFacts...),
	Actions: []Action{
		{Name: exclude, Doc: "keeps it closed for the MITM rules", Number: 50, New22: true},
		{Name: "drop", Doc: "blocks it", Number: 40},
		{Name: "fake", Doc: "answers in place of the site", Number: 30, Params: []Param{{Name: "body", Doc: "what is answered", Kind: Text}, {Name: "status", Doc: "the status, as 404", Kind: Number, Named: true}, {Name: "type", Doc: "the content type, as text/html", Kind: Text, Named: true},
			{Name: "header", Doc: "a header of the answer, as \"Server: x\", or a list of them", Kind: Any, Named: true}, {Name: "delay", Doc: "how long it waits first", Kind: Long, Named: true}, {Name: "encoding", Doc: "how the body is written here", Kind: Word, Words: []string{"text", "base64"}, Named: true}}},
		{Name: "rewrite", Doc: "asks for another address instead", Number: 20, Params: []Param{{Name: "to", Doc: "the address or path to ask for", Kind: Any, Must: true}}},
		{Name: "inspect", Doc: "opens the site for the MITM rules", All: true},
		{Name: "record", Doc: "keeps the request and the answer in Activity", All: true},
		{Name: "replace", Doc: "puts another text in place of one", All: true, Fails: true, Params: []Param{{Name: "text", Doc: "the text to look for", Kind: Text, Must: true}, {Name: "to", Doc: "the text to put there", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "remove", Doc: "takes a text out", All: true, Fails: true, Params: []Param{{Name: "text", Doc: "the text to look for", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "append", Doc: "adds a text at the end", All: true, Fails: true, Params: []Param{{Name: "text", Doc: "the text to add", Kind: Text, Must: true}, where(Word, directions, "in")}},
		{Name: "set_header", Doc: "gives a header this value", All: true, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}, {Name: "value", Doc: "the new value", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "add_header", Doc: "adds a header beside those there are", All: true, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}, {Name: "value", Doc: "the new value", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "remove_header", Doc: "takes a header out", All: true, Fails: true, Params: []Param{{Name: "name", Doc: "its name", Kind: Text, Must: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "set_field", Doc: "changes a field of JSON or Protobuf", All: true, Fails: true, Params: []Param{{Name: "field", Doc: "the path of the field, as user.name", Kind: Text, Must: true}, {Name: "value", Doc: "the new value", Kind: Any, Must: true}, where(Word, []string{"request", "response", "messages", "messages_sent", "messages_received"}, "in"), {Name: "json", Doc: "the value is JSON, as in '[1, 2]'", Kind: Bool, Named: true}}},
		{Name: "append_field", Doc: "adds to a list in JSON or Protobuf", All: true, Fails: true, Params: []Param{{Name: "field", Doc: "the path of the field, as user.name", Kind: Text, Must: true}, {Name: "value", Doc: "the new value", Kind: Any, Must: true}, where(Word, []string{"request", "response", "messages", "messages_sent", "messages_received"}, "in"), {Name: "json", Doc: "the value is JSON, as in '[1, 2]'", Kind: Bool, Named: true}}},
		{Name: "remove_field", Doc: "takes a field of JSON or Protobuf out", All: true, Fails: true, Params: []Param{{Name: "field", Doc: "the path of the field, as user.name", Kind: Text, Must: true}, where(Word, []string{"request", "response", "messages", "messages_sent", "messages_received"}, "in")}},
		{Name: "slow", Doc: "delays or slows it", All: true, Params: []Param{{Name: "delay", Doc: "how long it waits first", Kind: Long, Named: true}, {Name: "speed", Doc: "how fast at most, as 50KB a second", Kind: Speed, Named: true}, where(Word, []string{"request", "response"}, "in")}},
		{Name: "run", Doc: "lets an extension change it", All: true, Fails: true, Params: []Param{{Name: "extension", Doc: "the name of the extension", Kind: Text, Must: true}, {Name: "on_fail", Doc: "what happens when the extension gives no answer", Kind: Word, Words: []string{"drop"}, Named: true}, where(Word, []string{"request", "response"}, "in")}},
		set,
		priority,
	},
}
