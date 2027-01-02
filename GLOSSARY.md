# The words of Hiss

One name for each idea, what it means, and an example. New texts in the
apps, messages and documents use these names. How the language works as a whole is in
[LANGUAGE.md](LANGUAGE.md). The words of version 1 are in
[RULES.md of snake-core](https://github.com/irisariuan/snake-core/blob/main/RULES.md),
those of the product in the
[glossary of snake-app](https://github.com/irisariuan/snake-app/blob/main/GLOSSARY.md).

`doc_test.go` reads every example with the real checker, and tells when a trigger, a
fact, an action or a type is missing here.

1. [Statements](#statements)
2. [The parts of a rule](#the-parts-of-a-rule)
3. [Collections](#collections)
4. [Distributive rules](#distributive-rules)
5. [Names that you give](#names-that-you-give)
6. [Types](#types)
7. [How a rule is decided](#how-a-rule-is-decided)
8. [All triggers, facts and actions](#all-triggers-facts-and-actions)
9. [Easy to mix up](#easy-to-mix-up)
10. [What it was called in version 1](#what-it-was-called-in-version-1)

## Statements

A text in Hiss is made of **statements**. There are three kinds:

```
                      statement
       ┌──────────────────┼──────────────────┐
     marker           definition            rule
   begins with @      makes a name     trigger -> action
       │                  │
  ┌────┴────┐      ┌──────┼────────┐
 version  place    │   function    use
  line    line     │  definition   line
               assignment
```

<!-- check: connections -->

| Name | What it is | Example |
|---|---|---|
| **Statement** | One thing that a text says. It is a marker, a definition or a rule. | `a.example -> drop` |
| **Marker** | It begins with `@` and says something about the text or the rules in it: their version, or where they go. | `@rules 2.1` |
| **Definition** | It makes a name for later, and does nothing by itself. | `const shop = a.example`<br>`$shop -> drop` |
| **Assignment** | A definition with a value: `const` or `var`, the name, `=` and the value. For a `var` it is the value to begin with. | `var guests = false`<br>`$guests and bank.example -> drop` |
| **Function definition** | A definition of a function: `fn`, its name, the parameters in `( )`, which can be none, and what it stands for. | `fn below(name: site) = **.$name`<br>`below(a.example) -> drop` |
| **Rule** | One instruction, as `trigger -> action`. It may go over several lines. | `ads.example -> drop` |

Two forms of a rule have no `->`: `a.example` has the default action, and `!a.example` is
an exclusion.

The rest is no kind of its own:

| What | What it is |
|---|---|
| `if`, `else`, `sequence { }` | They hold rules, and say when or in which order these count. |
| `@place mitm { }` | A marker that holds statements of its own. |
| `use over_limit from extension "..."` | A definition: it makes a name that the extension explains. |
| `use list "..."` | It stands for the rules of the list. |
| `# ...` | A comment is for people and says nothing to Snake. |

## The parts of a rule

```
      collection
   ───────┬───────
   (a.com | b.com)   and   port == 443   ->   drop ( reply: pretend )   # no ads
    ──┬──                  ─┬──    ─┬─        ─┬──   ──────┬───────     ───┬────
    member                 fact   value      action     argument        comment
   ───────┬───────         ─────┬─────
       trigger              condition
```

<!-- check: connections -->

| Name | What it is | Example |
|---|---|---|
| **Trigger** | What starts a rule. A site alone is short for `on connect(SITE)`, and in the MITM tab for `on request(SITE)`. | `on connect(a.example) -> drop` |
| **Trigger site** | The one site that started the rule, written `^`. An action is done to it if nothing else is said, so it seldom has to be written. | `a.example\|b.example -> route(^)` is the same as `a.example\|b.example -> route` |
| **All trigger sites** | Every site that the trigger names, written `^^`: if one of them starts the rule, the action is done to all. A comma begins a new trigger with sites of its own. What stands behind `not` is none of them. | `a.example\|b.example -> route(^^, for: renewed 10m)` |
| **Condition** | What has to be so for the rule to count: behind `and`, behind `if`, or alone in place of a site. | `a.example and port == 443` |
| **Fact** | Something that Snake knows and a condition can ask for. | `a.example and network("Home")` |
| **Comparison** | A fact or a variable, a sign or word, and a value. Which ones there are is below. | `a.example and port == 443` |
| **Action** | What is done, behind `->`. | `a.example -> route` |
| **Default action** | What a rule without `->` does: `route` in a policy, `inspect` in the MITM tab. | `a.example` |
| **Argument** | What an action, a fact or a function is given in its parentheses. | `a.example -> redirect(b.example)` |
| **Named argument** | An argument with its name and a `:` in front. | `a.example -> drop(reply: pretend)` |
| **Call** | The name of an action, a fact or a function with its parentheses. | `a.example and network("Home") -> drop(reply: pretend)` |
| **Implicit call** | A call without the parentheses. It goes where nothing has to be given: `drop` and `drop()` are the same. | `a.example -> drop` |
| **Exclusion** | A rule that leaves something out with the action `exclude`: a site, an app, or in the MITM tab with a path only those requests. It comes before `drop`, `redirect` and `route`, so the connection goes to the other policies. In policy rules a line with a higher `prioritize` comes before it, in the MITM tab nothing does. `!` in front is its short form. | `bank.example -> exclude`, or `!bank.example` |
| **Block** | The rules between `{` and `}` behind an `if` or an `else`. | `if network("Home") {`<br>`nas.example`<br>`}` |
| **Sequence** | Lines that are done from top to bottom, each with what those before it made. All other lines have no order. | `var n = 0`<br>`sequence {`<br>`a.example -> set($n, 1)`<br>`b.example -> set($n, 2)`<br>`}` |
| **Proof** | How Snake finds out that two lines never say different things at once, from all values that a variable can have. Without one they are refused. | `@place mitm {`<br>`var v = "a"`<br>`a.example -> replace("$v", "x"), replace("b", "y")`<br>`}` |
| **Then** | Between two actions: the second one is done only if the first one has succeeded. In the MITM tab. | `@place mitm {`<br>`a.example -> run("check-order", in: request) then record`<br>`}` |
| **Comment** | Text for people, from `#` to the end of the line. | `a.example # my own site` |
| **Version line** | The marker on the first line, which says the version of the rules. Without it, the rules are in version 1. | `@rules 2.1` |
| **Place line** | A marker below it that says where all the rules go: `policy`, `mitm` or, from version 2.2 on, `app`. It can be left out. | `@place mitm` |
| **Place block** | A marker with rules of its own: those between `{` and `}` go there, and all others are policy rules. | `@place mitm {`<br>`a.example`<br>`}` |
| **App block** | A place block of policy rules that each name an app. A device that cannot tell apps apart leaves it out as a whole. | `@rules 2.2`<br>`@place app {`<br>`app("Slack")`<br>`}` |
| **Global name** | A name that counts in the whole text. Every name is one, also without the word. | `global const nas = nas.example`<br>`$nas` |
| **Local name** | A name that counts only in its place block: `local` in front of `const`, `var`, `fn` or `use`. | `@place mitm {`<br>`local const ads = "/ads/"`<br>`a.example and request_url contains $ads -> drop`<br>`}` |

In a comparison stands one of these:

<!-- check: interception -->

| Sign or word | It goes with | Example |
|---|---|---|
| `==`, `!=` | every type | `a.example and method == POST` |
| `<`, `>`, `<=`, `>=` | numbers and times | `a.example and status >= 400` |
| `in` | several values, a range, or both | `a.example and method in (GET\|POST)` |
| `contains` | a text that is in it somewhere. Capital letters make no difference | `a.example and request_url contains "ads"` |
| `matches` | a text with `*`, or a `/regular expression/` | `a.example and request_url matches "*/ads/*"` |

`request_body`, `response_body`, `messages`, `messages_sent`, `messages_received` and
`anywhere` go only with `contains`, and with `matches` and a `/regular expression/`.

Where a rule stands:

| Name | What it is |
|---|---|
| **Policy rule** | A rule among a policy's rules. It decides where a connection goes. |
| **MITM rule** | A rule in a policy's MITM tab. It decides which sites are opened, and what happens to what is inside. |
| **Rule list** | Policy rules under one name that several policies can use. |

## Collections

A **collection** is several things written as one. What it holds are its
**members**.

<!-- check: connections -->

| Name | What it holds | Between the members | Example |
|---|---|---|---|
| **Group** | any of these sites and addresses, or parts of a name | `\|` | `(a.example\|b.example)` |
| **One-of value** | any of these values | `\|` | `a.example and port == (80\|443)` |
| **Choice** | conditions, one of which has to fit | `or` | `(a.example or port == 443) -> drop` |
| **List** | all of these values, in this order | `,` in `[ ]` | `@rules 2.2`<br>`@place mitm`<br>`a.example -> fake("x", header: ["A: 1", "B: 2"])` |
| **Range** | all numbers or times from one to another | `..` | `a.example and time in 22:00..07:00` |
| **Named collection** | any of these, under a name of your own | | `const shops = (a.example\|b.example)`<br>`$shops -> drop` |
| **Star** | `*`: every site that this policy routes or redirects, or that its MITM tab names; not those it only blocks or leaves out. `**`: every website. | | `** -> drop` |

Each sign means one thing: `,` a rule for each, `|` any of these, `[ ]` all of these, and `or`
joins conditions. So `(a.example or b.example)` is refused, and is the group
`(a.example|b.example)`. A group can have a path or more of a name behind it, and it has to
stand there itself: `(a.example|b.example)/news`, not `$shops/news`.

A one-of value also stands in the parentheses of a fact: `network("Home"|"Office")`.

A comma in `( )` makes no collection of sites: `(a.example, b.example)` is refused.
Commas stand between whole triggers, actions, arguments, and the values in `[ ]`.

In version 2.1 a list stands for any of these behind `in`, as in `port in [80, 443]`, and `or`
can also stand between sites.

## Distributive rules

A rule is **distributive** when what is written once counts for each member by
itself. Both sides of each line decide the same:

<!-- same: connections -->

| What is shared out | Written once | The same, one by one |
|---|---|---|
| a condition, over a group | `(a.example\|b.example) and port == 443 -> drop` | `a.example and port == 443 -> drop`<br>`b.example and port == 443 -> drop` |
| a condition, over a named collection | `const shops = (a.example\|b.example)`<br>`$shops and port == 443 -> drop` | `a.example and port == 443 -> drop`<br>`b.example and port == 443 -> drop` |
| the rest of a name, over a group | `(www\|api).a.example -> drop` | `www.a.example -> drop`<br>`api.a.example -> drop` |
| a comparison, over a one-of value | `a.example and port == (80\|443) -> drop` | `a.example and port == 80 -> drop`<br>`a.example and port == 443 -> drop` |
| an action, over several triggers | `a.example, b.example -> drop` | `a.example -> drop`<br>`b.example -> drop` |
| the condition of an `if`, over its block | `if port == 443 {`<br>`a.example -> drop`<br>`b.example`<br>`}` | `a.example and port == 443 -> drop`<br>`b.example and port == 443` |
| a fact, over a one-of value | `a.example and network("Home"\|"Office") -> drop` | `a.example and network("Home") -> drop`<br>`a.example and network("Office") -> drop` |
| a fact, over a group | `a.example and connected(b.example\|c.example) -> drop` | `a.example and connected(b.example) -> drop`<br>`a.example and connected(c.example) -> drop` |
| `!`, over a group | `**`<br>`!(a.example\|b.example)` | `**`<br>`!a.example`<br>`!b.example` |
| `not`, over a group: each has to be untrue | `** and not (a.example\|b.example) -> drop` | `** and not a.example and not b.example -> drop` |
| `!=`, over a one-of value: it is none of them | `a.example and port != (80\|443) -> drop` | `a.example and port != 80 and port != 443 -> drop` |

And in the MITM tab:

<!-- same: interception -->

| What is shared out | Written once | The same, one by one |
|---|---|---|
| a path, over a group | `(a.example\|b.example)/news -> drop` | `a.example/news -> drop`<br>`b.example/news -> drop` |

**Not distributive:** a condition counts only for its own trigger. A comma ends the
trigger, so here the port counts for `b.example` only. The parentheses show it, and from
version 2.2 on they have to be there:

<!-- same: connections -->

| | Written once | The same, one by one |
|---|---|---|
| a condition behind a comma | `a.example, (b.example and port == 443) -> drop` | `a.example -> drop`<br>`b.example and port == 443 -> drop` |

## Names that you give

<!-- check: connections -->

| Name | What it is | Example |
|---|---|---|
| **Constant** | A name for something used more than once. It never changes. | `const web = (80\|443)`<br>`a.example and port == $web` |
| **Variable** | A value that Snake remembers for each device, and that `set` changes. | `var guests = false`<br>`door.example -> set($guests, true)`<br>`$guests and bank.example -> drop` |
| **Function** | A name with parentheses, which can have parameters in them. It works out a site, a condition or what to do, and does nothing by itself. | `fn below(name: site) = **.$name`<br>`below(a.example) -> drop` |
| **Parameter** | What a function is to be given: a name and its type. What it then gets is the argument. | `fn quiet(time: duration = 10m) => drop(for: renewed $time)`<br>`a.example -> quiet(1h)` |
| **Result type** | The type of what comes out of a function, behind its `)`. | `@rules 2.2`<br>`fn below(name: site): site = **.$name`<br>`below(a.example) -> drop` |
| **Generic type** | A type of a function that is found from what is given. It has a name with a capital letter. | `@rules 2.2`<br>`fn same<T: text\|number>(a: T, b: T) = $a == $b`<br>`a.example and same(port, 443) -> drop` |
| **Use of a name** | `$` and the name: what it stands for goes there. | `const shop = a.example`<br>`$shop -> drop` |
| **Use list** | The line that brings the rules of a rule list into a policy. In an `if` they count only while it does. | `@rules 2.2`<br>`if app("Slack") { use list "Work sites" }` |
| **Use line** | It brings functions and triggers of an extension into the text. It stands above the first rule of the text, or of its place block. | `@rules 2.1`<br>`use over_limit from extension "Kids time"`<br>`a.example and over_limit(60) -> drop` |
| **Function of an extension** | A name that a use line brings in. The extension works the answer out: yes or no, a number or a text. | `@rules 2.1`<br>`use risk from extension "Guard"`<br>`a.example and risk(5) > 7 -> drop` |
| **Trigger of an extension** | The same for what starts a rule. The rule can only `set`. | `@rules 2.1`<br>`use lesson_done from extension "Kids time"`<br>`var bonus = false`<br>`on lesson_done("maths") -> set($bonus, true)` |

## Types

Every value has one type, and it is never turned into another one by itself. In a
`fn`, a type is written as in the last column; those without one cannot be a parameter.

| Type | What it is | Examples | In a `fn` |
|---|---|---|---|
| **yes or no** | | `true`, `false` | `boolean` |
| **number** | | `443` | `number` |
| **text** | `'...'` as it stands, `"..."` with `$name` and `\n` in it | `'C:\x'`, `"Hello $who"` | `text` |
| **time of day** | on the clock of the device | `22:30` | `time` |
| **length of time** | `ms`, `s`, `m`, `h`, `d`, or `forever` | `10m` | `duration` |
| **lifetime** | how long something lasts: `fixed`, `renewed` or `idle` with a length of time, or `forever`. Goes behind `for:` | `renewed 10m` | `lifetime` |
| **speed** | `KB`, `MB`, `Kbit` or `Mbit` a second | `50KB` | `speed` |
| **word** | one of a few that the language knows | `tcp`, `sat`, `GET` | |
| **site** | a name or a pattern for names | `a.example`, `~ads` | `site` |
| **site or address** | one site or one address, as `redirect` takes | `a.example`, `192.0.2.1` | |
| **address** | an address or a network | `192.0.2.1`, `10.0.0.0/8` | `address` |
| **condition** | something that is so or not | `port == 443` | `condition` |
| **variable** | for `set` only | `$guests` | |
| **value** | any of these, as the place allows | | |

What stands behind the name of a type says how many it takes. `?` is "or nothing" for
what stands in front of it:

| Type | Name | It takes |
|---|---|---|
| `text` | **one** | one text |
| `text?` | **optional** | one text, or nothing |
| `text[]` | **one or more** | `"A"`, or `"A"\|"B"` |
| `text[]?` | **optional, one or more** | the same, or nothing at all |
| `site<>` | **one or more, in order** | `x.example`, or `x.example else y.example`: sites and addresses, each tried once those in front of it have failed |
| `text?[]` | **one or more optional ones** | `"A"\|none`: each can be nothing |
| `text?[]?` | **optional, one or more optional ones** | the same, and it can be left out |

**`none`** is the written value for nothing. Where any value can go, as in a `var`, it is
a word like others.

The forms of a site:

<!-- check: connections -->

| Name | It fits | Example |
|---|---|---|
| **Plain name** | the name and everything below it | `a.example` |
| **Exact name** | only this name | `=a.example` |
| **Subdomains** | only what is below it | `.a.example` |
| **Wildcard** | `*` any text up to the next dot, `**` any text, `?` one letter or digit | `cdn*.a.example` |
| **Keyword** | every name that has this text in it | `~ads` |
| **Regular expression** | every name that it matches | `/^cdn\d+\./` |

An address (`192.0.2.1`), a network (`10.0.0.0/8`) and a **network number**
(`AS13335`: all addresses of one company) can stand where a site starts a rule, in a
policy only. The MITM tab opens sites by their names.

With a **path** behind it, as in `a.example/news`, a site is known in the MITM tab only.

## How a rule is decided

| Name | What it means |
|---|---|
| **Fits** | A rule fits when its trigger happened and its conditions are so. |
| **Not known yet** | Snake cannot tell a fact at this moment, such as the network. It counts neither as yes nor as no. |
| **Fails safe** | While something is not known, Snake is careful: a rule that blocks does block. An exclusion leaves nothing out of a policy, and in the MITM tab it keeps the site closed. |
| **Strength** | Which line counts when several fit that do not go together. `!` stands above all. In version 2.1 it is the priority, and then the smaller site; the order of the lines does not matter. In version 2 the action tells it, and then the line that stands first. |
| **Priority** | Two numbers that are compared one after the other, the higher one counts: the one of `prioritize`, and the built-in number of the action. |
| **Built-in number** | The one that Hiss gives an action, as no other one of them can be done with it. In a policy: `drop` 30, `redirect` 20, `route` 10. In the MITM tab: `drop` 40, `fake` 30, `rewrite` 20. |
| **Lifetime** | How long something lasts, and when its time starts. What a rule does ends with its connection, unless `for:` says longer. |
| **Fixed**, **renewed**, **idle** | When the time of a lifetime starts: only the first time, again each time, or once no connection is open any more. |
| **Kept decision** | What `for:` makes Snake remember for a site, its address and a device. |
| **Alias** | Another name that a site's name leads to when it is looked up. |
| **Open a site** | Take HTTPS apart, so that MITM rules can see what is inside. |
| **Passive** | A rule only answers to what you, your traffic or the clock do. It never begins anything by itself. |

## All triggers, facts and actions

### Triggers

<!-- check: connections -->

| Name | It starts when | Example |
|---|---|---|
| `connect` | an app connects | `on connect(a.example) -> drop` |
| `lookup` | an app looks the name up | `on lookup(a.example) -> route(for: renewed 10m)` |
| `join` | the device comes onto a network | `var home = false`<br>`on join("Home") -> set($home, true)` |
| `leave` | the device leaves a network | `var home = true`<br>`on leave("Home") -> set($home, false)` |
| `time` | the clock comes to a time of day | `on time(22:00) -> turn_on("Work VPN")` |

<!-- check: interception -->

| In the MITM tab | It starts when | Example |
|---|---|---|
| `request` | a request is sent | `on request(a.example) -> record` |

### Facts

In both places:

<!-- check: connections interception -->

| Name | What it asks | Example |
|---|---|---|
| `app` | which app connects: by its `name`, `id`, the `folder` it is in, or its process number (`pid`). `exact`: this name or path to the letter. `where`: a pattern for its whole path. `children`: also what the app starts | `app("curl", children: true) and a.example -> drop` |
| `device` | which device connects, by its `name` | `device("tv") and a.example -> drop` |
| `group` | whether the device is in the group of devices with this `name`, on a router | `group("kids") and a.example -> drop` |
| `network` | which network the device is on, by its `name` | `network("Home") and a.example -> drop` |
| `port` | the port of the connection | `a.example and port == 443 -> drop` |
| `protocol` | how it connects: `tcp`, `udp` or `quic` | `a.example and protocol == udp -> drop` |
| `time` | the time of day | `a.example and time in 22:00..07:00 -> drop` |
| `weekday` | the day: `mon`, `tue`, `wed`, `thu`, `fri`, `sat`, `sun` | `a.example and weekday == (sat\|sun) -> drop` |
| `night_of` | the day on which the night began, as `mon`, `tue`, `wed`, `thu`, `fri`, `sat` or `sun`: the night of `fri` goes from noon on Friday to noon on Saturday | `a.example and night_of == fri and time in 22:00..07:00 -> drop` |
| `connected` | whether the device has a connection `to` that site now | `connected(a.example) and b.example -> drop` |

In policy rules only:

<!-- check: connections -->

| Name | What it asks | Example |
|---|---|---|
| `extension` | what the extension with this `name` answers. `on_fail`: `drop` blocks if it gives no answer | `a.example and extension("pick", on_fail: drop) == "work" -> route` |

In MITM rules only:

<!-- check: interception -->

| Name | What it asks | Example |
|---|---|---|
| `method` | the method of the request | `a.example and method == POST -> record` |
| `status` | the status of the answer | `a.example and status in 400..499 -> record` |
| `param` | the parameter with this `name`, behind the `?` of the address | `a.example and param("id") == "1" -> record` |
| `request_header` | the header with this `name` in the request | `a.example and request_header("Accept") contains "json" -> record` |
| `response_header` | the header with this `name` in the answer | `a.example and response_header("Server") == "x" -> record` |
| `request_url` | the whole address asked for | `a.example and request_url contains "/ads" -> drop` |
| `request_headers` | all headers of the request | `a.example and request_headers contains "secret" -> drop` |
| `request_body` | what is sent | `a.example and request_body contains "secret" -> drop` |
| `response_headers` | all headers of the answer | `a.example and response_headers contains "secret" -> drop` |
| `response_body` | what is answered | `a.example and response_body contains "secret" -> drop` |
| `messages` | WebSocket messages, both ways | `a.example and messages contains "secret" -> drop` |
| `messages_sent` | WebSocket messages that are sent | `a.example and messages_sent contains "secret" -> drop` |
| `messages_received` | WebSocket messages that come back | `a.example and messages_received contains "secret" -> drop` |
| `anywhere` | all of the request and the answer | `a.example and anywhere contains "secret" -> drop` |

### Functions

From version 2.2 on, in both places. A calculation is a function with its values, or two
numbers with a sign between them. `T` is a text and `N` a number.

| Name | What comes out | Example | Gives |
|---|---|---|---|
| `+` | both numbers together | `2 + 3` | `5` |
| `-` | the first without the second | `2 - 3` | `-1` |
| `*` | the one times the other | `2 * 3` | `6` |
| `divided` | `N` divided `by` a number | `divided(7, by: 2)` | `3.5` |
| `remainder` | what is left when `N` is divided `by` a number, from 0 on | `remainder(7, by: 2)` | `1` |
| `rounded` | the next whole number, `to`: `nearest` (also without it; a half goes away from 0), `up` or `down` | `rounded(3.2, to: up)` | `4` |
| `absolute` | `N` without its minus | `absolute(-3)` | `3` |
| `lowest` | the lower of two numbers | `lowest(2, 3)` | `2` |
| `highest` | the higher of two numbers | `highest(2, 3)` | `3` |
| `number` | the number that `T` says; none if it says no number | `number("42")` | `42` |
| `length` | how many letters `T` has | `length("news")` | `4` |
| `count` | how often a text is in `T`, to the letter | `count("a-b-c", "-")` | `2` |
| `lowercase` | `T` in small letters | `lowercase("News")` | `news` |
| `uppercase` | `T` in capital letters | `uppercase("News")` | `NEWS` |
| `trimmed` | `T` without spaces at its ends | `trimmed(" a ")` | `a` |
| `slice` | the letters `from` one place `to` another, or to the end; -1 is the last | `slice("example", from: 1, to: 3)` | `exa` |
| `item` | `T` divided `by` a text, the one `at` this place; -1 is the last; none if there is none | `item("a/b/c", by: "/", at: -1)` | `c` |
| `replaced` | `T` with another text in place of each that is found | `replaced("a-b", "-", "+")` | `a+b` |
| `joined` | two texts or numbers as one text, with `between` between them | `joined("a", 1, between: "-")` | `a-1` |
| `with_default` | the value, or the second one if there is none | `with_default("a", "b")` | `a` |

### Actions

In policy rules:

<!-- check: connections -->

| Name | What it does | Arguments | Example |
|---|---|---|---|
| `exclude` | leaves it to the other policies: nothing of `drop`, `redirect`, `route`, `set` and `cut` is done | `action`: with `route` only that is stopped, so a `drop` or `redirect` still counts. `sites` and `for`, as for `route` | `a.example -> exclude`<br>`b.example -> exclude(route)` |
| `drop` | blocks it | `sites`, as for `route`. `reply`: `refuse`, or `pretend` that nothing answers. `dns`: lookups are blocked too. `cut`: open connections end at once, which `cut: false` leaves out. `for`: how long it holds. `share`: who else it holds for: `global`, or the name of a device or group | `a.example -> drop(reply: pretend, for: renewed 10m)` |
| `redirect` | connects to another site or address | `to`, and with `else` where to if that fails. `port`: the port there. `sites` and `for`, as for `route` | `a.example -> redirect(b.example else 192.0.2.1, port: 8443)` |
| `route` | sends it through this policy | `sites`: what it is done to, `^` if left out. For other sites it needs `for`. `for` and `share`, as above. `reverse_dns`: an address counts by its own name too | `a.example -> route(for: idle 10m, share: global)`<br>`a.example -> route(b.example, for: renewed 10m)` |
| `cut` | ends the connections that are open now, once, and blocks none | `sites`: to which, `^` if left out | `a.example -> cut(b.example)`<br>`on time(22:00) -> cut(**)` |
| `set` | gives a variable a value | `var`, `to`, `for` | `var open = false`<br>`a.example -> set($open, true, for: renewed 2h)` |
| `prioritize` | says which line counts where two do not go together: the one with the higher number | `number`, from -1000 to 1000 | `a.example -> route, prioritize(10)` |
| `turn_on` | turns a policy on, by the clock or a change of the network | `policy` | `on time(08:00) -> turn_on("Work VPN")` |
| `turn_off` | turns a policy off, by the clock or on a network that the device joins | `policy` | `on time(18:00) -> turn_off("Work VPN")` |

In MITM rules:

<!-- check: interception -->

| Name | What it does | Arguments | Example |
|---|---|---|---|
| `exclude` | keeps the site closed, or with a path leaves those requests as they are | | `a.example -> exclude` |
| `inspect` | opens the site | | `a.example -> inspect` |
| `drop` | blocks the request | | `a.example/ads -> drop` |
| `record` | keeps the request and the answer in Activity | | `a.example -> record` |
| `fake` | answers in place of the site | `body`, `status`, `type` of the content, `header`, `delay`, `encoding` of the body: `text` or `base64` | `a.example/api -> fake("gone", status: 410)` |
| `rewrite` | asks for another address | `to` | `a.example/v1 -> rewrite("/v2")` |
| `replace` | puts another text in place of one | `text`, `to`, `in` | `a.example -> replace("old", "new", in: response_body)` |
| `remove` | takes a text out | `text`, `in` | `a.example -> remove("old")` |
| `append` | adds a text at the end | `text`, `in` | `a.example -> append("<p>hi</p>")` |
| `set_header` | gives a header this value | `name`, `value`, `in` | `a.example -> set_header("User-Agent", "Test")` |
| `add_header` | adds a header beside those there are | `name`, `value`, `in` | `a.example -> add_header("X-Test", "1")` |
| `remove_header` | takes a header out | `name`, `in` | `a.example -> remove_header("Cookie")` |
| `set_field` | changes a field of JSON or Protobuf | `field`, `value`, `in`, `json`: the value is JSON | `a.example -> set_field("user.name", "Bob")` |
| `append_field` | adds to a list in JSON or Protobuf | `field`, `value`, `in`, `json` | `a.example -> append_field("tags", "new")` |
| `remove_field` | takes a field out | `field`, `in` | `a.example -> remove_field("user.age")` |
| `slow` | delays or slows it | `delay`, `speed`, `in` | `a.example -> slow(delay: 2s, speed: 50KB)` |
| `run` | lets an extension change it | `extension`, `on_fail`: `drop` blocks if it gives no answer, `in` | `a.example -> run("clean")` |
| `set` | gives a variable a value | `var`, `to`, `for` | `var n = 0`<br>`a.example -> set($n, 1)` |
| `prioritize` | says which line counts where two do not go together: the one with the higher number | `number`, from -1000 to 1000 | `a.example -> fake("gone"), prioritize(10)` |

`in` says where:

| Action | What `in` can be | Without `in` |
|---|---|---|
| `replace`, `remove` | `request_url`, `request_headers`, `request_body`, `response_headers`, `response_body`, `messages`, `messages_sent`, `messages_received` | `response_body` |
| `append` | the same, but not an address or headers | `response_body` |
| `set_header`, `add_header`, `remove_header` | `request`, `response` | `request`, or `response` if the rule asks for something of the answer |
| `set_field`, `append_field`, `remove_field` | `request`, `response`, `messages`, `messages_sent`, `messages_received` | `response` |
| `slow`, `run` | `request`, `response` | both (`slow` waits only once, before the request), or `response` if the rule asks for something of the answer |

## Easy to mix up

| Word | Here | There |
|---|---|---|
| **group** | `(a.example\|b.example)`: sites written as one | `group("kids")`: devices on a router |
| **list** | `["A: 1", "B: 2"]`: values in a rule | a rule list: rules under a name |
| **time** | the fact `time in 22:00..07:00`: rules count meanwhile | the trigger `on time(22:00)`: something happens once |
| **`!` and `not`** | `!a.example` is a rule of its own and leaves the site out of all others | `not` is part of one rule and says nothing about others |
| **comma, `\|` and `or`** | a comma stands between whole triggers, each with its own condition | `\|` and `or` stand inside one trigger, so the condition behind them counts for all: `\|` between sites or values, `or` between conditions |
| **constant and variable** | `const` never changes | `var` changes while Snake runs |
| **parameter and argument** | the parameter is the name in the `fn` | the argument is what you give it |
| **assignment and `set`** | an assignment is a definition: it makes the variable, with the value to begin with | `set($guests, true)` is an action: it gives the variable another value while Snake runs |
| **fact and action** | a noun, in front of `->`: `status` asks | a verb, behind it: `drop` does |
| **`*`** | alone: every site that this policy takes | in a name: any text up to the next dot |
| **`drop`** | in a policy: no connection at all | in the MITM tab: this request only |
| **`redirect` and `rewrite`** | policy: connects to another site or address | MITM tab: asks for another path or address |
| **version line and header** | `@rules 2.1`, above all rules | a header of a request or an answer, as `User-Agent` |

## What it was called in version 1

| Version 1 | In Hiss |
|---|---|
| command (`drop:`) | action |
| option (`[ttl=10m]`), part (`;to:new`) | argument (`for: renewed 10m`), condition (`method == POST`), or trigger (`on lookup(...)`) |
| target | site, address, or the fact `app(...)` |
| expression (`or:( )`, `and:( )`) | `or` is a choice; `and` joins conditions |
| branch (`then:`, `else:`) | block |
| session | kept decision |
| tag (`app[tag=web]`) | constant |
