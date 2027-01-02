# Hiss, version 2 of the rule language (proposal)

What each part is called is in the [glossary](GLOSSARY.md).

The language of today stays as version 1. Every example here is read by
`doc_test.go`, so it is a rule that works.

## One shape: trigger -> action

```
 on connect(example.com) and port == 443  ->  drop(reply: pretend)
 ───────────┬─────────── ───────┬───────      ─┬── ───────┬──────
         trigger            condition        action    argument
```

Most rules start when an app connects, so that goes without saying: a site alone
is short for `on connect(...)`, or for `on request(...)` in the MITM tab.

<!-- check: connections -->

```
example.com and port == 443 -> drop        # the same rule, short
```

Without `->` a line does what its place is for: a policy routes the site, the
MITM tab opens it. `!` in front of a line leaves the site out, for every trigger.

### Triggers

| Trigger | It starts when | What can be done |
|---|---|---|
| `on connect(SITE)` | an app connects; meant when a policy rule names none | everything but `turn_on` and `turn_off` |
| `on lookup(SITE)` | an app looks the name up | `set` and `cut`; `route` and `drop` with `for:` |
| `on time(22:00)` | the clock comes to this time of day | `set`, `cut(SITES)`, `turn_on` and `turn_off` |
| `on join("NAME")`, `on leave("NAME")` | the device changes its network; without a name: any network | `set` and `cut(SITES)`; from version 2.1 on also `turn_on`, and with `on join("NAME")` also `turn_off` |
| `on request(SITE)` | a request is sent; meant when a MITM rule names none | everything in the MITM tab |

An answer has no trigger of its own: a rule that asks for `status` or
`response_body` waits for it.

<!-- check: connections -->

```
var home = false

on join("Home")  -> set($home, true)
on leave("Home") -> set($home, false)

on lookup(cdn.example) -> route(for: renewed 10m)
on connect(nas.example) and not $home -> drop
```

### By the clock

<!-- check: connections -->

```
var night = false

on time(22:00) -> set($night, true), turn_on("Work VPN")
on time(07:00) -> set($night, false)
on time(08:30) and weekday in (sat|sun) and network("Home") -> turn_off("Work VPN")

$night and games.example -> drop
```

- `turn_on("NAME")` and `turn_off("NAME")` do what the switch of a policy in the app
  does, and it stays so until someone or another rule changes it. Only the clock and,
  from version 2.1 on, [a change of the network](#when-the-network-changes) can start
  them, and they stand in a policy's own rules: Snake refuses them in a rule list. If two
  lines for the same minute do both, the policy is on.
- The rules of a policy that is off do nothing, so a policy cannot turn itself on
  again. Put such lines in another one that stays on.
- To have rules count at some times only, `time in 22:00..07:00` is simpler: it needs
  no variable, and is right from the first moment.
- A time that passes while the device sleeps is caught up on when it wakes, for a day
  at most, in the right order. `time`, `weekday` and `night_of` are those of the missed moment,
  `network(...)` is where the device is when it wakes. While Snake is not running
  nothing is noted: what passes then is left out, and what `set` changed before is
  forgotten, as for every `var`.
- The time of day is that of the device. When the clocks change, a time that is left
  out comes an hour earlier or later, and one that comes twice counts once. On a
  journey to another time zone a time can be left out, or come twice: `time in ...`
  is right there too.
- What `set` changes by the clock counts for every device, until one of them sets the
  variable itself.
- Nothing repeats every few minutes: write each time down.

### When the network changes

From version 2.1 on a policy can be turned on and off where the device comes onto a network
or leaves it. In another policy than "Work VPN":

<!-- check: connections -->

```
@rules 2.1
on join("Home")  -> turn_off("Work VPN")
on leave("Home") -> turn_on("Work VPN")
```

- `"Home"` is the name that you gave a router with Snake that is saved in the app, not the
  name of a Wi-Fi. The app knows it by its key, so another network called "Home" is not
  "Home".
- From one network to another `leave` comes first, then `join`. If both are about the same
  policy, it is on.
- While it is not known yet where the device is, as after a start, a policy that such a line
  could turn on counts as on.
- If Snake was not running, it remembers the last network, and `leave` and `join` start when
  it runs again.
- `turn_off` needs the name of the network, and does not go with `on leave`: to be on a
  network has to be proven, but to leave it takes only silence, and whoever keeps your router
  from answering could turn your VPN off. For the same reason `on leave` does not turn on a
  policy that goes out directly. Keep that in mind with the clock too: `not network("Home")`
  is also true while the router does not answer, so do not let `turn_off` depend on it.
- A policy does not turn itself off, as it could not turn itself on again.
- A router joins no network, so it refuses such lines.

### Several triggers, several actions

A comma stands between triggers and between actions. Any of the triggers starts
the line, and each of the actions is done.

<!-- check: connections -->

```
var seen = false

ads.example, (track.example and port == 443), on lookup(cdn.example)
  -> drop(for: renewed 10m), set($seen, true)
```

- A condition belongs to its own trigger: port 443 counts for `track.example` only. From
  version 2.2 on it stands in parentheses with it, as nobody reads `a.example, b.example and
  port == 443` in one way only. For both sites it is `a.example|b.example and port == 443`.
- Triggers of different kinds may share a line. Each action must make sense for
  every one of them, or the line is refused.
- The actions are done from left to right. Two that cannot both be done, such as
  `drop` and `route`, are refused when saving.
- No `port`, `protocol` or `extension(...)` is known on a lookup, and nothing of a
  connection on `join`, `leave` and `time`: a rule that asks for it there is refused.
- When two triggers of a line fit the same connection, the line is done once.
- When another line decides the connection instead, the line's `set` is still done.
- `!` takes one site or group: `!(a.example|b.example)`. With a name that has to be exactly
  the same it is `!=nas`.

## Version 1 and 2 side by side

### Policy rules

<!-- pairs: connections -->

| Version 1 | Version 2 |
|---|---|
| `example.com` | `example.com` |
| `!bank.example` | `!bank.example` |
| `drop:ads.example` | `ads.example -> drop` |
| `drop[type=pretend]:ads.example` | `ads.example -> drop(reply: pretend)` |
| `drop[blockDNS=true]:ads.example` | `ads.example -> drop(dns: true)` |
| `drop:or:(ads.example, track.example)` | `(ads.example\|track.example) -> drop` |
| `drop:and:(~ads, not:ok.example)` | `~ads and not ok.example -> drop` |
| `redirect:old.example;to:new.example` | `old.example -> redirect(new.example)` |
| `route[ttl=10m]:cdn.example` | `cdn.example -> route(for: idle 10m)` |
| `route[matchReverseDNS=true]:**.example.com` | `**.example.com -> route(reverse_dns: true)` |
| `route[ttl=10m;onlookup=true]:cdn.example` | `on lookup(cdn.example) -> route(for: renewed 10m)` |
| `cidr:203.0.113.0/24` | `203.0.113.0/24` |
| `drop:asn:13335` | `AS13335 -> drop` |
| `app:name:curl` | `app("curl")` |
| `app:(name:curl):example.com` | `app("curl") and example.com` |
| `extension:pick;is:work` | `extension("pick") == "work" -> route` |
| `if:video.example;then:route:**.cdn.example;else:drop:**.cdn.example` | `if connected(video.example) { **.cdn.example } else { **.cdn.example -> drop }` |

### MITM rules

<!-- pairs: interception -->

| Version 1 | Version 2 |
|---|---|
| `example.com` | `example.com` |
| `drop:example.com/ads` | `example.com/ads -> drop` |
| `drop:example.com;text:secret` | `example.com and anywhere contains "secret" -> drop` |
| `drop[in=upload;part=headers]:example.com;text:secret` | `example.com and request_headers contains "secret" -> drop` |
| `record[regex=true]:example.com;text:id=\d+` | `example.com and anywhere matches /id=\d+/ -> record` |
| `replace:example.com;text:old;to:new` | `example.com -> replace("old", "new")` |
| `replace:*;text:old;to:new` | `* -> replace("old", "new")` |
| `remove:example.com;text:old` | `example.com -> remove("old")` |
| `append:example.com;body:"<p>hi</p>"` | `example.com -> append("<p>hi</p>")` |
| `header:example.com;set:"User-Agent: Test"` | `example.com -> set_header("User-Agent", "Test")` |
| `replace:example.com;field:user.name;to:Bob` | `example.com -> set_field("user.name", "Bob")` |
| `fake[status=404]:example.com/api;body:"not here"` | `example.com/api -> fake("not here", status: 404)` |
| `rewrite:example.com/v1;to:/v2` | `example.com/v1 -> rewrite("/v2")` |
| `slow[delay=2s;speed=50KB]:example.com/video` | `example.com/video -> slow(delay: 2s, speed: 50KB)` |
| `drop[method=POST;param="id=1"]:example.com` | `example.com and method == POST and param("id") == "1" -> drop` |
| `drop[status=4xx]:example.com` | `example.com and status in 400..499 -> drop` |
| `extension:example.com;run:clean` | `example.com -> run("clean")` |

### Converting

`hiss convert` (package `convert`) writes rules of version 1 in Hiss. A test
compares what both decide for random lists. It tells of each rule that changed,
and one that has no form in Hiss stays as a comment. What is not the same:

| In version 1 | In Hiss |
|---|---|
| `extension:pick;is:work`: the answer `block` also blocks | a second line says so: `extension("pick") == "block" -> drop` |
| a rule for a session that does not say how long: the settings do | counts while it fits, or `-session 10m` writes the time |
| of several `if:`, `route:` and `drop[ttl=...]:` rules for one lookup the last counts | `drop` comes before `route` |
| `ttl=-1`: from the first lookup on for ever | always counts; with `set=toggle` a `var` that a lookup switches; none in an `if:` |
| `route[ttl=10m]:`, `drop[ttl=10m]:`: from the lookup on | from the first connection on; written with `on lookup(...)` from the lookup on |
| `set=off`, `ttl=-1` with `share=` | no form |
| apps and sites in one policy: those sites from those apps | `if app(...) { ... }` around the sites |
| two rules for the very same: the stronger one counts | the other one is a comment, as Hiss takes it for a mistake |
| `app[tag=web]:...` | `const web = app(...)`, and `$web and example.com` |
| an `if:` also takes the sites that it asks about | a line of its own for each, so a lone `*` in the MITM tab has them too; they are left out of what a `drop` in an `if` blocks, but for aliases |
| `finally:` | in both parts of the `if`, but for sites that the part before has |
| `*` behind a command of the MITM tab: the sites that other lines open | `const opened = ...`, as `*` is also what the policy takes |
| a lone `*` in the MITM tab of a policy that has `**`, `*.*` or `not:x.example` alone in its rules: every website, or all but that | those name no site: write `**` in the MITM tab too |
| `not:` in `route:` and `if:` rules goes by each name of a site by itself | leaves out a site if one of its names, also an alias, fits |
| a lone `*` in a policy's rules: names without a dot | `/^[^.]*$/` |
| `part=url` and `part=headers` go by what rules above made of the request | they go by the request as the app sent it |
| of a `record:` and a `drop:` the one that finds something first ends it | both are done |
| `part=message` of an extension | no form |
| `example.com/ads -> drop`, Hiss without `@rules 2` above it: only the name was read | stays as a comment, and is told as not converted |

### On a router

The firewall of a router goes by addresses, which it learns when a device looks a
name up. It does not see more of a connection, so a policy there can do what version 1
could, written in Hiss (`convert.ForRouter`). Snake says what is wrong with every other
rule when it is saved, and never leaves a part of one out.

| Rule | On a router |
|---|---|
| sites, addresses, `AS13335`, `!SITE`, `drop`, `redirect` | yes |
| `redirect` with `else` | no: a router only says where a name leads, so it does not learn that a connection failed |
| `redirect` with `port:` | yes: it moves every port, UDP too. The router goes by the address: while a device is led there, it goes to the new port for every site at that address. All redirects to one place need the same port |
| `for:`, `share:`, `reply:`, `dns:`, `reverse_dns:`, `on lookup(...)` | yes; `for:` with names only. What of it goes there says [How long something lasts](#how-long-something-lasts) |
| `~ads and not ok.example -> drop` | yes |
| the same with `route` | with `for:`. Without it write `!ok.example` in a line of its own |
| `connected(a.example)` | yes, if `a.example` has a line of its own, and no `drop` with `connected(...)` can have that site. It holds as long as the sessions of the router when `for:` does not say |
| `prioritize(N)` | between lines for names: it lifts a `route` above a `drop`, or one `redirect` above another. Where two lines can meet that it cannot decide between, Snake says so: a line for an address, or one with `for:`, `connected(...)`, `extension(...)` or a variable; `redirect` above `drop`, or `route` above `redirect`. At most 8192 pairs of lines, and 512 for one `drop` |
| `extension("pick") == "work" -> route` | yes, by itself. The answer `block` always blocks |
| `const`, `fn`, `if` and `else` | yes, around all of these |
| `port`, `app(...)`, `network(...)` | no: the router does not see it |
| `protocol` | in the MITM tab, where it is always `tcp` |
| `device(...)`, `group(...)` | no: choose the devices in the policy |
| `time`, `weekday`, `night_of` | yes, by the clock of the router. What changes at a minute counts from then on, also for connections that are open. The rule also names a site. Until the clock is set, each of these conditions counts as if its rule could fit: a `drop` blocks, a `route` takes, a `redirect` blocks its site, and `!` leaves nothing out. Nothing with such a condition is remembered (`for:`) then. Where the router cannot carry out lines for different times together, the policy blocks everything until the clock is set. At most 100 different conditions, and fewer with very many lines |
| `on time(...)` | with `turn_on` and `turn_off`, for the router's own policies, and with `set` and `cut`, for every device; not before the clock is set. What such a line asks of a variable is what the clock set it to, not a device |
| `cut` | when a device looks the site up, as for `set`, and with `on time(...)` |
| `set` | when a device looks the site up, also in a line for connections, as the router does not see which name a connection is for. So the line names a site, and it asks neither `connected(...)` nor `extension(...)`. A site that the device still remembers sets nothing |
| a condition on a `var` | with `drop` and `route`, beside the sites: `chat.example and $work -> drop`. Each device has values of its own. A new value counts for the next connections, also to sites that the device looked up before, but for a site that a `redirect` leads elsewhere: there it counts from the next lookup. Not in the line of a `redirect` itself: a device remembers where a name leads |
| `*` alone in a policy's rules | no |
| everything else in the MITM tab, but not `connected(...)` | yes |

Of several `drop` lines for one site a router does not always take the `reply:` and `dns:`
that [count](#which-rule-wins). The site is blocked in any case.

A device's site can be an alias of another one. There version 1 goes on as it did: in a
`route` with `for:` or `connected(...)` each name counts by itself, so an alias of what
`not` leaves out is still taken; and an alias of a site that `connected(...)` asks for is
not blocked by a `drop` with `connected(...)`. A `drop` with `for:` that asks
`connected(...)` or is `on lookup(...)` can end earlier when a site has several names
that different rules are for. In version 2.1 `prioritize` only counts where
both lines are for the same name: if `shop.example` has the alias `cdn.example`, and there
are `shop.example -> drop` and `cdn.example -> route, prioritize(1)`, it stays blocked.

## Sites

All forms of version 1 stay as they are, groups too. In a text, as in
`site("...")`, there is no group.

<!-- check: connections -->

```
example.com                  # the name and everything below it
=example.com                 # only this name
.example.com                 # only what is below it
*.example.com                # * is any text up to the next dot
**.example.com               # ** is any text
~ads                         # every name with "ads" in it
/^cdn\d+\./                  # a regular expression
(a.example|b.example)        # one of them
(www|api).example.com        # several names, up to 100 in a group
example.(com|org)
=(www|api).(a|b).example     # also exactly these, and several groups
~(ads|track)
(10.0.0.0/8|AS13335|a.example)    # addresses too: each one as if it stood alone
```

Addresses go in policy rules only. The MITM tab opens sites by their names, and refuses
an address or a network number.

How to tell what a word is:

| It looks like | It is |
|---|---|
| it has a dot or a sign: `example.com`, `~ads`, `=nas` | a site |
| a plain word: `port`, `method` | something the language knows |
| `$` in front: `$guests` | a name that these rules made |

A device called `nas` is `=nas`; `nas` alone is refused. No `const`, `var` or `fn`
can have the name of a fact or an action.

### The two stars

Alone, `*` and `**` are constants of the language. They go wherever a site goes
and cannot be defined anew. Inside a name or a path a star is a wildcard.

| Constant | It stands for |
|---|---|
| `**` | every website |
| `*` | every site that this policy takes or leads elsewhere by its rules, or that its MITM tab names |

`*` has this one value everywhere. It does not have what the policy only blocks,
what a condition only asks about, as `connected(a.example)`, and what `!` leaves
out. `**` in another rule names nothing. Version 1 has two values: alone on a line
of the MITM tab `*` is what the policy's own rules take or lead elsewhere, and
behind a command what other MITM lines open. `**` is every website in both.

<!-- check: interception -->

```
*                                   # open every site that this policy takes
* and method == POST -> record
**/ads -> drop                      # on every website
```

## Constants, functions and variables

<!-- check: connections -->

```
const browsers = app("/Applications/Safari.app") or app("Google Chrome*")
const break    = 10m

fn ads_of(name: site, word: text = "ads") = **.$name and ~$word
fn quiet(time: duration) => drop(reply: pretend, for: renewed $time)

ads_of(news.example) -> quiet($break)
ads_of(shop.example, word: "promo") -> drop
$browsers and games.example -> drop
```

`drop(reply: pretend)` is a call. Where nothing has to be given the parentheses can be left
out, which is an **implicit call**: `-> drop` is `-> drop()`, and the same goes for a `fn`
without parameters, or with a default for each. `-> redirect` alone is refused, as it has to
know where to. A name that is given to
something, as `pretend` here, is a word and no call, also if a `fn` has that name.

A `const` never changes. A `fn` has a type for each of its values and only works
out an answer: a site, a condition, or the name of what to do. It does nothing by itself. A `var`
changes while Snake runs, for each device, and stays of the type it began with:

<!-- check: connections -->

```
var guests = false

on lookup(switch.example) -> set($guests, not $guests)    # each lookup switches it
door.example -> set($guests, true, for: renewed 2h)

if $guests {
  bank.example -> drop
  nas.example  -> drop
} else {
  nas.example
}
```

### Several things

From version 2.2 on each sign for "several" means one thing:

| Sign | It means | |
|---|---|---|
| `,` | a rule for each; also between arguments and actions | `a.example, b.example -> drop` |
| `\|` | any of these sites or values | `(a.example\|b.example) and port == (80\|443)` |
| `[ ]` | all of these, in this order | `header: ["A: 1", "B: 2"]` |
| `or` | one of these conditions has to fit | `a.example or app("Slack")` |

- `|` makes one site or value out of several, so it comes before all else:
  `not a.example|b.example and port == 443` is `not (a.example|b.example) and port == 443`.
  Parentheses around it are only needed where something is glued to it, as `(www|api).example.com`.
- `x == (a|b)` is so if `x` is one of them, and `x != (a|b)` if it is none of them. A range goes
  with `in`: `status in (404|500..599)`. `contains` and `matches` take several too.
- A function is called once for each of several values, see below, so `!=` is refused for a
  parameter that takes several: write `==` there and `not f(80|443)`. The same
  goes for a `not` in it: `not port == $n` there is so for every port.
- A `const` can stand for several: `const web = (80|443)`. Whether these are sites or values
  is known where it is used.
- At most 1000 sites or values stand between `|`.
- Refused, each with the form that is meant: `or` between two sites, `[80, 443]` for any of
  these, and a comma beside an `and` without parentheses.

Version 2.1 writes `port in [80, 443]` for any of these, and takes `or` between sites and
`a.example, b.example and port == 443`. Changing a text to 2.2 writes all of it anew.

### One of several values

From version 2.1 on `FUNC("A"|"B")` is `FUNC("A") or FUNC("B")`, so `not FUNC("A"|"B")` is neither of them.
`app`, `device`, `group`, `network`, `connected`, `on join` and `on leave` take several:

<!-- check: connections -->

```
const shops = (a.example|b.example)
var safe = false

on join("Home"|"Office") -> set($safe, true)
bank.example and not network("Home"|"Office") -> drop
games.example and app("Steam"|"Epic Games") and connected($shops) -> drop
```

With several arguments each goes with each: `app("A"|"B", folder: "/x"|"/y")` are four.
One fact stands for 100 at most. What gives a value to compare (`param`,
`request_header`, `response_header`, `extension`), an action and `on time` take one.

A parameter of a `fn` takes what its type says. The function is called once for each of
several values, so `f("A"|"B")` is `f("A") or f("B")` for it too:

| Type | It takes | |
|---|---|---|
| `text` | one | `f("A")` |
| `text?` | one, or nothing | `f("A")`, `f(none)`, `f()` |
| `text[]` | one or more | `f("A"\|"B")` |
| `text[]?` | one or more, or nothing | `f("A"\|"B")`, `f(none)`, `f()` |
| `site<>` | one or more sites or addresses, tried in this order | `f(x.example)`, `f(x.example else y.example)` |
| `text?[]` | one or more, each of which can be nothing | `f("A"\|none)` |
| `text?[]?` | the same, and it can be left out | `f("A"\|none)`, `f()` |

<!-- check: connections -->

```
fn busy(sites: site[]) = connected($sites)
fn either(a: text, b: text? = none) = app($a|$b)

x.example and busy(a.example|b.example) -> drop
y.example and either("Steam") -> drop
```

- This goes for every type but `condition`: several of them are one, joined with `or`. A
  function that says what to do takes one value each.
- What can be left out says what it then is: `b: text? = none`. A parameter has no name
  that a `const`, `var` or `fn` has.
- Of several values, those that are `none` are left out. A fact that has none left is
  refused: `app(none)` is never any app, and `not network(none)` is never always so.
- An argument of an action that is `none` counts as left out: `drop(for: none)`.
- `none` is refused in a comparison, inside a text or a name, and as a site.

### What a function gives, and its types

From `@rules 2.2` on a function can say what comes out of it, behind its `)`. If something
else does, that is told where the function is written, used or not:

<!-- check: connections -->

```
@rules 2.2
fn below(name: site): site = **.$name
fn nap(): duration = 10m
fn quiet(time: duration = 10m) => drop(reply: pretend, for: renewed $time)
fn one_of<T: text|number>(x: T, a: T, b: T): condition = $x == $a or $x == $b

below(a.example) -> quiet(nap())
b.example and one_of(port, 80, 8080) -> drop
```

- What a function does stands behind `=>`. Up to version 2.1 that was `= ->`.
- A `site` can also be a group of sites. A `text`, `number`, `duration`, `speed`, `time` or
  `boolean` goes wherever such a value goes: in the parentheses of an action, in a comparison,
  in `set`. Only a calculation needs no type for that.
- `<T>` names a type that is found from what is given, and is the same one each time:
  `one_of(1, "a", "b")` is refused. Behind the `:` stands what it can be, else it can be
  every type. It begins with a capital letter, and is never written in a call.
- `text|number` can also stand at a parameter.
- The function is checked for every type that it can have, so `$a == $b` needs
  `<T: text|number>`: two sites cannot be compared.

### The rules of a rule list

A policy can have all rules of a rule list. From `@rules 2.2` on its text can say so, and where:

<!-- check: connections -->

```
@rules 2.2
use list "Ads"
if app("Slack") {
  use list "Work sites"
}
```

- In an `if` the rules of the list for connections and lookups count only while the `if` does,
  also those with `!`.
- Its names, its rules without a connection, as `on time(08:00)`, and its `@place mitm` block
  count as if the line stood in no `if`.
- The `if` can ask for the app, the device, the port and the like, but not for a site: the
  sites are those of the list.
- Several lines for one list in several blocks: it counts where one of them does.
- The line stands in the rules of a policy, outside of `sequence { }`. A rule list cannot
  bring in another one.

### Names of an extension

An extension can add functions and triggers to the rules. From version 2.1 on a `use`
line says which of them a text uses, and from which extension:

<!-- check: connections -->

```
@rules 2.2
use over_limit, risk as danger, lesson_done from extension "Kids time"
var bonus = false

on lesson_done("maths"|"art") -> set($bonus, true, for: renewed 1h)
games.example and over_limit(60, on_fail: drop) and not $bonus -> drop
chat.example and danger(5) > 7 -> drop
```

| | |
|---|---|
| Where it stands | above the first rule of the text, or of its place block; its names count in the whole text, with `local use` only in [that block](#where-the-rules-go) |
| `as` | gives a name that is taken already another one here |
| A function that answers with yes or no | is a condition by itself: `over_limit(60)` |
| One that answers with a number or a text | is compared: `danger(5) > 7` |
| Several values | `f("A"\|"B")` is `f("A") or f("B")`, if the type of the parameter says so |
| `on_fail: drop` | without an answer the connection is blocked |
| A trigger | starts rules of a policy that only `set`. `on lesson_done` is for any text, `on lesson_done("maths")` for exactly this one. If both give one variable different values, one of them needs `prioritize` |

- No answer is neither yes nor no, as all that is not known (see below).
- A function can be asked when an app connects, and in the MITM tab. At a lookup, on `join`,
  `leave` and `time`, and behind a trigger of an extension there is nothing to ask about.
- What it answers goes in a condition, and can be given to nothing: an extension never says
  where traffic goes.
- A text is not saved if the extension is not there, declares no such name, or takes other
  values. If that changes later, only the rules that ask for it have no answer.

## Texts

| Text | What it is |
|---|---|
| `'...'` | taken exactly as it stands: for Windows paths and other plain text |
| `"..."` | puts in what `$name` or `${name}` stands for, and knows the signs below |

| In `"..."` | It gives |
|---|---|
| `\"` `\'` | a quotation mark |
| `\\` | a backslash |
| `\$` | a dollar sign; one that no letter follows, as in `"$5"`, needs no `\` |
| `\n` `\t` `\r` | a new line, a tab, a return |

Anything else behind `\`, and a `$name` that does not exist, is refused. A text
with `'` in it goes in `"..."`. Sites, paths and conditions need no escapes.

<!-- check: interception -->

```
const who = "Ann"
var visits = 0

shop.example -> replace('C:\old\$name', "Hello $who")
shop.example/hello -> fake("$path was asked for, $visits times before")
```

In what an action writes, `$url`, `$host`, `$path`, `$query` and `$method` are the
parts of the request (`vars=true` in version 1), and a `var` is what it is at that moment,
also if the same request has just set it.

In a path `*` is a wildcard. For the sign itself ask for the address as a text:

<!-- check: interception -->

```
shop.example and request_url contains '/a*b' -> record
```

## Conditions

<!-- check: connections -->

```
games.example and time in 22:00..07:00 -> drop
work.example and weekday in (sat|sun) -> drop
(mail.example|chat.example) and not network("Home") -> route
example.com and port == 8443 and protocol == tcp -> drop

if connected(video.example) {
  **.cdn.example -> route(for: idle 10m)
}
```

<!-- check: interception -->

```
shop.example/api/*/orders and method in (POST|PUT) -> record
shop.example and response_header("Content-Type") matches "text/html*"
  -> replace("Buy", "Look"), append("<p>changed</p>")
(a.example|b.example)/old -> fake("gone", status: 410)
```

- `in` takes several values, a range or both: `(400..499|503)`; in version 2.1 `[400..499, 503]`. A range of times can go
  past midnight; any other goes from the lower to the higher.
- `night_of == fri` is the night that begins on Friday: from noon on Friday to noon on
  Saturday. So `night_of == fri and time in 22:00..07:00` holds on Saturday at 01:00, and not
  on Friday at 01:00. `weekday` is the day on the calendar. In version 2.1 it is refused
  together with a range of times that goes past midnight, as nobody can see which day is
  meant, and `night_of` is refused with a time that noon is in. Version 2 has no `night_of`,
  and there `weekday == fri and time in 22:00..07:00` means Friday before 07:00 and from 22:00.
- `matches` takes a text with `*` or a `/regular expression/`, `contains` a text.
  `<` and `>` go with numbers and times. Anything else is refused.
- `param("id")` alone asks whether it is there. When it is not, only `!=` holds.
- `!=` is the same as `not ==`: of several headers with one name, none is that.
- A path is known only in the MITM tab. In a policy a site with a path is refused.

### Calculating

From version 2.2 on a value can be worked out of others:

<!-- check: both -->

```
@rules 2.2

@place mitm {
  const limit = 10 * 60
  var visits = 0

  shop.example -> set($visits, $visits + 1)
  shop.example and $visits > $limit -> drop
  shop.example and length(request_url) > 2000 -> drop
  shop.example and item(lowercase(request_url), by: "/", at: -1) == "ads" -> drop
  shop.example and number(response_header("Content-Length")) > 1000000 -> record
}
```

- `+`, `-` and `*` stand between two numbers, with a space on both sides: `$n-1` would be a
  name. `*` together with `+` or `-` needs parentheses, as in `($a + 1) * 2`.
- The functions are in the [glossary](GLOSSARY.md#functions). A `fn` can be a calculation
  too: `fn twice(n: number) = $n * 2`. Such a `fn` also takes what changes, as in
  `twice(status)`, but one value only: not `text[]`.
- It goes on the left of a comparison, in `set(...)`, and in another calculation. What is known
  when saving, as `10 * 60`, goes wherever a number or a text does, also in a list and as the
  first value of a `var`. To compare two that
  change, write `$a - $b > 0`. To write what was worked out into a text, give it to a variable
  first.
- It can ask for what is a number or a text: not for a day or a time, nor for the contents of a
  body or a message, nor for what an extension answers, as that can calculate by itself.
- If a value is not there, as a header that was not sent, nothing comes out: then only `!=`
  holds, and `set` leaves the variable as it is. `with_default(request_header("X-Id"), "none")`
  says what it is instead. What is not known yet stays not known.
- Of several headers with one name each is worked out, and one of them is enough for a
  comparison. `set` takes the first.
- `set($n, $n + 1)` adds to what `$n` is at that moment, so that two requests at once count
  twice. All other values are those from before the match, as in every rule.
- What a variable keeps of a request is written so that it is safe in a page, as `"$path"` is:
  a space is `%20` then, and `&` is `&amp;`. In `joined` and `with_default` a text of the rules
  themselves stays as you wrote it, except a `&` with nothing, or only letters, digits and `#`, between it and the end of a text
  that `joined` gets. The
  other functions mix the two, so there all of the result is written that way, and with a
  variable in it every `&` is. In `set`, a function gets a `&` that was kept as one sign; a
  comparison gets the text as it was kept. What a policy rule works out keeps its spaces.

## What a policy's rules remember and do not know

- `for: renewed 10m` keeps what a rule decided for that site at its address, for the device
  (`share:` says who else). [How long something lasts](#how-long-something-lasts) says when
  the time starts.
- What is remembered counts as if its rule still fitted, in the same order: a kept
  `drop` before a `redirect` before a kept `route`. It counts only for sites and
  apps that the rule is for. A line with `!` ends it, and so does a change of the
  rule, or of an `if` or `const` that it uses.
- An app asks for the IPv4 and the IPv6 address of a name at once. For
  `set($n, not $n)` lookups of a name within two seconds are one.
- A lookup is asked where the connections to the name may go. A rule that routes the
  site counts for it even while its `port` or `connected(...)` does not fit.
- While something is not known, such as the network, a rule that asks for it and
  blocks does block, and one with `!` leaves nothing out. For a line with `!` the
  address of a lookup, a list of addresses that is not loaded and an extension that
  fails are not known either.
- For other rules an extension that fails has said nothing. If it could have routed
  the connection, that takes the more protected way. With `on_fail: drop` it is
  blocked. Capital letters do not count in what an extension says.
- After a `redirect`, a `drop` for addresses goes by the new address too, also by one
  that a line with `!` leaves out, and by the new port if there is one.
- `AS13335` fits nothing until its list of addresses is loaded; the app says so.

### How long something lasts

What a rule does ends with its connection, unless the rule says longer with `for:`. A
variable keeps its value until it is set again. `for:` takes a **lifetime**: a length of
time with the word for when it starts, or `forever`.

```
opens:     ●─────●──────●═══╗ the last one closes
fixed      ├──35m──┤
renewed    ·     ·      ├──35m──┤
idle       ·     ·          ├──35m──┤
```

| | The time starts | Goes with |
|---|---|---|
| `fixed 35m` | the first time, and nothing makes it longer. Once it is over, the next time is a first one again | `route`, `drop`, `set` |
| `renewed 35m` | again each time: at every new connection to the site, also one that is blocked. Behind `on lookup` at every lookup, and for `set` each time it is done | `route`, `drop`, `set` |
| `idle 35m` | once no connection to the site is open any more | `route` |
| `forever` | | all |

<!-- check: connections -->

```
@rules 2.2
var tries = 0
fn rest(time: lifetime = renewed 10m) => drop(reply: pretend, for: $time)

video.example             -> route(for: idle 10m)
on lookup(cdn.example)    -> route(for: renewed 1h)
ads.example               -> rest
games.example             -> set($tries, $tries + 1, for: fixed 1h)
games.example and $tries > 5 -> rest(fixed 2h)
```

- A time without its word is refused: `for: 10m` does not say when it starts.
- `fixed` counts from the first time of that action, whatever value `set` gives each time. So
  `$tries` above counts the connections of one hour, and then begins again. If another action
  sets the variable in between, a new time starts.
- Behind the word can stand a name or a function for the length of time, as in
  `for: renewed $time`. If that is `none`, the `for:` counts as left out.
- Before version 2.2 a time had no word. It meant `idle` for a `route`, and `renewed` for
  `drop`, for `set` and behind `on lookup`. The change to 2.2 writes these words.
- On a router a `route` takes `idle`, or `renewed` behind `on lookup`, and a `drop` takes
  `renewed`.

### What is open when a drop starts

A `drop` can begin to fit while a site is connected: the clock comes to a time, a variable changes,
the device comes onto another network, or you save the rule. Then the connection ends at once.

<!-- check: connections -->

```
@rules 2.2
games.example and time in 22:00..07:00 -> drop
call.example and time in 22:00..07:00  -> drop(cut: false)
```

```
                    22:00
games.example  ●──────┤ ended, and new ones are blocked
call.example   ●──────┼──────────● goes on until it ends by itself
                      │ new ones are blocked
```

- `cut: true` is what counts without it. If one of two lines for a site says it, that counts.
- What Snake does not know for sure, as an answer that an extension has not given, blocks new
  connections and ends none. Where a policy and a list say different things, what
  is open ends only if both say so.
- In the apps, rules before version 2.2 leave open what is open. A router ends it in every version.

### Ending connections once

`cut` ends the connections that are open when its rule starts. It blocks nothing, so an app can
connect again at once.

<!-- check: connections -->

```
@rules 2.2
login.example   -> cut(media.example)
on time(22:00)  -> cut(games.example|chat.example)
on join("Home") -> cut(**)
```

```
                 login.example opens
media.example  ●──────┤ ended      ●─────────● the app connects again
login.example         ●───────────────────────● goes on
```

| You write | What ends |
|---|---|
| `a.example -> cut` | the other connections to the same site |
| `a.example -> cut(b.example)` | those to `b.example` |
| `a.example -> cut(^\|b.example)` | both |
| `(a.example\|b.example) -> cut(^^)` | those to all sites that the trigger names |
| `cut(**)` | those to all sites, but not to an address without a name: for these write `**\|0.0.0.0/0\|::/0` |

- The connection that starts the rule goes on, and so do others to its site that opened in the
  last two seconds, as an app opens several at once.
- It counts for the device that started the rule. By the clock it counts for all devices that the
  policy is for.
- The clock, a change of the network and a trigger of an extension have no site: say which.
- It ends connections of every app that the policy is for, also those that another policy takes.
- It has no `for:`. To keep a site closed write `drop`, which [ends what is open](#what-is-open-when-a-drop-starts) too.
- Where a connection is UDP (calls, HTTP/3), what it still sends is refused for a minute, as
  nothing else tells the app that it ended.
- A moment of the clock that the device slept through ends nothing.

### What an action is done to

`route`, `drop`, `redirect` and `exclude` are done to the site that started the rule. They take
other sites too:

<!-- check: connections -->

```
@rules 2.2
login.example        -> route(video.example, for: renewed 1h)
shop.example         -> route(^|pay.example, for: renewed 10m)
a.example|b.example  -> route(^^, for: renewed 10m)
game.example         -> drop(chat.example, for: fixed 1h)
old.example          -> redirect(new.example, sites: older.example, for: renewed 10m)
bank.example         -> exclude(sites: ads.example, for: renewed 10m)
```

```
login.example   ●                        starts the rule
video.example   ·  ├── routed for 1h ──┤
```

| | Is called | Stands for |
|---|---|---|
| `^` | the trigger site | the one site that started the rule. It goes without saying: `route` is `route(^)` |
| `^^` | all trigger sites | every site that the trigger names, whichever of them started the rule |
| `a.example` | | a site, an address, a network, a group or a name of yours, with `\|` between several |

- What `exclude` is for other sites counts although the first one is left out too, as with
  `exclude(sites: ^|b.example, for: renewed 10m)`.
- In `a.example, b.example -> ...` the comma makes two rules, so `^^` is one site in each.
  What is behind `not` is left out of `^^`. What starts the rule without being named, as an app in
  `a.example or app("Slack")`, still has the action done to it that once. If the trigger names no site, as `app("Slack")`,
  `^^` is refused.
- Other sites need a `for:`: what started the rule is over at some time, and theirs is not.
  It is `renewed`, `fixed` or `forever`, which here is until Snake starts anew. `idle` is
  refused, as it asks for connections of the site that started the rule.
- It holds for the device that started it, and begins with the next connection to the other
  site. A `drop` also ends those that are open. So `share:` does not go with other sites.
- It is short for a variable. The first line is:

<!-- check: connections -->

```
@rules 2.2
var started = false
login.example               -> set($started, true, for: renewed 1h)
video.example and $started  -> route
```

- So priorities count as in any line: the smaller site is compared with the sites that the
  action is done to. `prioritize` in the line counts for both.
- For as long as another site is connected there is no time to say:
  `connected(login.example) and video.example -> route`.
- In an app block there are no other sites, as each rule there has to name an app.
- On a router `route` and `drop` take other sites, as far as a variable goes there. `redirect`
  and `exclude` do not, and it says so.

## Where redirect leads

```
@rules 2.1
old.example -> redirect(new.example)
nas.example and port == 443 -> redirect(192.0.2.10 else 192.0.2.11, port: 8443)
```

- `port:` is the port to connect to there. Without it the port stays as it is.
- `x.example else y.example`: if the first one fails, the next one is tried, up to 8 of them.
  `port:` counts for all. A connection that has two destinations by two lines is still
  refused: `else` is the one way to name several.
- **Failed** means that it has no address, or that no connection to any of its addresses could
  be opened. A wrong certificate or an error page comes later, and is no failure. Neither is a
  tunnel that is down: then the connection waits or is blocked, as the policy says.
- Each destination goes through the same policy, and each is asked about by `drop` by itself.
- What failed is left out for a minute. With UDP and QUIC nothing says that a connection
  failed, so there the first one counts.
- The app still expects the certificate of the name that it asked for.
- Version 2 has neither `port:` nor `else`.

## What MITM rules see

- A site is opened if a line names it: `app("curl") -> record` alone opens none, it
  is for the sites that others open. A line with `!` and a path, or one that asks for
  the request, leaves the site open and those requests alone.
- `!` and an app that is not known (an iPhone cannot tell it) leave the site closed.
  With a path the site is open, and for those requests only what blocks counts.
  A `drop`, or a `run` with `on_fail: drop`, that asks for something not known counts.
- A rule is asked about the request as the app sent it, whatever other rules make of
  it. If that decides already, it is done then, else with the answer:
  `method == GET or status == 404 -> drop`.
- What passes by is looked through for one text for each rule, with `contains` or
  `matches /.../`: in `request_body`, `response_body`, `messages` or `anywhere`. Of
  each body this is the first 1 MB, if it is text. Such a rule can `drop`, `record`,
  `set` or, for a request, `fake`. That a text is not in there is known only at the
  end, so `not` does not go with it. `request_url`, `request_headers` and
  `response_headers` are known at once and go with everything.
- `drop` and `record` for the same request are both done, whatever comes first. A
  `set` is done once for each request and each message, also if it is blocked,
  unless it waits for the body or the answer.
- Conditions go by the variables as they were when the rules were first asked about
  the request, which is usually when it began. So what a
  request sets, `site.example/on -> set($over, true)`, counts for `$over -> drop`
  from the next request on. A long request goes on with what was true at its
  start. WebSocket messages are asked one by one.
- What `$path` and the like put in is written with `%22` for a quotation mark, and
  alike for `<`, `>` and spaces, so that a link cannot add tags of its own. So is
  what `set($v, param("id"))` keeps. If an address, a path or a header made like
  this is not allowed, the action is left out: `rewrite("/n$path")` for `/../x`.
  So for `?id=a%20b` it is `$v == "a%20b"` that fits, not `$v == "a b"`.
- `set($code, status)` waits for the answer, as `set($k, response_header("X-Kind"))`
  does: what is sent before that still has the value from before.
- If a line with `!` has a mistake, or stands in an `if` and it is not certain where
  a block ends, no site is opened at all.

## Mistakes and limits

A line with a mistake is left out and told of; the lines around it stay. If it
is an `if`, all in its `{ }` is left out with it, as those rules would
otherwise count without their condition. If a quotation mark or a `{` is
missing and it cannot be told where a block ends, all that could be in the
block is left out, up to the `}` that is then one too many. The message at that
`}` says from which line on. A `}` too many without another mistake is only told
of: the rules between the end of the block and that `}` count as they stand,
without the condition.

| What | At most |
|---|---|
| levels of `{ }` and `( )` | 100; each `else if` is one more |
| functions and names that use each other | 16 levels |
| a site with its path | 4,096 letters |
| names with a `*` or `?` | about 260,000, or 100,000 with two stars and 10 letters |
| paths with a `*` before their end | about 65,000 letters together |
| a text once its names are filled in | 1 MB; all together, with the names in sites, 8 MB |
| rules in the MITM tab that do more than to open a site | 256 |
| a text to look for in the contents | 1,024 letters |
| a text to put there | 65,536 letters |
| a number in a calculation | 9,007,199,254,740,991 up and down, where it stays; 6 digits behind the point |
| a text in a calculation | 65,536 bytes; the rest is cut off |
| a calculation | 256 values, with those of its names; if headers with one name give more than 256 combinations, or more than 1 MB of text, what comes out is not known |
| regular expressions | about 260,000 steps together; `[a-z]{30}` has 120 |
| what names and functions stand for | about 260,000 parts together; what is the same in each call counts once |
| conditions | about 2 million parts together, those of an `if` counted again for each rule in it |

A line that does not fit any more is refused by itself. The exception is what
names and functions stand for: once that is used up, the later lines that use a
`$name` or a function are refused too. Plain lines stay.

## Which rule wins

From version 2.1 on the lines have **no order**. Where two that fit do not go together, these are compared, one
after the other, and the higher one counts:

```
prioritize(N)  ─▶  number of the action  ─▶  smaller site  ─▶  else: refused
you write it       exclude 40, drop 30,      www.a.example
0 without it       redirect 20, route 10     in a.example
```

| In policy rules | Built-in number | In MITM rules | Built-in number |
|---|---|---|---|
| `exclude`, `!` | 40 | `exclude`, `!` | above all |
| `drop` | 30 | `drop` | 40 |
| `redirect` | 20 | `fake` | 30 |
| `route` | 10 | `rewrite` | 20 |

The other actions have no number: they go together with every other one.

<!-- check: connections -->

```
@rules 2.1
~ads             -> drop
ads.shop.example -> route, prioritize(10)   # although it has "ads" in it
a.example        -> redirect(x.example)
www.a.example    -> redirect(y.example)     # the smaller site: it counts here
```

- **Leaving out.** `bank.example -> exclude` leaves the site to the other policies, and
  `!bank.example` is the short form of exactly that. `exclude(route)` takes
  away only the `route` lines that it comes before, and the rest is decided as if they were
  not there. In
  version 2.2 a line of yours can come before it, as
  `login.bank.example -> route, prioritize(1)`. Up to 2.1, and in the MITM tab in every
  version, `!` stands above all: what stays closed there cannot be changed, so `prioritize`
  does not go with it. What an earlier rule still holds with `for:` does not count for a site
  that is left out.
- `prioritize` takes a whole number from -1000 to 1000, and counts for its whole line. It
  compares lines and nothing else: the kill switch and the settings of a policy stand above.
- **Smaller** is a name below another one, `=name`, a name in a group or pattern that it
  fits, a part of a network, or a longer path.
- Two lines that can both fit, with two destinations of which no site is the smaller one, are
  refused: `~ads -> redirect(x.example)` and `a.example -> redirect(y.example)`. The ways out
  are a condition that only one has, as `~ads and not a.example`, or `prioritize`. Snake takes
  them if it is sure that they never meet, as with `port == 80` and `port == 443`.
- It is the same for two answers of `fake`, two addresses of `rewrite`, two values that `set`
  gives a variable, and for an argument of `drop`. What one line leaves out, the
  other can say: `~ads -> drop` and `a.example -> drop(reply: pretend)` go together. Of two
  lengths of time for `for:` the longer one counts, whatever its word, also for the same
  value of `set`.
- An extension that fails with `on_fail: drop` has not decided anything: what it was asked
  about is blocked in any case, and no `prioritize` of another line changes that.
- While a line that would come first is not known yet, the traffic waits or stops. A line that
  waits for the answer of a site does not count where `fake` answers, as no site does then.
- A site can have several names, as an alias leads to another one. A rule counts if one of
  them fits, and a line for the name that was asked for comes before one for another name. For
  `redirect` only the name that was asked for counts.

**A policy and its rule lists** have no order either. Each text finds the lines that count
in it, and these are compared in the same way. The `prioritize` of a list does not count
there, so no list can lift itself above your policy; the one of your own lines does. If a list
changes later by itself, so that it says something else than another text and nothing tells
which one counts, the connections or requests for which that is so are blocked.

**In version 2** the lines have an order, and there is no `prioritize`: `drop` comes before
`redirect`, and that before `route`, as above, and of several with the same action the first
one counts. The policy's own lines stand before those of its lists.

### Notes

A line can be right and still be easy to read wrong, or never count. From version 2.1 on the
editor shows a note on it then, and the text can be saved as it is:

| Line | What the note says |
|---|---|
| `a.example, b.example and port == 443 -> route` | In version 2.1: the port is for `b.example` only. |
| `$mode == "x" -> drop`, and nothing ever gives `$mode` that value | The line never counts. |
| `www.a.example -> route` and `a.example -> drop` | `route` never counts there. |
| `a.example -> route` and `ads.a.example -> drop` | How many lines can block a part of this, with up to three of them. |
| `a.example -> route, prioritize(10)` and `ads.a.example -> drop` | Which block the line can lift. |

## Changes, and sequence

In the MITM tab, lines that change contents do not exclude each other: all that fit are done.
They have no order, so each looks at the text as it came. It is the same for several actions
of one line.

```
@rules 2.1
@place mitm
a.example -> replace("a", "b", in: response_body), replace("b", "c", in: response_body)
```

This makes `b c` out of `a b`, whichever of the two you write first.

- Of two texts that both begin at the same place the longer one counts, and what was changed
  is not looked at again.
- Two changes that could give another result in another order are refused: two texts to look
  for that can overlap, as `"ab"` and `"bc"`, a `/regular expression/` beside another change
  of the same text, `append` with two different texts, two values for one header or field,
  `run` twice. Two texts that can overlap are fine if the same is put in the place of both.
- Two that are the same are one: `a.example, www.a.example -> append("x")` adds it once.
- A text to look for can have a variable in it: see "Proofs" below.
- `prioritize` helps here too: of two changes that do not go together, the one of the line
  with the higher number is made, and the other one is left out for that request.
- Conditions, `record` and `drop` see what came, not what was made of it. `record` also
  counts for a request that `drop` blocks.
- `replace` changes neither the name of a header nor the site of an address, and puts in
  nothing that is not allowed there. Such a place is left as it is, and all others are made.

**When the order matters, write it.** The lines in `sequence { }` are done from top to bottom,
and each sees what those before it made:

```
@rules 2.1
@place mitm
sequence {
  a.example -> replace(/[0-9]+/, "n", in: response_body)
  a.example -> replace(/n+/, "N", in: response_body)
}
```

- A line that does not fit, or finds nothing, is skipped, and the next one goes on.
- Only the lines have an order. Several actions of one line have none, as everywhere.
- The conditions of all its lines are asked before the first one does anything.
- In policy rules it is for `set`: of two lines that give one variable a value, the last one
  that fits counts.
- It does not change which of `drop`, `redirect`, `fake`, `rewrite` and `route` counts.
- It can stand in an `if` or a place block, and an `if` can stand in it. Names are given
  outside of it, and it has no other `sequence` in it.
- A request goes before its answer. In both, an extension is asked first, then come the
  headers and then the body; `slow` is behind the body of a request, and between the two of
  an answer. A sequence that says it the other way round is refused.
- If more than one of its lines changes the same text, no line outside of it can change that
  text for the same requests.

## Proofs

`replace("$v", "x"), replace("$w", "y")` is fine only if the two can never overlap. Snake
does not guess that: it takes the lines if it can prove it, and refuses them if not.

```
@rules 2.1
@place mitm
var v = "cat"
var w = "dog"
a.example/start -> set($w, "bird")
a.example -> replace("$v", "x", in: response_body), replace("$w", "y", in: response_body)
```

- A variable is what it starts with, or what a `set` gives it. Here `$v` is always `cat`, and
  `$w` is `dog` or `bird`, so the two never overlap. With `one` and `two` they could, in `twone`.
- A condition takes values away: with `a.example and $w != "bird"` the value `bird` does not
  count for that line.
- A `set` on a line that can never count gives nothing. In `$mode == "on" -> set($w, "cat")`
  the value `cat` is left out if nothing ever sets `$mode` to `on`. A condition on something
  else does not help, as a variable keeps its value for other connections. For a `set` in the
  other tab or the other `@place` this is not looked at: it counts in any case, and if it
  gives anything but a value that is written out, the variable can be anything.
- The same is used for all lines that say different things: with `var night = false`, lines
  with `$night` and with `not $night` never meet, and if no line sets it, the ones with
  `$night` never count.
- A variable with a value that is known only later, as `param("q")`, `"$path"` or `"$v!"`, can
  be anything.
- The looking has limits, and behind them the lines are refused: 256 values for a variable,
  4096 ways for several to be at once, 8192 letters for a text to look for, and about 260,000
  ways and 4 million letters for all lines together. The message says so.
- Two changes that put the same text there need no proof, unless a `then` waits for one of
  them. Neither does `append`.
- What to look for goes by the variables as they were when the request began, as conditions do,
  and so does what a `set` gives: with `a.example -> set($v, "x")` and `a.example -> set($w, $v)`
  the second one gives `$w` what `$v` was before. Only
  `set($m, not $m)` turns what `$m` is at that moment, so two requests at once turn it twice.
- What a variable was set to before the rules were changed no longer counts if the new rules
  cannot give it: it starts anew.

## then: only after success

In the MITM tab some actions can fail: an extension gives no answer, or a text is not there.
Behind `then` stands what is done only if the action in front of it has succeeded.

```
@rules 2.1
@place mitm
var paid = false
shop.example/api -> run("check-order", in: request) then set($paid, true), record
```

`record` is done in any case, `set` only if the extension has answered. `then` holds closer
than the comma, and a chain can go on: `A then B then C`. What fails ends it. Nothing that
was done is taken back.

| Action | It has succeeded when |
|---|---|
| `run` | the extension answered in time and did not block, also if it changed nothing. In a chain it says `in: request` or `in: response`. |
| `replace`, `remove` | the text was there at least once |
| `append` | the end of the body was reached |
| `set_field`, `append_field`, `remove_field` | at least one field was changed |
| `remove_header` | the header was there |

- `set_header`, `add_header`, `slow`, `set` and `record` cannot fail, so none of them is the
  first one: write a comma there.
- `drop`, `fake`, `rewrite` and `inspect` do not go with `then`, as they are for the whole
  request. To block when an extension fails, write `run("check-order", on_fail: drop)`.
- What is passed on cannot be changed any more. So behind `then` stands only what comes at the
  same time or later: first `run`, then the address, the headers, `slow` and the body, and
  the request before its answer. All else is refused.
- A body goes on while it is read. So a second change of the same body begins where the first
  one has succeeded, and works on what that one made: `replace("a", "b", in: response_body)
  then replace("b", "c", in: response_body)` makes `b c` out of `b a`. Of several JSON
  documents in one body it begins with the one in which the first change was made.
- In a WebSocket each message goes through the chain by itself.
- If `then` joins two changes of one text, nothing outside of the chain can change that text
  for the same requests. Different fields, and headers with different names, still go together. All other changes go together as described above, but one behind
  `then` is never the same as another one, and a `replace` in front of it can overlap with
  none.
- Of two changes in lines with `prioritize` the one with the higher number counts, also if
  what stands in front of its `then` fails. A `set` behind `then` counts once it is done.
- A function with several actions can stand behind `then`, not in front of it.
- In policy rules nothing can fail, so a comma says the same, and `then` is refused.

**In version 2** all changes are done from top to bottom, and there is no `sequence` and no
`then`. A list in version 2 with several lines that change or look at the same text goes
beside no other change of that text. Its `replace` never changes the name of a header, as in
version 2.1.

## Versions

- Each policy has a version, for its rules and its MITM tab together. Each rule
  list has its own, so a policy in version 2 can use a list in version 1. One in
  version 1 cannot use a list in version 2.
- The rules of a policy and of its lists decide together, see above.
  `*` has the sites of all of them. Each text has its own `const` and `fn`; a `var`
  needs a name that none of the others has.
- Where the settings let you choose apps for a policy, its rules are asked for those
  apps only. If none of them has `route` or `redirect`, the policy takes all else of
  the apps too, as in version 1.
- What is saved today stays in version 1 and is never rewritten by itself.
- Both versions are read into the same rules, which one engine decides.
- A text says it in its first line: `@rules 2`, `@rules 2.1` or `@rules 2.2`. Without it, it is version 1.
- `@rules 2.1` means all that `@rules 2` does, and has more: what came with it is listed in
  [VERSION-2.1.md](VERSION-2.1.md). A text with `@rules 2` stays as it is, and what it does not
  have yet is refused there with a hint.
- `@rules 2.2` is being built, and no app takes it yet. It means all that `@rules 2.1` does, and
  has [calculations](#calculating). All that came with it is listed in
  [VERSION-2.2.md](VERSION-2.2.md).

### From version 2 to version 2.1

`hiss upgrade` (function `Upgrade`) writes rules of version 2 in version 2.1, so that they do
the same. It is never done without being asked, and it tells each line that it changed. Only
the lines whose order counted are written in another way:

| Version 2 | Version 2.1 |
| --- | --- |
| `~ads -> drop`, and below it `~shop -> drop(reply: pretend)`: the first one counted | the second line gets `and not (~ads)` |
| `a.example -> redirect(x.example)`, and below it `www.a.example -> redirect(y.example)`: the second one never counted | the second line is a comment |
| `a.example -> replace("a", "b")`, and below it `a.example -> replace("b", "c")`: done from top to bottom | both stand in a `sequence { }` |
| two lines give a variable different values: the last one counted | both stand in a `sequence { }` |
| `weekday == fri and time in 22:00..07:00` | `weekday == fri and (time >= 22:00 or time <= 07:00)` |
| the policy and its MITM tab | one text, with `@place mitm { }` for the second |

What it cannot write that way it names, and such a text is not to be used before somebody
looked at it: a line that looked at what another line had just made of the text, or at the
value that another line had just given a variable, and a line that stands behind more than
eight others that counted first. It also names the lines where an alias makes a difference:
a line fits a site by one of its names, and a `redirect` only by the one that was asked for,
but `not (~ads)` leaves a site out if any of its names has `ads`.

Some things are not kept, as version 2 did them in a way that nobody would want: `a, b ->
append("x")` added it twice where both fit, `replace` left a header alone when its name had
the text too, a request that was blocked was recorded only if `record` stood above `drop`, and
`rewrite` changed a request that `fake` then answered. And where one line is for a site and
another line for its alias, both fit, and it goes by [which rule wins](#which-rule-wins)
in version 2.1, no longer by which one stands first.

## Where the rules go

The same line can mean two things: `a.example` is routed in a policy and opened in the
MITM tab. From `@rules 2.1` on one text has both kinds of rules, and says what goes where.
A rule is a policy rule, unless it stands in a **place block**:

<!-- check: both -->

```
@rules 2.1
const shops = (shop.example|store.example)
var seen = false

$shops and $seen -> drop

@place mitm {
  local const ads = "/ads/"
  $shops and request_url contains $ads -> set($seen, true)
}
```

- There can be as many blocks as you like, `@place policy { ... }` too, so a long text can
  have sections. All blocks for one place count together.
- A name that a text gives counts in the whole text, also above its line and in all blocks:
  it is **global**. `global const` says so, and changes nothing. With `local` in front it
  counts only in its block, and another block can have another one with the same name. A
  local name cannot be a global one too.
- When the text is changed, a local `var` is again as it is written. A global one keeps
  what it was set to. What a rule with `for:` keeps on doing ends too, if it asks for a
  local `var`.
- `global` and `local` stand in front of `const`, `var`, `fn` and
  [`use`](#names-of-an-extension).
- A `var` is one value for the policy rules and the MITM rules of the text.
- A block stands by itself: not in an `if` or in another block.

If all rules go to one place, a **place line** does without the { }. It stands once, below the
version and above all rules; comments may stand above it:

<!-- check: both -->

```
@rules 2.1
@place mitm
a.example/ads -> drop
```

### Rules for apps

From `@rules 2.2` on, rules that are for apps have a block of their own. A device that cannot
tell apps apart, as an iPhone, an iPad or a router, leaves out this block and nothing else:

<!-- check: both -->

```
@rules 2.2
@place app {
  app("Slack")
  app("Steam") and games.example -> drop
  !app("Safari")
}

@place policy {
  work.example
}
```

- They are policy rules, and count together with those of the other blocks: `work.example` is
  for every app, and `app("Slack")` takes the whole app.
- Every rule names an app. One that also fits without an app is refused, as `b.example` or
  `not app("curl")`, since a device without apps would leave it out as well.
- To limit sites to an app, write both: `app("Slack") and work.example`, or the sites in an
  `if app("Slack") { }`.
- `app(...)` can stand in the other blocks too. Where no app is known it is never a yes.

A text in version 2 is for the place where it stands, and has no `@place`. With a file name
`NAME.mitm.hiss`, `hiss check` and the language server take it for MITM rules.
