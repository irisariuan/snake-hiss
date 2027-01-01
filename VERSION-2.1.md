# Hiss 2.1: everything that changes

**State: a proposal. Nothing of it is merged.** This is the only list: what is not here
does not change in 2.1. Once it is agreed, [LANGUAGE.md](LANGUAGE.md),
[GLOSSARY.md](GLOSSARY.md) and [STANDARDS.md](STANDARDS.md) take it over.

## At a glance

| # | Change | Looks like | Asked for or chosen |
|---|---|---|---|
| 1 | The version | `@rules 2.1` | asked |
| 2 | Place line: where the whole text goes | `@place mitm` | asked |
| 3 | Place block: where a part of a text goes | `@place mitm { ... }` | chosen on a card |
| 4 | One of several values in a fact | `connected(a.example\|b.example)` | asked |
| 5 | Types for that | `text\|...` `text?` `text\|...?` `text?\|...` `text?\|...?` | asked |
| 6 | A written value for nothing | `none` | suggested, follows from 5 |
| 7 | Functions and triggers of extensions | `use over_limit from extension "Kids time"` | chosen on a card |
| 8 | One tab for policy rules and MITM rules | | chosen on a card |
| 9 | Rule lists with MITM rules | | chosen on a card |
| 10 | Redirects that cover each other are refused | | **open** |
| 11 | The next action only if the one before it succeeded | `run("Check order") then set($paid, true)` | asked; the word `then` is **open** |

```
@rules 2.1                                         1  version line
use over_limit from extension "Kids time"          7  use line
const shops = (shop.example|store.example)            names for all blocks

$shops and not network("Home"|"Office") -> drop    4  policy rules
games.example and over_limit(60)        -> drop

@place mitm {                                      3  place block
  $shops -> record                                    MITM rules
}
```

## What the lines with @ are called

A line that begins with `@` says something about the text, and is no rule. Together they
are the **directives**.

| Name | Form | What it says |
|---|---|---|
| **Version line** | `@rules 2.1` | the version of the language |
| **Place line** | `@place mitm` | where all the rules of the text go |
| **Place block** | `@place mitm { ... }` | where the rules between the braces go |

`use`, `const`, `var` and `fn` have no `@`: they give a name to something, and are the
**declarations**.

`// @function` and `// @trigger` stand in the code of an extension, not in Hiss. They are
the **lines at the top of an extension**, as `// @storage` and `// @timer` are today.

## 1. The version

| | |
|---|---|
| **Form** | `@rules 2.1` as the first line. Comments can stand above it. The word stays `@rules`. |
| **Means** | The text can use what is in this list. All else means exactly the same as in version 2. |
| **A text with `@rules 2`** | keeps working, without any change, for ever. If it uses something of this list, it is refused, and the message says: write `@rules 2.1`. |
| **Refused** | any other number, as `@rules 2.2`: "these rules are for a newer version of Snake". |
| **An older Snake** | refuses a 2.1 text as a whole, so nothing of it is half done. Its message is unclear (`unexpected "2.1"`), which cannot be changed any more. |
| **Which versions go together** | A policy in 2.1 can use rule lists in version 1, 2 and 2.1, and one in version 2 those in 2.1. One in version 1 uses only lists in version 1. |

## 2. Place line

| | |
|---|---|
| **Form** | `@place policy` or `@place mitm`, below the version line and above all else. It can be left out. |
| **Means** | All rules of this text go there. It never changes what a rule does. It only refuses a text that was pasted into the wrong place. |
| **Without it** | In the tab of a policy and in a rule list, the rules are policy rules. In the separate MITM tab of a policy in version 2, they are MITM rules. |
| **Refused** | another word; a second one; one below a rule; one in a text that also has place blocks. |

```
@rules 2.1
@place mitm
a.example/ads -> drop
```

Pasted into the policy rules, this says: "these rules are for the MITM tab".

## 3. Place block

| | |
|---|---|
| **Form** | `@place policy {` or `@place mitm {`, the rules, and `}` on a line of its own |
| **Means** | The rules in it go there. Rules outside of all blocks are policy rules. |
| **How many** | As many as you like, in any order, so one long list can have sections. All blocks for one place count together, from top to bottom. |
| **Names above the first block** | `const`, `var`, `fn` and `use` there count in every block. A `var` there is one value, which policy rules and MITM rules share. |
| **Names in a block** | count only in that block. |
| **Refused** | a block in a block or in an `if`; a name in a block that is also above the blocks; a name outside of the blocks, but below the first one; a place line in the same text; a missing `}`. |

```
@rules 2.1
const shops = (shop.example|store.example)
var seen = false

$shops and $seen -> drop

@place mitm {
  const ads = "/ads/"
  $shops and request_url contains $ads -> set($seen, true)
}
```

The text is kept as it was written. Blocks are never moved or put together by Snake.

## 4. One of several values

| | |
|---|---|
| **Form** | `\|` between the values, in the parentheses of a fact |
| **Means** | `FUNC("A"\|"B")` is `FUNC("A") or FUNC("B")`. It is a distributive rule. |
| **With `not`** | `not FUNC("A"\|"B")` is `not (FUNC("A") or FUNC("B"))`: neither of them. |
| **Several arguments** | each with each: `app("A"\|"B", folder: "/x"\|"/y")` is four, of which one has to fit. |
| **Where** | `app` (`name`, `id`, `folder`, `exact`, `where`), `device`, `group`, `network`, `connected`, `on join`, `on leave`. `on lookup`, `on connect` and `on request` take it today. Functions of your own and of extensions take it if their type says so (5). |
| **A name for it** | `const shops = (a.example\|b.example)`, then `connected($shops)` |
| **Most** | 100 combinations for one fact |
| **Refused** | a comma between them (`network("A", "B")`), as it stands between arguments; `or` between texts; `\|\|`; several for an argument that takes one. |

These take one value, and say so: `param`, `request_header`, `response_header` and
`extension("NAME")`, as they give one value to compare; the actions, as one connection has
one way; `on time`, which has a comma for that: `on time(08:00), on time(20:00)`.

```
@rules 2.1
bank.example and not network("Home"|"Office") -> drop
games.example and app("Steam"|"Epic Games") -> route
on join("Home"|"Office") -> set($safe, true)
```

## 5. Types of a parameter

`?` means "or nothing" for what stands in front of it. `|...` means "one or more".

| Type | Takes | `fn f(a: TYPE)` can be called as |
|---|---|---|
| `text` | one text (as today) | `f("A")` |
| `text?` | one text, or nothing | `f("A")` `f(none)` `f()` |
| `text\|...` | one or more texts | `f("A")` `f("A"\|"B")` |
| `text\|...?` | one or more texts, or nothing at all | `f("A"\|"B")` `f(none)` `f()` |
| `text?\|...` | one or more, each of which can be nothing | `f("A"\|none)` `f(none)` |
| `text?\|...?` | the same, and it can be left out | `f("A"\|none)` `f(none)` `f()` |

- It works for every type that a parameter can have, but for `condition`: several
  conditions are one, joined with `or`.
- A parameter that can be left out says what it then is: `b: text? = none`.
- Editors and the help in the apps show the same words: `network(name: text?|...)`,
  `drop(for: duration?)`.
- **Refused:** several for a type without `|...`; `none` for a type without `?`;
  `text?` without `= ...`; `text??`, `text|..`, `text[?]`.

```
@rules 2.1
fn busy(sites: site|...) = connected($sites)
fn either(a: text, b: text? = none) = app($a|$b)

x.example and busy(a.example|b.example) -> drop
y.example and either("Steam") -> drop
```

## 6. none

| | |
|---|---|
| **Form** | `none`, in place of a value |
| **Means** | nothing. Of several values it is left out: `app("A"\|none)` is `app("A")`. For an argument of an action that can be left out, it is as if it was: `drop(for: none)` is `drop`. |
| **Refused** | a fact that has nothing left to ask for: `app(none)`, `network(none)`. It is never "any app", and `not network(none)` is never "always". Also in a comparison (`port == none`), in a text (`"Hello $name"`) and as a site. |
| **Stays** | A `var` always has a value. In `var mode = none` the word is a text like others, as in version 2. |

## 7. Functions and triggers of extensions

<!-- This part is written by the thread that builds it. -->

In the extension, at the top:

```js
// @function over_limit(minutes: number): boolean
// @trigger lesson_done(subject: text)
```

In the rules:

```
@rules 2.1
use over_limit, lesson_done from extension "Kids time"
var bonus = false

on lesson_done("maths") -> set($bonus, true, for: 1h)
games.example and over_limit(60) and not $bonus -> drop
```

| | |
|---|---|
| **Form** | `use NAME, NAME from extension "EXTENSION"`, and `use NAME as OTHER from extension "EXTENSION"` |
| **Means** | These names of the extension can be used like those of Hiss. |
| **A function** | takes the types of section 5, and gives a `boolean`, a `number` or a `text`, never a site. |
| **No answer in time** | The rule does not count, unless it says `on_fail: drop`, as in `over_limit(60, on_fail: drop)`. |
| **A trigger** | can only `set`, and only for the device whose traffic started it. Each has a switch that is off until you allow it on that device. |
| **Refused** | a name that is already taken; a name that the extension does not have; wrong types; `use` below a rule. |
| **Router** | in MITM rules only. Its policy rules refuse it with the reason. |

`extension("NAME")` and `run("NAME")` stay.

## 8. One tab

| | |
|---|---|
| **What you see** | A policy in version 2 or 2.1 has one tab, **Rules**, with one text. MITM rules stand in place blocks. A line above it counts them: "Opens HTTPS: 3 rules". The switch "Intercept Sites That Need It" stands below. |
| **A policy in version 2 from before** | is shown as one text, its MITM rules in a block at the end. It is only saved that way, and as 2.1, when you change something and save. |
| **How it is saved** | as the one text that you wrote. Rules and MITM rules are no longer two settings. |
| **Version 1** | keeps its two tabs. |
| **Rules from another device** | policy rules count at once, as today. New MITM rules wait for your yes, as today, and the ones you agreed to before count meanwhile. |
| **Where** | Mac, iPhone, iPad, Android, Windows and the page of the router |

## 9. Rule lists with MITM rules

| | |
|---|---|
| **Form** | place blocks, or a place line, in a rule list in 2.1 |
| **Means** | A policy that uses the list gets both parts: the policy rules as today, the MITM rules as if they stood in its own block, below them. |
| **Your yes** | Each policy asks once before it uses the MITM rules of a list. It asks again when these change from another device. Until then only the policy rules count. |
| **Refused** | `turn_on` and `turn_off` in a list, as today. |
| **Today's MITM rule lists** | stay, for policies in version 1. |

## 10. Redirects that cover each other (open)

`a.example` takes `www.a.example` too, so of these two lines the second never counts.
Nothing says so today:

```
a.example     -> redirect(x.example)
www.a.example -> redirect(y.example)
```

**Suggestion:** a 2.1 text refuses the second line: "this line never counts, as line 1
redirects it already". The other way round both count and nothing changes. So turning
lines round is refused, and never changes silently what happens. Version 2 stays as it is.

## 11. then: one action after another succeeded

| | |
|---|---|
| **Form** | `ACTION then ACTION`, and on: `A then B then C` |
| **Means** | B is done only if A succeeded, and C only if B did. What fails ends the chain. Nothing that was done is taken back. |
| **With a comma** | `A then B, C` is two things: `A then B`, and `C` in any case. `then` holds closer than the comma. |
| **Where** | MITM rules only. No action of a policy rule can fail, so a comma says the same there, and `then` is refused. |
| **Messages** | In a WebSocket each message goes through the chain by itself. |

```
shop.example/api -> run("Check order") then set($paid, true), record
```

`record` is done in any case, and `$paid` is set only if the extension has answered.

**What "succeeded" means**

| Action | It succeeded when | It can stand first |
|---|---|---|
| `run` | the extension answered in time, without an error, and did not block. Also if it changed nothing. | yes |
| `replace`, `remove` | the text was there at least once | yes |
| `append` | the body is text, and the end was reached | yes |
| `set_field`, `append_field`, `remove_field` | at least one field was changed | yes |
| `remove_header` | the header was there | yes |
| `set_header`, `add_header`, `record`, `slow`, `set` | always | no: nothing can fail, so a comma says it |

**What can stand behind `then`**

| Action | Behind `then` | Why |
|---|---|---|
| `set`, `record` | always | |
| `run`, the changes of headers and bodies, `slow` | if their part comes later than the one in front | A request goes on while it is read. What has been passed on cannot be changed any more. |
| `drop`, `fake`, `rewrite` | never | They decide whether and where a request goes. If the step in front failed, it would go to the site after all (standard 8). To block by what an extension says, ask it: `extension("Check order") == "no" -> drop`, or `run("Check order", on_fail: drop)`. |
| `inspect` | never | It only opens the site, which has to be open already. |

The parts come in this order, whatever the order in the text:

```
request:  run ─▶ address ─▶ headers ─▶ body ─▶ slow ─▶ site
answer:   run ─▶ headers ─▶ slow ─▶ body ─▶ app
```

So `run("A") then set_header("X", "1")` and `run("A") then run("B")` work.
`replace("a", "b", in: response_body) then set_header("X", "1", in: response)` is refused:
the headers are with the app before the body is read. Two changes of one body with `then`
are refused too, as the second would see only what is left of it.

**The comma is not "from left to right".** All actions are done, each at its part of the
request, and only those for the same part in the order of the text. `LANGUAGE.md` does not
say so yet, and will.

**Standards:** a new word between actions is an exception to standard 1, which your yes
to this list covers. `then` is a whole word and reads as a sentence (4), and is refused
there today, so no saved rule changes (13). Parallel actions are not part of the language.

## Corrections to the documents

Nothing changes in what rules do.

| Where | What was wrong | Suggestion |
|---|---|---|
| LANGUAGE.md, "Which rule wins" | It says "whatever the order of the lines", and then "the first counts". | Say where the order counts: between redirects, and between MITM rules that change contents. |
| STANDARDS.md, 4 | It forbids abbreviations, but `fn`, `var`, `const`, `param`, `id`, `pid`, `tcp`, `mon` and the units exist. | Write these down as the exception. New ones need a yes. |
| STANDARDS.md, 1 | It allows no new signs. | Write `...` in types, the directives, `use` and `then` down as exceptions. |
| GLOSSARY.md | `connected(SITE)` "takes no group and no choice". | Changes with section 4. |
| LANGUAGE.md, commas between actions | It does not say in which order they are done. | Write down the order of section 11. |
| LANGUAGE.md, `time` | `time in 22:00..07:00 and weekday == fri` takes Friday 01:00, not Saturday 01:00. | Say so, with the rule that takes the night from Friday to Saturday. |

## Not in 2.1

Missing today, and left for later so that 2.1 stays small:

| What | Why it waits |
|---|---|
| `turn_on` and `turn_off` with `on join` and `on leave` | needs a decision: only the clock and a tap can do that today |
| `time`, `weekday`, `on time`, `var` and `set` in the policy rules of a router | the router has no engine for them yet; they are refused with the reason |
| a port in `redirect`, as `192.0.2.1:8080` | needs a form of its own, and work on every platform |

## Order of the work

1. Sections 1 to 6, 10 and 11 in this repository
2. Section 7 here and in the apps' core
3. Sections 8 and 9 in the core and on the router
4. Section 8 in the four apps and on the router's page

They are released together as 2.1. No app offers `@rules 2.1` before all of it is there.
