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
| 10 | One connection has one destination: redirects that overlap and differ are refused | `a.example and not www.a.example` | asked; the way is **open** |
| 11 | The next action only if the one before it succeeded | `run("Check order") then set($paid, true)` | asked; the word `then` is **open** |
| 12 | Names count in the whole text, or only in their block | `global const` `local const` | asked |
| 13 | Turn a policy on or off when the network changes | `on join("Home") -> turn_off("Work VPN")` | asked; the limit is **open** |
| 14 | A night belongs to the day on which it began | `night == fri` | asked; the word `night` is **open** |
| 15 | Redirect to another port | `redirect(b.example, port: 8443)` | asked |
| 16 | Time and variables in the policy rules of a router | | asked |
| 17 | Parallel and sequence: every collection and every list of actions is one of the two | | asked |
| 18 | A comma and an `and` without brackets are refused | `a.example, (b.example and port == 443)` | **open**, found while testing |

```
@rules 2.1                                         1  version line
use over_limit from extension "Kids time"          7  use line
const shops = (shop.example|store.example)            global: counts in the block too

$shops and not network("Home"|"Office") -> drop    4  policy rules
games.example and over_limit(60)        -> drop

@place mitm {                                      3  place block
  $shops -> record                                    MITM rules
}
```

## What the lines with @ are called

A line that begins with `@` says something about the text, and is no rule. Together they
are the **markers**: they describe the text and do nothing by themselves.

| Name | Form | What it says |
|---|---|---|
| **Version line** | `@rules 2.1` | the version of the language |
| **Place line** | `@place mitm` | where all the rules of the text go |
| **Place block** | `@place mitm { ... }` | where the rules between the braces go |

`use`, `const`, `var` and `fn` have no `@`: they give a name to something, and are the
**declarations**.

`// @function` and `// @trigger` stand in the code of an extension, not in Hiss. They are
the **lines at the top of an extension**, as `// @storage` and `// @timer` are today.

## The mathematics

Everything in this list is checked against this. A site or a condition is a **set of
connections**: all those that it fits.

| In Hiss | In mathematics | |
|---|---|---|
| `a.example` | a set *A* | every connection to `a.example` and below |
| `A or B`, `(a\|b)`, `"x"\|"y"` | union, *A ∪ B* | in one of them, or in both |
| `A and B` | intersection, *A ∩ B* | in both |
| `not A` | complement, *Aᶜ* | in all but these |
| `A and not B` | difference, *A ∖ B* | |
| `**` | all connections to websites | |
| `none`, as one of several | the empty set, *∅* | adds nothing: *A ∪ ∅ = A* |
| `A -> x` | a rule: what is in *A* gets *x* | |

```
   a.example                     a.example and not www.a.example
 ┌───────────────────┐         ┌───────────────────┐
 │███████████████████│         │███████████████████│
 │█████┌───────┐█████│         │█████┌───────┐█████│
 │█████│█ www █│█████│         │█████│  www  │█████│
 │█████└───────┘█████│         │█████└───────┘█████│
 └───────────────────┘         └───────────────────┘
```

**The laws, and the short forms that follow from them**

| Law | Short | The same, written out |
|---|---|---|
| Distribution over sites | `a.example, b.example -> redirect(x.example)` | `a.example -> redirect(x.example)`<br>`b.example -> redirect(x.example)` |
| Distribution over actions | `a.example -> drop, set($seen, true)` | `a.example -> drop`<br>`a.example -> set($seen, true)` |
| *(A ∪ B) ∩ C = (A ∩ C) ∪ (B ∩ C)* | `(a.example\|b.example) and port == 443` | `(a.example and port == 443) or (b.example and port == 443)` |
| *f(x ∪ y) = f(x) ∪ f(y)* | `network("Home"\|"Office")` | `network("Home") or network("Office")` |
| *(A ∪ B)ᶜ = Aᶜ ∩ Bᶜ* | `not (a.example or b.example)` | `not a.example and not b.example` |
| Order does not matter: *A ∪ B = B ∪ A* | `a.example or b.example` | `b.example or a.example` |

All short forms stay.

**The ten rules of replacement**

What stands on the left can be written as on the right, and the other way round. `p`, `q`
and `r` are any sites or conditions.

| Rule | In logic | In Hiss |
|---|---|---|
| De Morgan | *¬(p ∧ q) ≡ ¬p ∨ ¬q* | `not (p and q)` is `not p or not q` |
| | *¬(p ∨ q) ≡ ¬p ∧ ¬q* | `not (p or q)` is `not p and not q` |
| Commutation | *p ∨ q ≡ q ∨ p* | `p or q` is `q or p` |
| | *p ∧ q ≡ q ∧ p* | `p and q` is `q and p` |
| Association | *(p ∨ q) ∨ r ≡ p ∨ (q ∨ r)* | `p or q or r` needs no brackets |
| | *(p ∧ q) ∧ r ≡ p ∧ (q ∧ r)* | `p and q and r` needs no brackets |
| Distribution | *p ∧ (q ∨ r) ≡ (p ∧ q) ∨ (p ∧ r)* | `p and (q or r)` is `(p and q) or (p and r)` |
| | *p ∨ (q ∧ r) ≡ (p ∨ q) ∧ (p ∨ r)* | `p or (q and r)` is `(p or q) and (p or r)` |
| Double negation | *p ≡ ¬¬p* | `not (not p)` is `p` |
| Transposition | *p → q ≡ ¬q → ¬p* | no sign for →; written out, `not p or q` is `not (not q) or not p` |
| Material implication | *p → q ≡ ¬p ∨ q* | no sign for →: "if p, then q" as a condition is `not p or q` |
| Material equivalence | *p ↔ q ≡ (p ∧ q) ∨ (¬p ∧ ¬q)* | no sign for ↔: "both or neither" is `(p and q) or (not p and not q)`, or `(not p or q) and (not q or p)` |
| Exportation | *(p ∧ q) → r ≡ p → (q → r)* | `if p {` `if q {` `r -> drop` `} }` is `p and q and r -> drop` |
| Tautology | *p ≡ p ∨ p*, *p ≡ p ∧ p* | `p or p` and `p and p` are `p` |

The arrow `->` of a rule is not the → of logic. It says what to do with what is in the set,
and nothing about all else.

### How the laws are verified

A condition has three answers: yes, no, and not known. `and` takes the weakest of two
answers, `or` the strongest, and `not` turns yes and no round. So a law can be tried
completely, not only in samples.

| What | How | Result |
|---|---|---|
| The ten rules of replacement, both directions | **completely**: all 27 combinations of three answers for `p`, `q` and `r`, compared with the truth table. It holds for every condition in their place, as the three signs only see the answers. | all hold |
| The laws and short forms with real sites, groups, ports and whole lines | samples: 20 laws, about 7,700 random pairs of rules, 20 connections each | all hold |
| The fast way to decide among many lines | samples: 400 texts of 60 lines, 30 connections each, compared with asking every line by itself | the same |
| The way of the router, which works with other lines | samples: at least 15,000 connections, compared with Hiss itself (was there before) | the same |

Patterns and whole texts have no end, so for them only samples are possible.
Material implication is a way to write something and has no second form to compare. Its
written form is tried with transposition and equivalence.

**What is built on it**

- The laws become **standard 16** in `STANDARDS.md`: "**Lawful.** It keeps the laws of
  sets." Every new form is checked against them before it is built. An exception is written
  down with its reason. An exception that can lower protection is not built.
- Each new form of this list gets its law in these tests: `FUNC("A"|"B")`, `none`, place
  blocks, `night`, `local` names, and that no connection has two destinations.
- The tests run for every pull request, and nothing is merged while one fails.
- They come first, before all other points.

**Where they do not hold, and why**

| Where | What is different |
|---|---|
| Something is not known yet, as the port at a lookup | There is a third answer, "not known". The laws above hold with it. But `x or not x` is then also not known instead of always true, and the connection waits (standard 8). Two lines can also wait where one line with `or` would not. What is done in the end is the same. |
| Lines that overlap, with the same action and different arguments, as `drop` and `drop(reply: pretend)` | The first line says how it is done, as today. What is done is the same. |
| The same change in two lines, for sites that overlap | `a.example, www.a.example -> append("x")` adds it once, as it is one rule. Two lines are two rules, so it is added twice. The same goes for all actions that are not a decision, such as `replace` and `run`. |
| Two changes of the same text | *f(g(x))* is not *g(f(x))*: they go from top to bottom (17). |
| `then` | is a sequence, and shares nothing out (11). |
| A variable | All conditions see its value from before the match, so the order of the lines does not matter. |

## 1. The version

| | |
|---|---|
| **Form** | `@rules 2.1` as the first line. Comments can stand above it. The word stays `@rules`. |
| **Means** | The text can use what is in this list. All else means exactly the same as in version 2, but for what 10, 14 and 18 refuse. |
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
| **Names** | count in the whole text, also those from inside a block, unless they say `local` (12). |
| **Refused** | a block in a block or in an `if`; a place line in the same text; a missing `}`. |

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

The text is kept as it was written. Blocks are never moved or put together by Snake.

## 4. One of several values

| | |
|---|---|
| **Form** | `\|` between the values, in the parentheses of a fact |
| **Means** | `FUNC("A"\|"B")` is `FUNC("A") or FUNC("B")`. It is a distributive rule. |
| **With `not`** | `not FUNC("A"\|"B")` is `not (FUNC("A") or FUNC("B"))`: neither of them. |
| **Several arguments** | each with each: `app("A"\|"B", folder: "/x"\|"/y")` is four, of which one has to fit. |
| **Where** | `app` (`name`, `id`, `folder`, `exact`, `where`), `device`, `group`, `network`, `connected`, `on join`, `on leave`, and the triggers of extensions (7). `on lookup`, `on connect` and `on request` take it today. Functions of your own and of extensions take it if their type says so (5). |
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

An extension can add names to Hiss. It says so at the top of its code, and the rules
say which of them they use.

```js
// @storage
// @function over_limit(minutes: number = 60): boolean
// @trigger lesson_done(subject: text)

function over_limit(c, minutes) {     // c: the connection, as in connection(c)
  return Number(storage.get("played") ?? 0) > minutes;
}
function answer(a) {
  if (a.body?.includes("Lesson complete")) start("lesson_done", "maths");
}
```

```
@rules 2.1
use over_limit, lesson_done from extension "Kids time"
var bonus = false

on lesson_done("maths") -> set($bonus, true, for: 1h)
games.example and over_limit(60, on_fail: drop) and not $bonus -> drop
```

### The use line

| | |
|---|---|
| **Form** | `use NAME from extension "EXTENSION"`. Several names have a comma between them. |
| **Another name** | `use over_limit as kids_limit from extension "Kids time"`: here it is called `kids_limit`. `as` belongs to the name in front of it. |
| **Means** | In this text these names stand for what the extension declares. A name of the extension without a `use` line means nothing. |
| **Where** | Above the first rule of the text or, in a place block, of that block. The names count in the whole text, with `local use` only in that block (12). |
| **The name of the extension** | a text in quotation marks. Capital letters make no difference, as in `extension("NAME")`. |
| **Later words of Hiss** | do not take a name over: what the `use` line says stays. |
| **Refused** | a name that Hiss, a `const`, `var`, `fn` or another `use` line has already (the message shows the form with `as`); a name that the extension does not declare; an extension that is not there; `$name` inside the quotation marks; `use` below a rule or in an `if`; `from` without `extension`; a text with `@rules 2`. |

### @function

| | |
|---|---|
| **Form** | `// @function NAME(PARAMETER: TYPE = VALUE, ...): RESULT`, on one line at the top of the code. The code has a JavaScript function with the same name. |
| **Types** | `text`, `site`, `number`, `boolean`, `time`, `duration`, `speed`, each also with `?` and `\|...` as in section 5 |
| **Result** | `boolean`, `number` or `text`. Never a site: an extension does not choose where traffic goes. |
| **In a rule** | A `boolean` is a condition by itself: `over_limit(60)`. A `number` or a `text` is compared: `risk(5) > 7`. |
| **What the script gets** | first the connection, then the arguments in the order of the line. `text`, `site` and `time` (`"22:30"`) come as text, a `duration` as milliseconds, a `speed` as bytes a second, several values as a list, `none` as `null`. |
| **When it is asked** | only if the rule could still count without it. An answer counts for two seconds for the same connection and the same arguments. |
| **Where** | In conditions of `on connect` and of MITM rules. Not on `on lookup`, `join`, `leave` and `time`, where `extension("NAME")` is not known either. |
| **Limits** | 16 functions for an extension, 8 parameters each. 10 ms for an answer, and 250 ms for all extensions together that one connection asks. |
| **Refused when the extension is saved** | the types `condition` and `address`; another result; a default other than `none` for a `site`; a line longer than 1,000 letters or with a sign that cannot be seen; a parameter called `on_fail`; a parameter without a default behind one that has one; the same name twice; a name without its JavaScript function. |
| **Refused when the rule is saved** | a wrong type or too many arguments; a `number` or `text` that is not compared; an answer as the argument of an action, as in `redirect(risk(5))` or `set($x, risk(5))`. |

### on_fail, and no answer

| | |
|---|---|
| **No answer** | The extension is too slow, has an error, answers with another type, is paused, is not allowed on this device, or is gone. |
| **Then** | As with `extension("NAME")` today. The rule does not count. If it could have routed the connection, that takes the more protected way. A line with `!` leaves nothing out. |
| **`on_fail: drop`** | An argument that every function of an extension has, always with its name: `over_limit(60, on_fail: drop)`. Without an answer the connection is blocked, or in the MITM rules the request. |
| **Refused** | any other value than `drop`; `on_fail` in the parentheses of a trigger. |
| **Only watch** | An extension that only watches is asked, but its rules count as if they were not there, also with `on_fail: drop`. |

### @trigger

| | |
|---|---|
| **Form** | `// @trigger NAME(PARAMETER: text)`, or `// @trigger NAME` |
| **The script starts it** | with `start("lesson_done", "maths")`, inside `connection`, `request`, `answer` or `websocket`: while it looks at the traffic of a device. |
| **In a rule** | `on lesson_done("maths") -> set(...)`. `on lesson_done` is for any text, `on lesson_done("maths"\|"art")` for one of them. The text has to be exactly the same. |
| **Where** | in policy rules, as `on join`. It counts in every policy that is on and has a `use` line for it. |
| **What it can do** | `set`, for the device whose traffic it was, and nothing else. |
| **When it counts** | only if that call of the script ends without an error. What `set` changes counts from the next trigger on, as always. |
| **Switch** | one for each trigger, off until you turn it on, on each device. Changed code asks again. |
| **Limits** | 8 triggers for an extension, a text of 200 letters, 4 starts in one call and 60 in a minute. More are lost, and its log says so. |
| **Refused** | more than one parameter, or one that is not `text`; `start` in a `@function`, in `timer`, `downloaded`, `arrived` or `message`, as no traffic is there (standard 15); every action but `set`; `port`, `app(...)` and all else that only a connection has. |

### What else happens

| When | What Snake does |
|---|---|
| The extension is changed or removed, and a rule uses what is gone | The app names those rules before it saves. If you save anyway, or if it comes from another device, those rules have no answer. The rest of the policy works on. |
| A rule list has a `use` line | It works if you have the extension. Else Snake says which one is missing, and those rules have no answer. |
| An extension that declares a function | counts as told which sites you visit. With a `text` or `site` parameter it also counts as told what is in pages. Its network door closes until you allow that. |
| An older Snake reads the code | It takes `// @function` and `// @trigger` for comments. |
| A router | Functions work in MITM rules. Its policy rules refuse functions and triggers of extensions with the reason; `extension("NAME")` stays as it is there. |

`extension("NAME")` and `run("NAME")` stay as they are.

## 8. One tab

| | |
|---|---|
| **What you see** | A policy in version 2 or 2.1 has one tab, **Rules**, with one text. MITM rules stand in place blocks. A line above it counts them: "Opens HTTPS: 3 rules". The switch "Intercept Sites That Need It" stands below. |
| **A policy in version 2 from before** | is shown as one text, its MITM rules in a block at the end. A name that both had gets `local` in front. It is only saved that way, and as 2.1, when you change something and save. |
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

## 10. One connection, one destination (open)

`a.example` has `www.a.example` in it. Today the first line wins, so here the second never
counts, and nothing says so:

```
a.example     -> redirect(x.example)
www.a.example -> redirect(y.example)
```

In mathematics a destination is a **function**: each connection has at most one. So two
sets with different destinations must have nothing in common.

**Suggestion:** 2.1 refuses these two lines when you save, and offers the difference:

```
a.example and not www.a.example -> redirect(x.example)
www.a.example                   -> redirect(y.example)
```

| Case | What happens |
|---|---|
| The same destination: `a.example, b.example -> redirect(x.example)`, also if they overlap | fine |
| Different destinations, nothing in common: `a.example` and `b.example`, `port == 443` and `port == 80`, `x` and `not x`, `if` and `else` | fine |
| Different destinations, and one is in the other | refused, with `and not` for the larger one |
| Different destinations, and they overlap in part: `a.example` and `port == 443` | refused, with `and not` for the later line |
| Snake cannot tell whether they overlap: `~ads` and `/shop/`, or a name and an address | counts as an overlap, so it is refused, with the same offer: `/shop/ and not ~ads` |
| `redirect(x.example\|y.example)` | refused: that is two destinations |
| A policy and its rule lists | The policy's own lines come first, as today, as you cannot always change a list. Inside of one text no destination depends on the order. |

It is the same for `fake` and `rewrite`. `!` and `drop` come before all of them, as today:
a connection that is dropped needs no destination. It costs no protection, as the tunnel
and the kill switch are those of the policy in any case.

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

## 12. global and local

| | |
|---|---|
| **Form** | `global` or `local` in front of `const`, `var`, `fn` or `use` |
| **Means** | A global name counts in the whole text, above and below its line, in and outside of all blocks. A local name counts only in the place block where it stands. |
| **Without the word** | The name is global. |
| **"Whole text"** | One policy, or one rule list. No name is shared between policies, or between a policy and its lists, as today. |
| **A global `var`** | is one value, which policy rules and MITM rules share. |
| **The same local name in two blocks** | is allowed: these are two different things. |
| **Refused** | a local name that is also global, as `$name` would then mean two things (standard 2); the same global name twice, also in two blocks; `local` outside of a block; either word in an `if`, where no name can be given today either. |

```
@rules 2.1
$shops -> route                              # from the block below: it is global

@place mitm {
  const shops = (shop.example|store.example)
  local const ads = "/ads/"
  $shops and request_url contains $ads -> drop
}
```

`global` says what is so anyway. That is an exception to standard 3, which you asked for.

## 13. Policies on and off when the network changes

Why it was refused: a limit that we chose, not a technical one. `turn_on` and `turn_off`
change a switch that stays so, and only the clock was allowed to do that.

| | |
|---|---|
| **Form** | `on join("Home") -> turn_on("X")`, `on join("Home") -> turn_off("X")`, `on leave("Home") -> turn_on("X")` |
| **Means** | The switch of the policy changes, and stays so until someone or another rule changes it, as by the clock. |
| **If Snake was not running** | It remembers the last network. When it starts somewhere else, `on leave` and `on join` start then, so a policy does not stay off by accident. |
| **Refused** | `turn_off` with `on leave` (**open**, see below); in a rule list, as today; on a router, which joins no network. |

**Can someone fake the network?** Not by its name. `"Home"` is the name you gave to a
router with Snake that is saved in the app, not the name of the Wi-Fi. The app knows it by
its key: the router has to sign a new number each time. Another Wi-Fi called "Home" is
not "Home".

**Why no `turn_off` with `on leave`:** to *be* on a network needs that proof, but to *leave*
it needs only silence. Someone on your network who blocks the router's answer could turn
your VPN off that way. Turning one **on** then is always safe.

```
@rules 2.1
on join("Home")  -> turn_off("Work VPN")
on leave("Home") -> turn_on("Work VPN")
```

## 14. night

| | |
|---|---|
| **Form** | `night == fri`, `night in [fri, sat]`: a new fact, with the same words as `weekday` |
| **Means** | The day on which the night began. The night of Friday goes from Friday 12:00 to Saturday 12:00. |
| **Changes with it** | `weekday` together with a time past midnight is refused in 2.1, as nobody can see which day is meant. The message shows both ways to write it. |
| **Refused** | `night` with a time that crosses noon, as `22:00..13:00` |
| **In version 2** | nothing changes: `weekday == fri` stays the day on the calendar |

```
@rules 2.1
games.example and night == fri and time in 22:00..07:00 -> drop
```

| | Fri 01:00 | Fri 23:00 | Sat 01:00 | Sat 23:00 |
|---|---|---|---|---|
| `night == fri and time in 22:00..07:00` | no | **yes** | **yes** | no |
| `weekday == fri and time in 22:00..07:00` (version 2) | **yes** | **yes** | no | no |

Who really means the second writes `weekday == fri and (time >= 22:00 or time < 07:00)`.

## 15. A port in redirect

| | |
|---|---|
| **Form** | `redirect(b.example, port: 8443)`, and the same with an address |
| **Means** | The connection goes to that site and to that port. Without `port:` the port stays, as today. |
| **Why not `b.example:8443`** | An argument with a name needs no new form, and an IPv6 address has colons of its own. |
| **Refused** | 0, and above 65535 |
| **Encryption** | stays between the app and the new site, as with every redirect. The app still expects the certificate of the old name. |
| **Router** | It works by the address. If another site has the same address, a device that was led there goes to the new port for that site too, as long as it is led. The app says so when you save. |

```
@rules 2.1
nas.example and port == 443 -> redirect(192.0.2.10, port: 8443)
```

(`port == 443` asks for the port and works in the apps only, as today.)

## 16. Time and variables on a router

| New in the policy rules of a router | How |
|---|---|
| `time`, `weekday`, `night` | by the clock of the router. What changes at a minute counts from then on. |
| `on time(...)` with `set`, `turn_on`, `turn_off` | turns the router's own policies on and off |
| `var`, `set` | a value for each device, as in the apps |
| `on lookup(...) -> set(...)` | when the device looks the name up at the router |
| `a.example -> set(...)` | also by the lookup, as the router does not see which name a connection is for. A name that the device still remembers starts nothing. |

**Stays refused there, with the reason:** `port`, `app`, `network`, `on join`, `on leave`
(the router does not see them), `device` and `group` (chosen in the policy).

## 17. Parallel and sequence

Two words for what is there, so that each place says which one it is.

| | **Parallel** | **Sequence** |
|---|---|---|
| Means | The order does not matter. | One after the other; the next one depends on the one before. |
| Collections | all: groups `(a\|b)`, choices `or`, lists `[80, 443]`, one-of values `"A"\|"B"` | none |
| Lines | all rules, as 10 makes sure | |
| Actions | `,`: all are done | `then`: the next one only after success (11) |
| The one exception | Changes of the same part of a request (`replace` twice) are done from top to bottom, as the second sees what the first made. | |

- For a question with yes or no, as `network("Home"\|"Office")`, order changes nothing. So
  there is no sequence for it.
- Snake may do parallel things at the same time where that is faster. It never changes the
  result, so there is no sign for it.

## 18. A comma with and (open)

In `a.example, b.example and port == 443` the port counts for `b.example` only. That is
easy to read wrong, and `a.example or b.example and port == 443` is refused for that
reason already.

In mathematics `and` comes before the comma, as `×` comes before `+`, so the line has one
meaning. But not everybody reads it that way.

**Suggestion:** 2.1 refuses it, and the message shows both ways. What stands outside of the
brackets counts for everything in them.

| You write | Today | In 2.1 |
|---|---|---|
| `a.example, b.example and port == 443` | the port for `b.example` only | refused |
| `(a.example\|b.example) and port == 443` | the port for both | the same |
| `a.example, (b.example and port == 443)` | the port for `b.example` only | the same |
| `a.example, on lookup(b.example) and $x` | `$x` for `b.example` only | refused: write two lines |

## Corrections to the documents

Nothing changes in what rules do.

| Where | What was wrong | Suggestion |
|---|---|---|
| LANGUAGE.md, "Which rule wins" | It says "whatever the order of the lines", and then "the first counts". | Goes away with 10. Order counts only between changes of the same part of a request. |
| STANDARDS.md, 4 | It forbids abbreviations, but `fn`, `var`, `const`, `param`, `id`, `pid`, `tcp`, `mon` and the units exist. | Write these down as the exception, as you agreed. New ones need a yes. |
| STANDARDS.md | It has no standard for the laws. | Add standard 16. |
| STANDARDS.md, 1 | It allows no new signs. | Write `...` in types, the markers, `use` and `then` down as exceptions. |
| GLOSSARY.md | `connected(SITE)` "takes no group and no choice". | Changes with section 4. |
| LANGUAGE.md, commas between actions | It does not say in which order they are done. | Write down the order of section 11. |
| LANGUAGE.md and the help for `network` | They say "the Wi-Fi or other network the device is on". It is the name of a saved router. | Say that. |

## Not in 2.1

**A second destination if the first fails**, as `redirect(x.example else y.example)`. It is
the one sequence of values that would make sense. In the apps it can be done: Snake opens
the connection itself, and the second try would use the same tunnel and kill switch. But:

- "Failed" could only mean: no address, or no connection. Not a wrong certificate or an
  error page, which come later. With UDP and QUIC nothing says that it failed.
- Each try can take up to 10 seconds, so Snake has to remember what failed.
- A router only says where a name leads and does not open the connection, so it cannot do it.

`else` is kept free for it. It should get a version of its own.

## Order of the work

1. The tests of the laws, and standard 16
2. Sections 1 to 6, 10 to 12, 14, 17, 18, and the forms of 13 and 15 in this repository
3. Section 7 here and in the apps' core
4. Sections 8, 9, 13 and 15 in the core, and 8, 9, 15 and 16 on the router
5. Section 8 in the four apps and on the router's page

They are released together as 2.1. No app offers `@rules 2.1` before all of it is there.
