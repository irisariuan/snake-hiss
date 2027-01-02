# Hiss 2.1: everything that changes

**State: agreed on 2027-01-01 and being built.** This is the only list: what is not here
does not change in 2.1. With each part, [LANGUAGE.md](LANGUAGE.md),
[GLOSSARY.md](GLOSSARY.md) and [STANDARDS.md](STANDARDS.md) take it over.

## At a glance

| # | Change | Looks like |
|---|---|---|
| 1 | The version | `@rules 2.1` |
| 2 | Place line: where the whole text goes | `@place mitm` |
| 3 | Place block: where a part of a text goes | `@place mitm { ... }` |
| 4 | One of several values | `connected(a.example\|b.example)` |
| 5 | Types | `text?` `text[]` `text<>` |
| 6 | A written value for nothing | `none` |
| 7 | Functions and triggers of extensions | `use over_limit from extension "kids-time"` |
| 8 | One tab for policy rules and MITM rules | |
| 9 | Rule lists with MITM rules | |
| 10 | One connection has one destination, whatever the order of the lines | |
| 11 | The next action only if the one before it succeeded | `run("check-order", in: request) then set($paid, true)` |
| 12 | Names count in the whole text, or only in their block | `global const` `local const` |
| 13 | Turn a policy on or off when the network changes | `on join("Home") -> turn_off("Work VPN")` |
| 14 | A night belongs to the day on which it began | `night_of == fri` |
| 15 | Redirect to another port, and a second destination if the first fails | `redirect(x.example else y.example, port: 8443)` |
| 16 | Time and variables in the rules of a router | |
| 17 | Everything is unordered, unless you write an order | `replace("a", "b"), replace("b", "c")` |
| 18 | Notes: a line can be right and still deserve a word | |
| 19 | Lines that run in order | `sequence { ... }` |
| 20 | Which line wins where two collide | `a.example -> route, prioritize(10)` |

```
@rules 2.1                                         1  version line
use over_limit from extension "kids-time"          7  use line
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
| *f(x ∪ y) = f(x) ∪ f(y)*, for every function, yours too | `network("Home"\|"Office")` | `network("Home") or network("Office")` |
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
  blocks, `night_of`, `local` names, and that no connection has two destinations.
- The tests run for every pull request, and nothing is merged while one fails.
- They come first, before all other points.

**Where they do not hold, and why**

| Where | What is different |
|---|---|
| Something is not known yet, as the port at a lookup | There is a third answer, "not known". The laws above hold with it. But `x or not x` is then also not known instead of always true, and the connection waits (standard 8). Two lines can also wait where one line with `or` would not. What is done in the end is the same. |
| `then`, `sequence { }` and `else` | are ordered: their order is their meaning (11, 15, 19). Nothing else is. |
| `not` with the contents of a body or a message | That a text is not in there is known only at the end, so `not` is refused there, also twice. |
| A router | It takes some forms only as they are, such as `redirect` for a site by itself. What it cannot do, it refuses with the reason. |
| A variable | All conditions see its value from before the match, so the order of the lines does not matter. |

## 1. The version

| | |
|---|---|
| **Form** | `@rules 2.1` as the first line. The word stays `@rules`. |
| **Means** | The text can use what is in this list. All else means exactly the same as in version 2, but for what 10, 14 and 17 change. |
| **A text with `@rules 2`** | keeps working, without any change, for ever. If it uses something of this list, it is refused, and the message says: write `@rules 2.1`. |
| **Refused** | any other number, as `@rules 2.3`: "these rules are for a newer version of Snake". |
| **Going from 2 to 2.1** | Snake writes the lines that would change their meaning so that they keep it, and shows them before it saves. What it cannot write that way, it names. |
| **An older Snake** | refuses a 2.1 text as a whole (`unexpected "2.1"`). To keep a shared policy from blocking everything there, the shared document gets a new format number: an older app then leaves it alone and says that it is too old. |
| **Which versions go together** | A policy in 2.1 can use rule lists in version 1, 2 and 2.1, and one in version 2 those in 2.1. One in version 1 uses only lists in version 1. |

## 2. Place line

| | |
|---|---|
| **Form** | `@place policy` or `@place mitm`, below the version line and above all else. It can be left out. |
| **Means** | the same as one place block around all rules of the text. |
| **Pasted into a policy or a list in 2.1** | The app makes a block of it, so the rules go where the line says, also below other rules. |
| **Pasted into a text for one place only**, as the MITM tab of a policy in version 2 | It is refused if it is for the other place: "these rules are for the MITM tab". |
| **Without it** | policy rules; in the MITM tab of a policy in version 2, MITM rules. |
| **Refused** | another word; a second one; one below a rule; one in a text that also has place blocks. |

```
@rules 2.1
@place mitm
a.example/ads -> drop
```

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
| **Your own functions** | It is shared out at the call: `f("A"\|"B")` is `f("A") or f("B")`, whatever `f` does with it. So the law holds for every function. |
| **Refused** | a comma between them (`network("A", "B")`), as it stands between arguments; `or` between texts; `\|\|`; several for an argument that takes one. |

These take one value, and say so: `param`, `request_header`, `response_header` and
`extension("NAME")`, as they give one value to compare; the actions, as one connection has
one way; `on time`, which has a comma for that: `on time(08:00), on time(20:00)`.

```
@rules 2.1
var safe = false

bank.example and not network("Home"|"Office") -> drop
games.example and app("Steam"|"Epic Games") -> route
on join("Home"|"Office") -> set($safe, true)
```

## 5. Types of a parameter

`?` means "or nothing" for what stands in front of it. `[]` means several, unordered: the
order does not matter. `<>` means several, ordered: one after the other.

| Type | Takes | `fn f(a: TYPE)` can be called as |
|---|---|---|
| `text` | one text (as today) | `f("A")` |
| `text?` | one text, or nothing | `f("A")` `f(none)` `f()` |
| `text[]` | one or more texts | `f("A")` `f("A"\|"B")` |
| `text[]?` | one or more texts, or nothing at all | `f("A"\|"B")` `f(none)` `f()` |
| `text?[]` | one or more, each of which can be nothing | `f("A"\|none)` `f(none)` |
| `text?[]?` | the same, and it can be left out | `f("A"\|none)` `f(none)` `f()` |
| `site<>` | one or more sites, tried in this order | `f(x.example)` `f(x.example else y.example)` |

- Inside of the function a parameter with `[]` is one value, as each call gets one (4).
- `<>` goes with `site` only: the one ordered choice of values there is, is where `redirect`
  leads (15). For the others it is refused, and the message says so.
- `[]` works for every type that a parameter can have, but for `condition`: several
  conditions are one, joined with `or`. A function that says what to do takes no `[]`.
- A parameter that can be left out says what it then is: `b: text? = none`.
- Editors and the help in the apps show the same words: `network(name: text?[])`,
  `redirect(to: site<>, port: number?)`.
- The values in `[80, 443]` behind `in` are written with commas, as today. `[]` behind a
  name of a type and `<` in a comparison cannot be confused: a type stands only behind the
  colon of a parameter.
- **Refused:** several for a type without `[]`; `none` for a type without `?`; `text?`
  without `= ...`; `text??`, `text[?]`, `text[][]`.

```
@rules 2.1
fn busy(sites: site[]) = connected($sites)
fn either(a: text, b: text? = none) = app($a|$b)

x.example and busy(a.example|b.example) -> drop
y.example and either("Steam") -> drop
```

## 6. none

| | |
|---|---|
| **Form** | `none`, in place of a value |
| **Means** | nothing. Of several values it is left out: `app("A"\|none)` is `app("A")`. For an argument of an action that can be left out, it is as if it was: `drop(for: none)` is `drop`. |
| **Refused** | a fact that has nothing left to ask for: `app(none)`, `network(none)`. It is never "any app", and `not network(none)` is never "always". Also in a comparison with a fact (`port == none`), in a text (`"Hello $name"`) and as a site. |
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
use over_limit, lesson_done from extension "kids-time"
var bonus = false

on lesson_done("maths") -> set($bonus, true, for: 1h)
games.example and over_limit(60, on_fail: drop) and not $bonus -> drop
```

### The use line

| | |
|---|---|
| **Form** | `use NAME from extension "EXTENSION"`. Several names have a comma between them. |
| **Another name** | `use over_limit as kids_limit from extension "kids-time"`: here it is called `kids_limit`. `as` belongs to the name in front of it. |
| **Means** | In this text these names stand for what the extension declares. A name of the extension without a `use` line means nothing. |
| **Where** | Above the first rule of the text or, in a place block, of that block. The names count in the whole text, with `local use` only in that block (12). |
| **The name of the extension** | a text in quotation marks. Capital letters make no difference, as in `extension("NAME")`. |
| **Later words of Hiss** | do not take a name over: what the `use` line says stays. |
| **Refused** | a name that Hiss, a `const`, `var`, `fn` or another `use` line has already (the message shows the form with `as`); a name that the extension does not declare; an extension that is not there; `$name` inside the quotation marks; `use` below a rule or in an `if`; `from` without `extension`; a text with `@rules 2`. |

### @function

| | |
|---|---|
| **Form** | `// @function NAME(PARAMETER: TYPE = VALUE, ...): RESULT`, on one line at the top of the code. The code has a JavaScript function with the same name. |
| **Types** | `text`, `site`, `number`, `boolean`, `time`, `duration`, `speed`, each also with `?` and `[]` as in section 5 |
| **Result** | `boolean`, `number` or `text`. Never a site: an extension does not choose where traffic goes. |
| **In a rule** | A `boolean` is a condition by itself: `over_limit(60)`. A `number` or a `text` is compared: `risk(5) > 7`. |
| **What the script gets** | first the connection, then the arguments in the order of the line. `text`, `site` and `time` (`"22:30"`) come as text, a `duration` as milliseconds, a `speed` as bytes a second, `none` as `null`. A `duration` cannot be `forever` here. Several values are several calls (4), so a script never gets a list. |
| **When it is asked** | only if the rule could still count without it. An answer counts for two seconds for the same connection and the same arguments. |
| **Where** | In conditions of `on connect` and of MITM rules. Not on `on lookup`, `join`, `leave` and `time`, where `extension("NAME")` is not known either. `extension("NAME")` itself is for policy rules only. |
| **Limits** | 16 functions for an extension, 8 parameters each. 10 ms for an answer, and 250 ms for all extensions together that one connection asks, or in MITM rules one request. At most 16 different questions for one of them; each call with other arguments is one. |
| **Refused when the extension is saved** | the types `condition` and `address`; another result; a default other than `none` for a `site`; `forever` or a number above 9,007,199,254,740 as a default; a line longer than 1,000 letters or with a sign that cannot be seen; a parameter called `on_fail`; a parameter without a default behind one that has one; the same name twice; a name without its JavaScript function. |
| **Refused when the rule is saved** | a wrong type or too many arguments; `forever` for a `duration`; a number above 9,007,199,254,740; a `number` or `text` that is not compared; an answer as the argument of an action, as in `redirect(risk(5))` or `set($x, risk(5))`. |

### on_fail, and no answer

| | |
|---|---|
| **No answer** | The extension is too slow, has an error, answers with another type, is paused, is not allowed on this device, or is gone. |
| **Then** | As with `extension("NAME")` today. The rule does not count. If it could have routed the connection, that takes the more protected way. A line with `!` leaves nothing out; in MITM rules it keeps the site closed. |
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
| **A policy in version 2 from before** | is shown as one text, its MITM rules in a block at the end. If both had the same name, both parts go into place blocks, with `local` in front of it. It is only saved that way, and as 2.1, when you change something and save. |
| **How it is saved** | as the one text that you wrote. Rules and MITM rules are no longer two settings. |
| **Version 1** | keeps its two tabs. |
| **Rules from another device** | policy rules and all names count at once, as today. New MITM rules wait for your yes. Meanwhile the whole text that you agreed to before is used for the MITM side. |
| **What you say yes to** | the MITM rules with all names filled in, and the sites that `*` stands for. If a `const` above the block changes what is opened, it asks again. |
| **Where** | Mac, iPhone, iPad, Android, Windows and the page of the router |

## 9. Rule lists with MITM rules

| | |
|---|---|
| **Form** | place blocks, or a place line, in a rule list in 2.1 |
| **Means** | A policy that uses the list gets both parts: the policy rules as today, the MITM rules as if they stood in its own block, below them. |
| **Your yes** | Each policy asks once before it uses the MITM rules of a list. It asks again when these change from another device. Until then only the policy rules count. |
| **Refused** | `turn_on` and `turn_off` in a list, as today. On a router also `redirect`, `extension` and `use` in a list, as today. |
| **A policy in version 2 with its own MITM tab** | uses such a list too, below the rules of its tab. |
| **Today's MITM rule lists** | stay, for policies in version 1. |

## 10. One connection, one destination

`a.example` has `www.a.example` in it. Today the first line wins, so here the second never
counts, and nothing says so:

```
a.example     -> redirect(x.example)
www.a.example -> redirect(y.example)
```

In mathematics a destination is a **function**: each connection has at most one. So these
two lines are a **short form**. Whichever stands first, they stand for:

```
a.example and not www.a.example -> redirect(x.example)
www.a.example                   -> redirect(y.example)
```

| Case | What happens |
|---|---|
| One site is in the other: a name below it, `=name`, a name in a group or pattern that it fits, a smaller network, a longer path | The smaller one counts for its part, the larger one for the rest. If the smaller line has a condition that is not true, the larger one counts there too. |
| A line has a `prioritize` | The higher number counts first, whatever the size of the site (20). |
| The same destination | They can overlap as they like. |
| Nothing in common: other sites, `x` and `not x`, `if` and `else`, `port == 80` and `port == 443`, two times that do not meet | fine |
| They overlap, and none is in the other: `~ads` and `a.example`, the same site with two conditions, a name and an address | **Refused** when you save, and `and not` or `prioritize` is offered: `~ads and not a.example`. |
| Snake cannot tell whether they overlap, as two regular expressions, `network("Home")` and `network("Office")`, or two names of `device` or `app` | counts as an overlap |
| `redirect(x.example\|y.example)` | **refused**: that is two destinations |
| A policy and its rule lists | the same: see 20 |
| A site with several names, as an alias has | A line for the name that was asked for comes before one for another name of it. |
| `turn_on` and `turn_off` of the same policy | It is on, as before. A `prioritize` can say it otherwise. |
| `for:` with two lengths of time | The longer one counts. Without `for:` is the longest. |
| A connection that not everything is known about | waits as long as a smaller line could still count (standard 8). |

It is the same for `fake` and `rewrite`, and for the value that `set` gives one variable. It
costs no protection, as the tunnel and the kill switch are those of the policy in any case.

Two lines can say the same action with different arguments. What one leaves out, the other
can say: `~ads -> drop` and `a.example -> drop(reply: pretend)` go together. Only two
different values for the same argument collide.

## 11. then: one action after another succeeded

| | |
|---|---|
| **Form** | `ACTION then ACTION`, and on: `A then B then C` |
| **Means** | B is done only if A succeeded, and C only if B did. What fails ends the chain. Nothing that was done is taken back. |
| **With a comma** | `A then B, C` is two things: `A then B`, and `C` in any case. `then` holds closer than the comma. |
| **Where** | MITM rules only. No action of a policy rule can fail, so a comma says the same there, and `then` is refused. |
| **Messages** | In a WebSocket each message goes through the chain by itself. |

```
@rules 2.1
@place mitm
var paid = false
shop.example/api -> run("check-order", in: request) then set($paid, true), record
```

`record` is done in any case, and `$paid` is set only if the extension has answered.

**What "succeeded" means**

| Action | It succeeded when | It can stand first |
|---|---|---|
| `run` | the extension answered in time, without an error, and did not block. Also if it changed nothing. In a chain it says `in: request` or `in: response`, as it is two calls otherwise. | yes |
| `replace`, `remove` | the text was there at least once | yes |
| `append` | the body is text, and the end was reached | yes |
| `set_field`, `append_field`, `remove_field` | at least one field was changed | yes |
| `remove_header` | the header was there | yes |
| `set_header`, `add_header`, `record`, `slow`, `set` | always | no: nothing can fail, so a comma says it |

**What can stand behind `then`**

| Action | Behind `then` | Why |
|---|---|---|
| `set`, `record` | always | |
| `run`, the changes of the address, headers and bodies, `slow` | if their part is the same as the one in front, or comes later | What has been passed on cannot be changed any more. |
| a second change of the same body | yes: it works on what the first one made, from the place on where that first succeeded | A body goes on while it is read. |
| `drop`, `fake`, `rewrite` | never | They decide whether and where a request goes. If the step in front failed, it would go to the site after all (standard 8). To block when an extension fails: `run("check-order", on_fail: drop)`. |
| `inspect` | never | It only opens the site, which has to be open already. |

The parts come in this order, whatever the order in the text:

```
request:  run ─▶ address ─▶ headers ─▶ body ─▶ slow ─▶ site
answer:   run ─▶ headers ─▶ slow ─▶ body ─▶ app
```

`slow` in a request slows the body while that goes on, so it cannot wait for a change of the
body. If `then` joins two changes of one text, nothing outside of the chain can change that text;
different fields and headers still go together.

`replace("a", "b", in: response_body) then set_header("X", "1", in: response)` is refused:
the headers are with the app before the body is read.

**Standards:** a new word between actions is an exception to standard 1. `then` is a whole
word and reads as a sentence (4), and is refused there today, so no saved rule changes (13).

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
| **While the network is not known yet** | as after a start or a change of network: a policy that such a line could turn on counts as on. The switch changes before the first connection is decided by the new network. |
| **If Snake was not running** | It remembers the last network, and `on leave` and `on join` start when it runs again. |
| **From one network to another** | `leave` comes first, then `join`. If both are about the same policy, `turn_on` wins, as by the clock. |
| **In which policy** | in one that stays on and counts in every place. |
| **Refused** | `turn_off` of the policy where the line stands, as a policy that is off cannot turn itself on again; `turn_off` with `on join` without a name; `turn_off` with `on leave`; `turn_on` with `on leave` for a policy that goes out directly; in a rule list, as today; on a router, which joins no network. |

**Can someone fake the network?** Not by its name. `"Home"` is the name you gave to a
router with Snake that is saved in the app, not the name of the Wi-Fi. The app knows it by
its key: the router has to sign a new number each time. Another Wi-Fi called "Home" is
not "Home".

**Why no `turn_off` with `on leave`:** to *be* on a network needs that proof, but to *leave*
it needs only silence. Someone on your network who blocks the router's answer could turn
your VPN off that way, or a policy on that goes out directly. Turning on one with a tunnel
or a block is safe.

In another policy than "Work VPN":

```
@rules 2.1
on join("Home")  -> turn_off("Work VPN")
on leave("Home") -> turn_on("Work VPN")
```

## 14. night_of

| | |
|---|---|
| **Form** | `night_of == fri`, `night_of in [fri, sat]`: a new fact, with the same words as `weekday` |
| **Means** | The day on which the night began. The night of Friday goes from Friday 12:00 to Saturday 12:00. |
| **Changes with it** | `weekday` joined by `and` with a range past midnight is refused in 2.1, as nobody can see which day is meant. This goes by the whole condition, with names and every `if` around it filled in, and for `==`, `!=` and `in`. The message shows both ways to write it. |
| **Refused** | `night_of` with a time that has noon in it, as `22:00..13:00` or `09:00..17:00`, as that is two nights |
| **In version 2** | nothing changes: `weekday == fri` stays the day on the calendar |

```
@rules 2.1
games.example and night_of == fri and time in 22:00..07:00 -> drop
```

| | Fri 01:00 | Fri 23:00 | Sat 01:00 | Sat 23:00 |
|---|---|---|---|---|
| `night_of == fri and time in 22:00..07:00` | no | **yes** | **yes** | no |
| `weekday == fri and time in 22:00..07:00` (version 2) | **yes** | **yes** | no | no |

Who really means the second writes `weekday == fri and (time >= 22:00 or time <= 07:00)`.

## 15. redirect: a port, and a second destination

| | |
|---|---|
| **Port** | `redirect(b.example, port: 8443)`, and the same with an address. Without `port:` the port stays, as today. |
| **Second destination** | `redirect(x.example else y.example)`: if `x.example` fails, `y.example` is tried. More than two are possible, 8 at most. `port:` counts for all. |
| **"Failed" means** | It has no address, or no connection could be opened to any of its addresses. A wrong certificate or an error page comes later and is no failure. |
| **Not a failure** | a tunnel that is down. Then the connection waits or is blocked as the policy says, and nothing else is tried. |
| **Protection** | Each destination goes through the same policy, tunnel and kill switch, and each is asked about by `drop` by itself, with the new address and the new port. |
| **Remembered** | What failed is left out for a minute, so that not every connection waits for it. |
| **UDP and QUIC** | Nothing says there that a connection failed, so the first destination counts. An app that gets no answer by QUIC tries TCP by itself. |
| **Encryption** | stays between the app and the new site, as with every redirect. The app still expects the certificate of the old name. |
| **Refused** | port 0, and above 65535; `else` in any other argument. |
| **Why not `b.example:8443`** | An argument with a name needs no new form, and an IPv6 address has colons of its own. |

```
@rules 2.1
nas.example and port == 443 -> redirect(192.0.2.10 else 192.0.2.11, port: 8443)
```

**On a router**

- `else` is refused with the reason: a router only says where a name leads and does not open
  the connection, so it never learns that it failed.
- `port:` moves every port, UDP too, as `port == 443` cannot be asked there.
- It works by the address. If another site has the same address, a device that was led there
  goes to the new port for that site too, as long as it is led. Two rules of yours that lead
  to one address with different ports are refused.

## 16. Time and variables on a router

| New in the policy rules of a router, and `time`, `weekday`, `night_of` also in its MITM rules | How |
|---|---|
| `time`, `weekday`, `night_of` | by the clock of the router. What changes at a minute counts from then on, also for connections that are open. Until the clock of the router is set, they are not known: what blocks does block, and `on time` starts nothing. |
| `on time(...)` with `set`, `turn_on`, `turn_off` | turns the router's own policies on and off |
| `var`, `set` | a value for each device, as in the apps. A condition on a variable goes with `drop` and `route`, not with `redirect`: a device remembers where a name leads, so a new value would count too late |
| `on lookup(...) -> set(...)` | when the device looks the name up at the router |
| `a.example -> set(...)` | also by the lookup, as the router does not see which name a connection is for. A name that the device still remembers starts nothing. |

**Stays refused there, with the reason:** `port`, `protocol`, `app`, `network`, `on join`, `on leave`
(the router does not see them), `device` and `group` (chosen in the policy).

## 17. Everything is unordered, unless you write an order

| | **Unordered** | **Ordered** |
|---|---|---|
| Means | The order does not matter. All see the same original, and are done at once. | One after the other; the next one depends on the one before. |
| Values | `(a\|b)`, `or`, `[80, 443]`, `"A"\|"B"`: type `text[]` | `x else y`: the next one after a failure, type `site<>` |
| Actions | `,` | `then`: the next one after success |
| Lines of a text | always | only in `sequence { }` (19) |
| A policy and its rule lists | always | |

**Everything is unordered. An order exists only where you write it**, with `then`, `sequence { }` or
`else`. That is standard 17. That the headers of a request leave before its body is no order
of rules: a request is made that way.

So `replace("a", "b"), replace("b", "c")` makes `b c` out of `a b`, in whichever order the
two are written. Today it makes `c c`.

**If Snake cannot be sure that two things are unordered, that is an error** when you save. The
message offers `then`, `sequence { }` or `prioritize` where they fit. It is the same for two actions behind one comma and
for two lines whose sites overlap.

| Two of these, for the same request | Unordered, if |
|---|---|
| `replace`, `remove` in the same part | both look for plain texts, and these can never overlap: none is in the other, and none begins as the other ends. A regular expression beside another change of the same part collides. |
| the same, and both put the same text there | always, for plain texts, also if they overlap: the match that begins first counts, then the longest. `replace("ab", "x"), replace("bc", "x")` makes `xc` out of `abc`, in any order. |
| the same, and a text to look for has a `$name` in it | A `const` is known when you save, so it is like any text. For a `var` Snake looks for a proof, see below. A part of the request such as `$path` can be anything. |
| `replace` or `remove`, and `append` | always: what is added is not searched |
| `append` twice, `add_header` twice with one name | only if they add the same |
| `set_field`, `append_field`, `remove_field` | the fields are different, and none is inside of the other. Beside a `replace` of the same body they are refused. |
| `set_header`, `add_header`, `remove_header` | the names are different. Beside a `replace` in the same headers they are refused. |
| `run` twice, in the same part | never: an extension can change everything. Write `then`. |
| `set` twice | the variables are different, or the values are the same (see also 10) |
| `slow` twice | only if they say the same |
| `rewrite`, and a change of `request_url` | never |
| `drop`, `record`, `inspect`, and anything | always. A condition, `record` and `drop` see what came, not what was made of it. |
| Changes of different parts | always: the parts have a fixed order of their own (11) |

**A text to look for that is a variable.** `replace("$v", "b"), replace("$w", "b")` is always
fine: if both are equal, the result is the same. In `replace("$v", "b"), replace("$w", "c")`
they must never be equal, or one in the other. Snake never guesses that, but it takes the
line if it finds a **proof**:

| Proof | Example |
|---|---|
| All values are known | The value of a `var` is the one it starts with, or one that a `set` in the text gives it. If all of them are written in the text, each of the one is tried with each of the other. |
| A condition rules it out | `$v == "x" and $w == "y"` in the same line, or in an `if` around it. `not ($v == "x")` takes `"x"` away. It is asked before anything is changed. |
| A `set` can never count | Its line can never match, also because of the values that variables can have. Then its value is left out, and the rest is looked at again. A `set` with `port == 443` counts for a line with `port == 80`, as a variable keeps its value. |
| It takes too long to tell | Snake stops at a fixed limit. What is not proven is refused. |
| None | `$v` can get a value from outside, as from a part of the request or a fact. The line is refused, and the message names `$v` and the line that gives it that value. |

The ways out are a condition, a `const`, `then`, `sequence { }` or `prioritize`. The same proof is used for every pair in
the table. A value that was kept from before the text was changed, and is not among those that
the text can give, no longer counts: the variable starts anew.

- Two exact doubles are one: `a.example, www.a.example -> append("x")` adds it once, and so do
  the two lines that it stands for.
- "B after A, whatever A did" is `sequence { }` with a line for each.
- A text to look for that is empty at the moment, as of a `var` that was never set, finds nothing.
- Snake does such things in one pass, so it costs no more than today.

## 18. Notes

A line can have one clear meaning and still be easy to read wrong, or never count. Then it
is saved, and the editor shows a note on it.

| Line | Note |
|---|---|
| `a.example, b.example and port == 443` | "The port counts for `b.example` only." It is short for `a.example, (b.example and port == 443)`, as × comes before +. |
| `$mode == "x" -> drop`, and nothing ever gives `$mode` that value | "This line never counts: `$mode` is never `x`." |
| `www.a.example -> route` and `a.example -> drop` | "`route` never counts here: line 2 is for all of this too, and `drop` comes before it." Not with `redirect` instead of `drop`: for a site that is only an alias of `www.a.example` the `route` still counts. |
| `a.example -> route` and `ads.a.example -> drop` | "Line 2 can block a part of this: ads.a.example." For many, the count and three examples. |
| `a.example -> route, prioritize(10)` and `a.example -> drop` | "This line can lift the block of line 2." |

`a.example or b.example and port == 443` stays refused, as today: `or` and `and` look alike,
and a comma does not. It was never a short form.

## 19. sequence { }: lines that run in order

| | |
|---|---|
| **Form** | `sequence {`, the rules, and `}` on a line of its own |
| **Means** | The changes of these lines are made from top to bottom, and each sees what those before it made. A line that does not match, or finds nothing, is skipped, and the next one goes on. |
| **The difference to `then`** | `then` goes on only after a success. |
| **Conditions** | of all its lines are asked before the first one does anything, as everywhere. So a `set` in one line does not change whether the next one matches. |
| **`set` twice** | of one variable: the last one that matches stays. |
| **What it does not change** | which of `drop`, `redirect`, `fake`, `rewrite` and `route` wins: that is a matter of priority (20). |
| **Towards other lines** | The block as a whole is unordered towards all lines outside, and the same proofs are asked for (17). If more than one of its lines changes the same text, no line outside can change that text for the same requests: it would have to stand before, behind and between them at once. |
| **Where** | in policy rules and in MITM rules, in a place block, in an `if`, and in a rule list. An `if` can stand in it. |
| **Refused** | a `sequence` in a `sequence`, as it says nothing more; `const`, `var`, `fn`, `use` or a place block in it; a line that changes what an earlier line of the block lets go already, as headers behind a body (the parts are in 11). |
| **Cost** | as the changes of one line behind the other today |

```
@rules 2.1
@place mitm
sequence {
  a.example -> replace(/[0-9]+/, "n", in: response_body)
  a.example -> replace(/n+/, "N", in: response_body)
}
```

## 20. prioritize, and who wins

Where two lines collide, the one with the higher **priority** counts. Priority has two numbers,
and they are compared in this order:

| | Number | Who says it |
|---|---|---|
| 1 | the one from `prioritize(N)`; without it 0 | you, for a line |
| 2 | the **built-in number** of the action | Hiss. Nobody can change it. |

| In policy rules | Built-in number | In MITM rules | Built-in number |
|---|---|---|---|
| `drop` | 30 | `drop` | 40 |
| `redirect` | 20 | `fake` | 30 |
| `route` | 10 | `rewrite` | 20 |

These are in the same order as today, so nothing changes its result. All other actions have
no number, as they never exclude each other. If both numbers are equal, the smaller site
counts (10). If there are still two results, the line is refused.

It is a **maximum**, and a maximum does not care for order: *max(a, b) = max(b, a)*. So it is no
hidden order (standard 17).

| | |
|---|---|
| **Form** | `TRIGGER -> ACTION, prioritize(10)` |
| **Number** | a whole number from -1000 to 1000, known when you save: a `const` can stand there, a `var` cannot |
| **Counts for** | the whole line. Once in a line. |
| **Above a `drop`** | A higher number lifts a line above a `drop`, as you wrote it down. The editor shows each block that it lifts. |
| **Changes that collide** | `replace("a", "b")` and `replace("a", "c")` in two lines: only the one with the higher number is done. What does not collide is done in any case. |
| **Not known yet** | If a line with a higher number could still match, nothing is decided, and the traffic waits or stops (standard 8). |
| **Kept (`for:`)** | What is kept keeps the number of its line: a route above a `drop` stays above it until its time is over. |
| **`!`** | stands above all numbers: it leaves the site to other policies, and has no `->`. |
| **Protection** | It compares lines of rules, and nothing else. The kill switch, the tunnel, and the privacy settings of a policy are not rules, and no number reaches them. |
| **Refused** | alone on a line (`-> prioritize(10)`); twice; with `!`; a broken number |

```
@rules 2.1
~ads                -> drop
ads.shop.example    -> route, prioritize(10)
```

**A policy and its rule lists** are unordered as well:

1. Each text finds the line that counts in it, by both numbers.
2. These lines are compared with each other. The number of a list does not count there, it
   is 0: a list that comes from elsewhere cannot lift itself above your policy. The number of a
   line of the policy itself counts.
3. If there are still two results, you get an error when you save. It names the list and the line. The
   way out is a line of your own with `prioritize`.

**A list that changes later by itself** can collide only then. The policy goes on working. The
connections or requests for which there are two results are blocked, Activity says why, and
the policy shows a note. So nothing is guessed, and a list gains no power, as it can block
with `drop` already.

A policy or a list in version 2 keeps its order, as before. Which **policy** takes a connection
is no question of Hiss: it is the order that you give the policies in the app.

## Corrections to the documents

Nothing changes in what rules do.

| Where | What was wrong | Suggestion |
|---|---|---|
| LANGUAGE.md, "Which rule wins" | It says "whatever the order of the lines", and then "the first counts". | Goes away with 10. In a 2.1 text the order of lines never counts. |
| STANDARDS.md, 4 | It forbids abbreviations, but `fn`, `var`, `const`, `param`, `id`, `pid`, `tcp`, `mon` and the units exist. | Write these down as the exception, as you agreed. New ones need a yes. |
| STANDARDS.md | It has no standard for the laws, and none for order. | Add standards 16 and 17. |
| STANDARDS.md, 1 | It allows no new signs. | Write `[]`, `<>` and `?` in types, the markers, `use`, `then` and `else` between values down as exceptions. |
| STANDARDS.md, 10 | It says that nothing changes when lines are sorted. | Holds from 2.1 on. It is written anew: priority decides, not the line (20). |
| GLOSSARY.md | `connected(SITE)` "takes no group and no choice". | Changes with section 4. |
| LANGUAGE.md, commas between actions | It does not say in which order they are done. | Write down sections 11 and 17. |
| LANGUAGE.md and the help for `network` | They say "the Wi-Fi or other network the device is on". It is the name of a saved router. | Say that. |

## Order of the work

1. The tests of the laws, and standard 16
2. The language here: sections 1 to 6, 10 to 12, 14, 17 to 20, and the forms of 13 and 15
3. Section 7, here and in the apps' core
4. The apps' core: 8, 9, 13, 15
5. The router: 8, 9, 15, 16. Its converter writes the smaller site of two redirects first.
6. The one tab, in the four apps and on the router's page

They are released together as 2.1. No app offers `@rules 2.1` before all of it is there.
