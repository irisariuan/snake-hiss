# What version 2.2 of Hiss changes

The one list of what `@rules 2.2` brings. What a word means stands in the
[glossary](GLOSSARY.md), and every item is checked against the [standards](STANDARDS.md).

| # | New | Looks like |
|---|---|---|
| 1 | Version line | `@rules 2.2` |
| 2 | App block: rules for apps | `@place app { ... }` |
| 3 | Each block has a state of its own on each device | `Off on this iPhone: it cannot tell apps apart` |
| 4 | The Apps box of a policy goes into its text | `app("Slack")` |
| 5 | A rule list only for some apps | `if app("Slack") { use list "Work sites" }` |
| 6 | Rules only on one device, in Hiss too: **planned, not in the apps yet** | a second text, "Only on this device" |
| 7 | `=>` for a function that does something | `fn quiet() => drop(reply: pretend)` |
| 8 | A function says what comes out | `fn below(name: site): site = **.$name` |
| 9 | A function for values of any type | `fn same<T: text\|number>(a: T, b: T): condition = $a == $b` |
| 10 | Calculations: `+ - *` between numbers, and 17 functions | `$n + 1`, `lowercase($name)`: see [Calculating](LANGUAGE.md#calculating) and [Functions](GLOSSARY.md#functions) |
| 11 | Leaving out is an action | `bank.example -> exclude`, `!bank.example` for short |
| 12 | One sign for each "several" | `,` a rule for each, `\|` any of these, `[ ]` all of these, `or` joins conditions |
| 13 | `for:` says when the time starts | `fixed 10m`, `renewed 10m`, `idle 10m` |
| 14 | Actions for other sites than the one that started the rule | `a.example -> route(^\|b.example, for: renewed 10m)` |
| 15 | `drop` ends connections that are open | `drop(cut: false)` only blocks new ones |
| 16 | An action that ends connections once | `login.example -> cut(media.example)` |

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

@place mitm {
  work.example/ads -> drop
}
```

| Device | App block | Policy block | MITM block |
|---|---|---|---|
| Mac, Windows, Android | works | works | works while HTTPS interception is on |
| iPhone, iPad, Linux | off | works | works while HTTPS interception is on |
| Router | off | works | works while HTTPS interception is on |

## 1. Version line

A text in 2.1 stays as it is and means the same for ever (standard 13). What is new here
needs `@rules 2.2`, and the message for 2 and 2.1 says so. An older Snake refuses a 2.2
text as a whole, so a shared document with such a text gets a new format number. One with 2.1
keeps its number, so that older apps go on with the sync.

## 2. App block

| | |
|---|---|
| **Form** | `@place app {`, the rules, and `}` on a line of its own. `@place app` alone for a whole text. |
| **Means** | Policy rules that only count for the apps they name. They count together with those of the policy blocks: a connection is taken if a rule of any block takes it, unless a `!` or a `drop` fits it. |
| **Alone on a line** | `app("Slack")` takes the whole app. |
| **Every rule names an app** | so that the block can be left out as a whole. A rule that also fits without one is refused, as `work.example` or `not app("curl") and a.example`: "this rule is not only for an app: it goes into @place policy". |
| **How that is checked** | Every `app(...)` is taken as "no" and everything else as "not known". If the trigger with its conditions is then surely "no", the rule is only for apps. |
| **What cannot stand in it** | a trigger that has no connection (`on join`, `on leave`, `on time`, one of an extension), as no app belongs to it. `const`, `var`, `fn` and `use` can. |
| **It does not limit the other blocks** | `work.example` in a policy block is for every app. Work sites from Slack only are one rule: `app("Slack") and work.example`. |
| **But `!app("Safari")` does** | as every `!` does: it leaves the app to other policies, whatever the other rules say. |
| **`app(...)` elsewhere** | stays allowed in the other blocks, as in 2.1. Where apps are not known, the editor marks the line. |
| **Priority** | as in the policy blocks: the block makes no difference. |
| **In a rule list** | allowed, with the same meaning. |
| **Refused** | as for the other blocks; also `Slack` without `app(...)`, as a bare name is a site (standard 2). |

## 3. The state of a block

| State | When |
|---|---|
| **Works here** | the device can do all of it |
| **Off here** | the device cannot do it: apps on an iPhone, an iPad, Linux and the router |
| **Waits for your yes** | MITM rules that came from elsewhere |
| **HTTPS interception is off** | MITM rules, while the switch is off |

- A block that is off or waits leaves out its own rules and nothing else. All others work
  as they are written.
- It is still read and checked on every device (standard 7). Its names count in the whole
  text, and `*` means its sites too, so that the other blocks mean the same everywhere.
  What is off answers each `app(...)` with "no".
- **Nothing left is not the same as nothing written.** Whether a policy has rules is asked of
  its text with the blocks that are off. A policy whose routing rules all stand in a block that
  is off takes nothing. It never counts as one without rules, which on the router is for all
  traffic of its devices, and which lets MITM rules open what no policy takes. What waits for
  a yes, and its mark, go by the same.
- It is always shown, with the reason, in the editor and in the list of policies (standard
  12: nothing is accepted and then does nothing without a word).
- The line of its state says what follows from it, each only if the block has such a rule:

| In the block that is off | The line says |
|---|---|
| `app("Slack")` | Slack does not go through this policy here |
| `... -> drop` | what it blocks is not blocked here |
| `!app("Safari")` | Safari is not left out here |
| `... -> set($x, ...)` | $x is not set here |

- MITM rules only open connections that the policy takes. If all their sites are taken by an
  app block that is off, their own state says so: "Nothing to open here: the sites are in the
  app block, which is off".
- The core tells the state, with the lines of the block and the reason as a word. The apps
  show it, and have no list of their own (standard 14).

## 4. The Apps box

It goes away for policies in 2.2. Changing a policy shows its text first, as from 1 to 2.

| In the box | In the text |
|---|---|
| apps, and the policy routes no site of its own | `app("Slack")` in the app block. Rules that only block or leave out go behind an `if`, as below. |
| apps and sites: those sites from those apps | `if app("Slack") { ... }` around the sites, in the app block |
| rule lists, which count for the same apps | `use list "..."` inside of that `if` (item 5) |
| apps left out | `!app("Safari")` in the app block, above all others |
| names with `*`, patterns `re:`, paths, `folder:`, `id:`, `pid:`, `children`, `where:` | the arguments that `app(...)` has already |
| `tag`, `route=false` | a `const` with the name of the tag, and no line that takes the app |
| `device:` and `group:` | `if device("...") { ... }` in the policy block, as they are no apps; left out: `!device("...")` there. With apps in the same box all of it stands in the policy block, as `if app("...") or device("...") { ... }`: a line in two blocks would be done twice, as `set($n, not $n)`. |

- What stands outside of the `if`: `const`, `var`, `fn`, `use`, rules for a time or for a
  network (`on time`, `on join`, `on leave`, also with `turn_on` and `turn_off`), and the
  MITM block. They never asked for the app.
- So nobody's sites count for more apps than before. Who wants them on an iPhone too moves
  them into a policy block.
- **All or nothing.** If one line of a policy cannot keep its meaning, the policy stays in its
  old version with its box, and the page says which line and why.
- Lines that make a policy with apps in its box stay in 2.1:
  - `on lookup(...)`, also in its rule lists: with the box any app could look the name up,
    and often a service of the system does it for all. In the text only the app itself counts.
  - one line for a connection and for something else, as `a.example, on time(08:00) -> ...`;
  - a `drop` with a number below 0 where the apps alone are taken: that line would win.
- The test for it: the policy before and the text after are asked for the same connections,
  for every form that an entry of the box can have.
- **An app that is left out** with `!app("Safari")` alone is also left out of leak protection,
  as with the box.
- **The one difference:** while it is not known which app connects, a `drop` and leak
  protection for an app hold too, where the box let it pass. The page says so before the change.

**All Traffic** is about what the policy takes besides its rules. It goes by the lines that
have only an app or a device, as `app("Slack")`, `!app("Safari")` or `device("tv")`. Only
rules that take something count here: a `drop` or `set` for an app changes nothing about it.

| In the text | All Traffic means |
|---|---|
| no rule that takes an app or a device | all traffic, as now |
| such lines | all traffic of those apps and devices |
| only lines with `!` | all traffic but theirs; all traffic where the block is off |
| takes apps or devices, but only with sites or conditions | nothing more than the rules |
| takes apps, and the block is off here | nothing more than the rules, never that of every app (standard 8) |

- If the box has apps and All Traffic is on, the text gets `app("Slack")` alone on a line too.
- These lines also count while All Traffic is on and the other rules are kept but not used.
- Only the policy's own text says that. Such a line in a rule list is a rule like others.
- While All Traffic is on, such a line says for whom it is, and is no rule of its own: the
  networks that the device is on stay out, as with the box. One with `prioritize` or `share:`,
  in a `sequence`, or beside an exclusion with a lower number, does more than that, so it stays a rule too: for its apps these networks
  are taken as well.
- A text in 2.1 with All Traffic, no apps in the box and a rule that takes an app only with
  sites is not changed to 2.2. The page says which line.
- This is the one exception to the law of blocks that are off (16).

**The fields stay.** Add App, the lists of apps and the fields for sites write a new line into
the block where it belongs, and make the block if there is none. They never change or sort a
line that is there. This goes for all four apps. The router keeps its own list of devices: its
page gets no fields for apps, reads an app block and shows it as off.

## 5. A rule list only for some apps

`use list "Work sites"` brings in a rule list. Inside of an `if` its policy rules count only
while the `if` does, also its `!`.

- The `if` asks for no site, as the list has its own. If the list has a rule
  `on lookup(...)`, it asks for no port, protocol or extension either.
- Its `const`, `var` and `fn`, its rules without a connection and its MITM block count as if
  the list were chosen for the policy: they never asked for an app.
- The lists of a policy are those that its text names, and no others. A tick in an editor
  writes the line.
- A list in version 1 can be named too. Several in the same `if` are read together, as now.
- Renaming a list changes its name in the texts that use it, also in the rules of a router that
  is followed. Deleting one that a text names is refused, with the name of the policy.
- Refused: a name that no list has; in a rule list itself, so that lists cannot lead back to
  each other; twice for one list in one block.

## 6. Only on this device

**Planned: no app has it yet.** Until then a policy with something that is kept on one device
stays in its version, so nothing is lost.

A second text of a policy, in Hiss, that stays on one device and is never synced. It counts
together with the first one and has its own names. Version 1 can keep single rules and apps
on one device; for Hiss only the apps in the box could stay.

- A policy is not synced while the others would take more without its second text: more apps,
  more sites, or more that is opened. The page says why, as now.
- MITM rules in it need no yes, as they come from this device.
- An app that does not know the text keeps it when it saves. An export leaves it out, and the
  history of changes stays on the device with it.
- An app that is kept here and shares the sites of the policy has no form in two texts. Such a
  policy is not changed to 2.2, and the page says so.

## 7 to 9. Functions

`fn NAME<T>(PARAMETER: TYPE, ...): RESULT = ANSWER`, or `=> ACTIONS`

```
fn below(name: site): site = **.$name
fn quiet(time: duration = 10m) => drop(reply: pretend, for: renewed $time)
fn one_of<T: text|number>(x: T, a: T, b: T): condition = $x == $a or $x == $b
```

| | |
|---|---|
| **`=>`** | in front of what a function does. It takes the place of `= ->`, so that there is one form (standard 3). Changing a text to 2.2 rewrites it; 2.1 keeps `= ->`. |
| **Where not** | `a.example => drop` and `port => 443` are refused, with the sign that was meant. |
| **Result** | behind the `)`: `site`, `address`, `condition`, `text`, `number`, `duration`, `speed`, `time`, `boolean`. It can be left out. If it is there and something else comes out, that is told at the function, used or not. A function with `=>` has none. |
| **Where a result can stand** | A site or a condition where one goes, as now. Any other value wherever a value of that type goes: given to something, on either side of a comparison, in `set`. |
| **Comparing** | `==` and `!=` stand between two values of the same type: text, number, duration, speed, time, boolean. |
| **Generic** | `<T>` names a type that is found from what is given. It begins with a capital letter. The same `T` is the same type each time: `one_of(1, "a", "b")` is refused. |
| **Bound** | `<T: text\|number>` lists the types it can be; without it all. The function is checked for each of them when it is saved. |
| **Never in a call** | `one_of<text>(...)` is refused: the type is known from the values. |
| **Refused** | a `T` that no parameter has, as it could not be found; two with one name. |
| **Several types** | `text\|number` can also stand at a parameter. |
| **Default** | a site needs no parentheses any more: `fn f(s: site = a.example)`. |

## 11. Leaving out is an action

| | |
|---|---|
| **Form** | `SITE -> exclude`, and `!SITE` as its short form: both are the same rule (standard 16). Several triggers go in one line, as `a.example, b.example -> exclude`. |
| **Means** | The connection is left to the other policies. It comes before `drop`, `redirect` and `route`, and nothing is `set` for it. |
| **Number** | 40, above `drop` with 30. So the priority is the same two numbers as for every other action (standard 10), and no longer a rule of its own. |
| **`exclude(route)`** | takes away the `route` lines that it comes before, and nothing else: a `drop` or a `redirect` is done as if it were not there. |
| **A line above it** | `login.bank.example -> route, prioritize(1)` counts although `!bank.example` stands there. In 2.1 nothing could. |
| **In the MITM block** | `exclude` and `!` stand above all, as before: a site that stays closed shows nothing that a rule could change. `prioritize` in the same line is refused. |
| **Alone in its line** | only `prioritize` goes with it. |
| **No `on`** | it counts for everything that starts a policy rule, as `!` always did; `on lookup(...) -> exclude` is refused. |
| **While something is not known** | an exclusion opens a way, so it counts only if it is certain. A rule that could still come before it is waited for. |
| **In a rule list** | its `prioritize` counts inside the list only, as for every line. |
| **On a router** | `exclude` for names. `exclude(route)`, and a line that comes before an exclusion it can meet, are refused with the reason. |
| **From 2.1** | `!SITE` stays. If a line of the text has a `prioritize` above 0, it becomes `SITE -> exclude, prioritize(N)` with the highest of these numbers, so that it still stands above them. |

## 12. One sign for each "several"

| Sign | Means | In 2.1 |
|---|---|---|
| `,` | a rule for each; also between arguments and actions | the same |
| `\|` | any of these sites or values: `a.example\|b.example`, `port == (80\|443)` | only in `( )`, and never behind a comparison |
| `[ ]` | all of these, in this order: `header: ["A: 1", "B: 2"]` | also any of these, behind `in` |
| `or` | joins conditions: `a.example or app("Slack")` | also sites |

| | |
|---|---|
| **How close** | `\|` makes one site or value, so it comes before `not`, a comparison, `and` and `or`. |
| **Comparing** | `==` with several is "one of them", `!=` "none of them", `in` also takes ranges: `status in (404\|500..599)`. `contains` and `matches`: one of them fits. `<` and `>` take one value. |
| **Behind `in` alone** | a name can stand there, whether it is for one value or several: `port in $web`. |
| **A `const`** | `const web = (80\|443)`. What it holds is known where it is used. |
| **Comma and `and`** | `a.example, b.example and port == 443` is refused, as people read it in two ways. It is `a.example, (b.example and port == 443)`, or `a.example\|b.example and port == 443`. So also for `(on time(22:00) and weekday == fri)`. |
| **Refused** | `or` between two sites, `[ ]` for any of these, a condition beside `\|`; each with the form that is meant. |
| **How many** | 1000 between `\|`, where 2.1 took 100. |
| **From 2.1** | all of it is written anew: `in [80, 443]` as `in (80\|443)`, `in [80]` as `== 80`, `in [400..499]` as `in 400..499`, `or` between sites as `\|`, with sites that stood apart side by side, and parentheses around a trigger with `and` beside a comma. No form have: more than 1000 sites or values in one place, a `const` with a list that stands behind `in` and is also given to an action, and `!=` in a function with a parameter for several (see below). Such a policy stays in 2.1, and the page says which line. |
| **In a function** | One with a parameter for several, as `n: number[]`, counts for each of them by itself, so `f(80\|443)` is `f(80) or f(443)` (standard 16). `port != $n` in it would fit every port and is refused: `port == $n`, with `not f(80\|443)`. |

## 13. Lifetimes

| | |
|---|---|
| **Type** | `lifetime`: `fixed`, `renewed` or `idle` with a length of time behind it, or `forever`. `for:` takes one, and a parameter of a `fn` can be one. It is no result of a `fn`, and none of several types. |
| **When the time starts** | `fixed`: the first time, never made longer. `renewed`: again each time. `idle`: once no connection is open any more, for `route` only. |
| **No plain time** | `for: 10m` is refused, and the message shows the forms. |
| **From 2.1** | `route(for: 10m)` becomes `idle 10m`; behind `on lookup`, and for `drop` and `set`, `renewed 10m`. That is what they did. A line or a `fn` that routes both behind `on lookup` and without it has no one word: then the text stays in 2.1, and the message asks for one of each. |
| **On a router** | `idle`, and `renewed` for `drop` and behind `on lookup`. The rest is refused with the reason. |
| **Standard** | 18. |

## 14. What an action is done to

| | |
|---|---|
| **Parameter** | `sites`, of `route`, `drop`, `redirect` and `exclude`. It is the first one of `route` and `drop`, and has to be named in `redirect` and `exclude`, where something else stands first. |
| **`^`** | the trigger site: the one that started the rule. It is the default. |
| **`^^`** | all trigger sites: each that the trigger names, without those behind `not`. A comma begins a new trigger. If there is none, it is an error. |
| **Same as** | `a.example -> route(b.example, for: renewed 10m)` is a `var` that `a.example` sets for that time, and `b.example and $it -> route` (standard 16). |
| **`for:`** | is needed for other sites: `renewed`, `fixed` or `forever`. `idle` and `share:` are refused there. `redirect` and `exclude` take `for:` only with other sites. |
| **Not in** | the MITM block, an app block for other sites, and rules of `on join`, `on leave` and `on time`. |
| **On a router** | as far as a variable goes there: with `route` and `drop`, not with `redirect` and `exclude`. |
| **From 2.1** | nothing changes. |

## 15. What is open when a drop starts

| | |
|---|---|
| **`drop`** | blocks new connections, and ends those that are open as soon as it fits: by the clock, a variable, the network, or a saved change. |
| **`drop(cut: false)`** | only blocks new ones, as every `drop` in the apps did before. |
| **Two lines** | what one leaves out the other can say, as with `reply:`. `cut: true` and `cut: false` for one site are an error. |
| **From 2.1** | the text stays as it is, and a note says that open connections end from then on. |
| **On a router** | `drop` ends them in every version of the rules. `cut: false` goes there too. |

## 16. Ending connections once

| | |
|---|---|
| **`cut`** | ends what is open to its sites when its rule starts, and blocks nothing. |
| **Sites** | as for `route`: `^` if left out, `^^`, or others. It takes no `for:`, as it is done once. |
| **Starts with** | a connection, a lookup, the clock, a network, a trigger of an extension. The last three have no site, so there it needs its sites. |
| **Goes on** | the connection that started it, and others to that site from the last two seconds. |
| **Beside other actions** | it goes with each of them, and has no priority: `a.example -> route, cut(b.example)`. |
| **In 2.1** | `cut` is a free name there. The change to 2.2 renames a `fn cut` to `my_cut`. |

## Checked against the standards

| # | |
|---|---|
| 2 | `app("Slack")` means the same in every block. A bare `Slack` in this one alone would not. |
| 2, 3 | Each of `,`, `\|`, `[ ]` and `or` has one meaning, and each meaning one sign. |
| 3 | The block for routes keeps its name `@place policy`. `@place route` would be a second name for it, and it also holds `drop` and `redirect`. |
| 8 | Leaving a block out never makes a rule of another one count for more than is written there. |
| 12 | What a device cannot do is off and says so. |
| 13 | It is a new version, as 2.1 is in use. |
| 16 | The law for the tests: a block that is off gives the same answers as one in which every `app(...)` is "no", but for All Traffic (item 4). |
