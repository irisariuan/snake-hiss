# Standards of Hiss, the rule language

Every new or changed rule is checked against this list before it is built. The
answer to a request says for each number that matters whether it fits, and when
it does not, names the form that would.

| # | Standard | It fits when | It does not |
|---|---|---|---|
| 1 | **One shape.** `TRIGGER -> ACTION(arguments)`; a site alone is short for `on connect(SITE)`. Commas join several triggers or several actions. | it is a new trigger, a new fact, a new action or a new argument | it needs a new sign, a new separator, or its own grammar |
| 2 | **One meaning.** A text can be read in one way only, in every place. | the same words mean the same in a policy and in the MITM tab | the reader has to know the place or the order to understand it |
| 3 | **One way to say it.** | nothing that exists can say it | it is a second spelling, unless the first is clearly longer for something used daily |
| 4 | **Reads as a sentence.** Facts are nouns, actions are verbs, triggers go behind `on`, whole words in small letters with `_`. | someone who never saw it can say what it does | abbreviations, `true` or a number without a name beside it |
| 5 | **Typed.** Every fact, argument, parameter and variable has one type. | the type is one of those there are, and a wrong value is refused at save | "a text that is read as something" |
| 6 | **Never guessed.** What is unclear is refused, with the text that would work. | the mistake can be told, with its place in the line | it is accepted and does something else, or nothing |
| 7 | **Checked before it is used.** Contradictions, rules that never count and names that lead to themselves are found at save. | the check can be written | it is only noticed while traffic runs |
| 8 | **Fails safe.** What is not known yet is neither yes nor no. | while a stricter rule could still fit, traffic waits or stops | traffic goes on as if the answer were no |
| 9 | **Always ends.** No loops, no recursion, a limit on size. | its cost can be told from its text | it can run for as long as someone's input decides |
| 10 | **Priority decides, not the line.** Where rules collide, the higher `prioritize` number wins, then the higher built-in number of the action. If both are equal and there are still two results, it is an error. A priority counts only inside its own text. | a new action has its built-in number, or can never exclude another one | the meaning changes when lines are sorted or lists are joined |
| 11 | **A list of names is a list of rules.** One name on a line works. | a plain list from elsewhere still loads | names need something around them |
| 12 | **Same everywhere.** | it works on every platform, or is refused with the reason where it cannot | it is accepted and does nothing there |
| 13 | **Never changes under a saved rule.** | what is saved means the same after an update | it does not: then it goes in the next version of the language |
| 14 | **In the table.** Triggers, facts and actions are lines in `places.go`, functions in `calc.go`. | suggestions, colours, help and checks come from there, for every app | an app has its own list or its own parser |
| 15 | **Passive.** What a rule does is triggered by the person, their traffic, or a time of day that they wrote down. A function only works out an answer. | it acts when traffic matches; memory that starts so (`var`, `for: renewed 10m`) fits too. By the clock: something simple that the person could do with one tap and take back, as turning a policy on | it repeats in short steps, fetches or stores something: that is for an extension, which a rule can ask. By the clock: anything that blocks, sends or deletes by itself |
| 16 | **Lawful.** A site or a condition is a set of connections, and the laws of sets hold for it: all ten rules of replacement, and that what stands over several is shared out to each. | its law stands in the tests, and holds for every answer, also "not known" | a short form means something else than the same written out |
| 17 | **Everything is unordered.** An order exists only where you write it: with `then`, `sequence { }` or `else`. It is so for values, actions, lines and lists. | it is unordered, which is proven when it is saved, or it stands in one of these three | something happens first because it was written first |
| 18 | **Everything says how long it lasts.** What a rule does ends with its connection, unless the rule says longer, and a variable lasts until it is set again. A time says when it starts: `fixed`, `renewed` or `idle`. | the end can be told from the text | it ends at a time that only the guide tells, or goes on for other sites without saying how long |

A request that breaks 2, 5, 6, 8, 9, 13, 15, 16, 17 or 18 is not built in that form. For the
others the person can decide on an exception, which is written down here.

New things are called by the names in the [glossary](GLOSSARY.md), and a new trigger,
fact, action or type gets its line there.

## Decided

- `(a.example, b.example)` stays refused (2027-01-01). `|` says it already (3), and a comma
  stands between whole triggers (2).
- Each "several" has one sign (2027-01-02): `,` a rule for each, `|` any of these sites or
  values, `[ ]` all of these in this order, `or` one of these conditions (2, 3). A new form
  that takes several uses the one that means it. Where `,` and `and` meet, parentheses say what
  belongs together (6).
- `for:` takes a lifetime, and no time without its word (2027-01-02): `for: 10m` meant three
  things, by the action and the trigger (2, 6, 18). `idle` is for `route` alone, as nothing else
  has a connection that stays open (12). Of `fixed 10m` nothing that happens later makes more.
- An action takes the sites that it is done to, `^` if nothing is said (2027-01-02). For other
  sites it says how long (6), and is short for a variable and a second rule, so nothing new has to
  be known of priorities or of what is not known yet (8, 16).
- `drop` ends what is open, and `cut: false` says otherwise (2027-01-02): a block that lets the
  most used connection go on is not what its name says (2, 8).
- `@place policy` and `@place mitm` say where the rules of a text go (2027-01-01). The
  line can be left out, and never changes what a rule means: it only refuses rules in
  the wrong place (2, 6).
- Leaving out is an action with a number, `exclude`, and `!` is its short form (2027-01-02).
  So one rule less stands beside the priorities (10, 16). In the MITM block it stays above
  all, as no rule can change what is not opened (8).
- `@place app { }` holds the policy rules that are for apps (2027-01-02). It is no third
  place: it says which rules a device without apps leaves out, and each of them has to name
  an app, so that leaving them out changes nothing else (8, 12). The apps stand in `app( )`
  there too, as a bare name is a site everywhere (2).
- `|` stands between several values of a fact too, and is shared out: `FUNC("A"|"B")` is
  `FUNC("A") or FUNC("B")` (2027-01-01). A type says whether it takes several, or none
  (5), and `none` never makes a rule count for more (6, 8).
- An extension can add functions and triggers (2027-01-01). They are in no table of Hiss, so
  a text says with `use ... from extension "NAME"` which ones it means (2, 14): a name
  never gets a meaning that the text does not show. An extension still never chooses where
  traffic goes, and its triggers start only while it looks at a device's traffic (15).

## Exceptions

- 1: `[]` and `?` in types are signs of their own (2027-01-01). They say at a glance
  how many values go there.
- 1: `+`, `-` and `*` calculate, between two numbers only and with a space on both sides
  (2027-01-02, from version 2.2 on). Everyone reads a sum so. All else that works a value
  out is a function with a name, as `length(...)`, and needs no exception. `/` stays a part
  of paths and regular expressions, so dividing is `divided(...)`. For texts there is no `+`:
  `"$a$b"` and `joined(...)` say it (2, 3).

- 1: `^` is the site that started the rule, and `^^` all that its trigger names (2027-01-02, from
  version 2.2 on). They are to the sites of an action what `*` and `**` are to those of a rule,
  and as no site can have such a name they cannot be taken for one.

## The laws

`laws_test.go` tries them: the ten rules of replacement with every combination of yes, no
and not known, and the short forms with random rules and connections. A new form gets its
law there before it is built. An exception is written down here, and one that could lower
protection is not built.

- A calculation of several values, as of headers with one name, is the calculation of each of
  them. Of none comes none, but for `with_default`, and of what is not known nothing known.
- While something is not known, `x or not x` is not known either, instead of always so, and
  the connection waits (8).
- Contents of a body or a message go with no `not`: that a text is not in there is known only
  at the end.

Two things look like an order and are none:

- Priority (10) is a maximum of two numbers. A maximum is commutative, associative and
  idempotent: whichever line is looked at first, the result is the same.
- The headers of a request leave before its body. That is how a request is made.

10 and 17 hold for texts in version 2.1. One in version 2 keeps its order from top to bottom (13).

## Memory

All conditions see the values of a `var` from before the match. What `set` changes
counts for them from the next trigger on, so the order of the lines does not matter.
A text that an action writes has the value of that moment.
