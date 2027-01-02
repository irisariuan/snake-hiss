# What version 2.2 of Hiss changes

The one list of what `@rules 2.2` brings. Nothing of it is built yet. What a word means
stands in the [glossary](GLOSSARY.md), and every item is checked against the
[standards](STANDARDS.md).

| # | New | Looks like |
|---|---|---|
| 1 | Version line | `@rules 2.2` |
| 2 | App block: rules for apps | `@place app { ... }` |
| 3 | Each block has a state of its own on each device | `Off on this iPhone: it cannot tell apps apart` |
| 4 | The Apps box of a policy goes into its text | `app("Slack")` |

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
| iPhone, iPad | off | works | works while HTTPS interception is on |
| Router | off | works | works while HTTPS interception is on |

## 1. Version line

A text in 2.1 stays as it is and means the same for ever (standard 13). One that has an
app block needs `@rules 2.2`, and the message for 2 and 2.1 says so. An older Snake refuses
a 2.2 text as a whole, so the shared document of a sync gets a new format number, as with 2.1.

## 2. App block

| | |
|---|---|
| **Form** | `@place app {`, the rules, and `}` on a line of its own. `@place app` alone for a whole text. |
| **Means** | Policy rules that only count for the apps they name. They count together with those of the policy blocks: a connection is taken if a rule of any block takes it. |
| **Alone on a line** | `app("Slack")` takes the whole app, `!app("Safari")` leaves it to other policies. |
| **Every rule names an app** | so that the block can be left out as a whole. A rule that also fits without one is refused, as `work.example` or `not app("curl") and a.example`: "this rule is not only for an app: it goes into @place policy". |
| **It does not limit the other blocks** | `work.example` in a policy block is for every app. Work sites from Slack only are one rule: `app("Slack") and work.example`. |
| **`app(...)` elsewhere** | stays allowed in the other blocks, as in 2.1. Where apps are not known, the editor marks the line. |
| **Priority** | as in the policy blocks: the block makes no difference. |
| **Refused** | as for the other blocks; also `Slack` without `app(...)`, as a bare name is a site (standard 2). |

## 3. The state of a block

| State | When |
|---|---|
| **Works here** | the device can do all of it |
| **Off here** | the device cannot do it: apps on an iPhone, an iPad and the router |
| **Waits for your yes** | MITM rules that came from elsewhere |
| **HTTPS interception is off** | MITM rules, while the switch is off |

- A block that is off or waits leaves out its own rules and nothing else. All others work
  as they are written.
- Its rules are still checked when they are saved, on every device (standard 7), and its
  names still count in the whole text.
- It is always shown, with the reason, in the editor and in the list of policies (standard
  12: nothing is accepted and then does nothing without a word).
- What an app block that is off would have blocked is not blocked there, and what it would
  have left out is taken. The line of its state says so if it has a `drop` or a `!`.
- The core tells the state, with the lines of the block and the reason as a word. The apps
  show it, and have no list of their own (standard 14).

## 4. The Apps box

It goes away for policies in 2.2. Changing a policy shows its text first, as from 1 to 2.

| In the box | In the text |
|---|---|
| apps, and no sites in the policy | `app("Slack")` in the app block |
| apps and sites: those sites from those apps | `if app("Slack") { ... }` around the sites, in the app block |
| apps left out | `!app("Safari")` in the app block |
| `/Applications/Safari.app`, `id:`, `folder:`, `children` | the arguments that `app(...)` has already |

- So nobody's sites count for more apps than before. Who wants them on an iPhone too moves
  them into a policy block.
- **All Traffic** with an app block means all traffic of the apps in it. Where the block is
  off, it means none, never that of every app (standard 8).
- "Add App" writes a line into the app block, and makes the block if there is none.

## Checked against the standards

| # | |
|---|---|
| 2 | `app("Slack")` means the same in every block. A bare `Slack` in this one alone would not. |
| 3 | The block for routes keeps its name `@place policy`. `@place route` would be a second name for it, and it also holds `drop` and `redirect`. |
| 8 | Leaving a block out never makes a rule of another one count for more than is written there. |
| 12 | What a device cannot do is off and says so. |
| 13 | It is a new version, as 2.1 is in use. |
| 16 | The law for the tests: with every `app(...)` answered "no", a text and the same text without its app blocks give the same answer. |
