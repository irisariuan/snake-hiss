# Hiss

Hiss is the rule language of [Snake](https://github.com/irisariuan/snake-app). A rule is a trigger, an arrow and what to do:

```
ads.example.com                     -> drop
shop.example/api and method == POST -> record
on lookup(cdn.example)              -> route(for: renewed 10m)
```

- [LANGUAGE.md](LANGUAGE.md): the language, beside version 1.
- [GLOSSARY.md](GLOSSARY.md): what each thing in it is called, and every trigger, fact and action.
- [VERSION-2.1.md](VERSION-2.1.md): all that changed in version 2.1, which is in Snake since 0.11.0.
- [VERSION-2.2.md](VERSION-2.2.md): what version 2.2 is to bring. Not built yet.
- [STANDARDS.md](STANDARDS.md): what every new or changed rule is checked against.

The apps, their core and the router read, check and apply rules with this code, so that a rule means the same everywhere.

## What is where

| Folder | What it does |
|---|---|
| `.` | reads and checks Hiss, decides, and has the tools below |
| `lsp` | language server for editors |
| `cmd/hiss` | the tools on the command line |
| `match` | site patterns, and the policy rules of version 1 |
| `sitelist` | the MITM rules of version 1 |
| `interception` | what the MITM rules in Hiss do: which sites are opened, and the rules for package `content` that they stand for |
| `ruleset` | what one policy's rules decide, in version 1 or in Hiss, with what they remember |
| `rulefile` | lists of rules in files |
| `suggest` | suggestions while typing, for version 1 |
| `content`, `protobuf` | carry out what MITM rules change |
| `i18n` | what the tools say, in Simplified and Traditional Chinese, Japanese and Korean |

## Tools

All are functions of the package, so an app calls them and needs no parser or colours of its own. None of them reads files or uses the network.

| Function | What it gives |
|---|---|
| `Compile` | the rules, and each mistake with its place |
| `Spans` | the parts of a text and what they are, for colours |
| `Only` | a text without what stands in it for another place, for one who is not to see that; nothing of it when it has a mistake |
| `Complete` | what can go at the cursor |
| `At` | what a word is, and where it is defined |
| `Format` | the text in the usual form: in a line of more than 80 letters each site of a group like `(a.example\|b.example)` gets a line of its own |
| `Explain` | why each rule did or did not count for a connection |
| `convert` (package) | writes rules of version 1 in Hiss, and tells what changed |

What the tools say is English. `i18n/LANGUAGE.json` has each message with its translation, `{0}`, `{1}` in place of what is filled in; the apps and the router copy them into their own files. A new or changed message goes into all four files: the test in `i18n` names what is missing. A message is a whole sentence, never put together from parts.

On the command line:

```
go run ./cmd/hiss check rules.hiss
go run ./cmd/hiss format -w rules.hiss
go run ./cmd/hiss try rules.hiss shop.example port=443 time=22:30
go run ./cmd/hiss convert old.txt > rules.hiss
go run ./cmd/hiss upgrade rules.hiss > new.hiss
```

An editor starts `hiss lsp`. A file `NAME.mitm.hiss` has rules of the MITM tab, any other `.hiss` file those of a policy. From `@rules 2.1` on the text says that itself, with `@place`.
