# AspisEngine

The filter engine of [Aspis](https://github.com/GioBar00/aspis), an ad and tracker blocker for Safari. Filter lists go in as text, rules for Safari come out.

It reads the syntax of uBlock Origin, much of AdGuard's, and hosts files. From these it makes:

- **Rules for Safari's content blockers**, in five groups with a limit of 150,000 rules each.
- **Rules for a web extension**: scriptlets, procedural hiding rules such as `:has-text()`, redirects of links, and tracking codes to remove from addresses.
- **Domains for a DNS filter.**
- **A report** on what it could not use, and why.

It runs on the device alone: it loads, stores and shows nothing. It never runs code from a list. A list names a scriptlet, and the code of that scriptlet is in this repository.

## Use

```swift
.package(url: "https://github.com/GioBar00/aspis-engine", exact: "0.1.0")
```

Until 1.0.0 the interface may change with every version, so name one exactly. It needs Swift 6.2 (Xcode 26) and iOS 18, macOS 15 or visionOS 2.

```swift
import AspisEngine

let list = FilterParser().parse("||ads.example^\nexample.com##.sponsored", listID: "my-list", slot: .ads)
let output = SafariRuleCompiler().compile(parsedLists: [list])
let json = output.payloads[.ads]?.jsonData      // for a content blocker
let extra = WebExtensionCompiler().compile(parsedLists: [list])      // for a web extension
```

| Product | What it is for |
|---|---|
| `AspisEngine` | The parser and the compilers |
| `AspisRuleSlots` | Only the five groups and their limits, for a content blocker, which has to stay small |
| `AspisPageScriptlets` | The JavaScript that runs the scriptlets in a page, for the tool that builds a web extension |
| `AspisWebKitTesting` | Helpers for tests that load pages or compile rules in the real WebKit |

The web extension itself, the catalogue of lists, their updates and the apps are in [Aspis](https://github.com/GioBar00/aspis).

## How it is built

A list goes through the engine from top to bottom:

```mermaid
flowchart TD
    text["Text of a filter list"] --> Reading
    Reading["<b>Reading</b><br>FilterParser"] --> list["ParsedFilterList<br>the rules of one list, each as its kind"]
    list --> Safari["<b>Safari</b><br>SafariRuleCompiler"]
    list --> Extra["<b>WebExtension</b><br>WebExtensionCompiler"]
    Safari --> blockers["Rules for the five content blockers<br>Domains for a DNS filter<br>Report"]
    Extra --> bundle["WebExtensionRuleBundle<br>for the web extension"]
```

Each folder of `Sources/AspisEngine` uses only those below it in this table, and the two compilers know nothing of each other:

| Folder | What it does | Start with |
|---|---|---|
| `Tools` | For apps, on top of the rest: makes a rule from a form, checks someone's own rules, takes tracking codes out of a link | `OwnRulesCheck.swift` |
| `Safari` | Turns rules into those of the content blockers, joins them, and fits them into the limits | `SafariRuleCompiler.swift` |
| `WebExtension` | Turns rules into what the web extension applies, for each website | `WebExtensionCompiler.swift` |
| `Reading` | Splits a list into lines and reads each as a rule | `FilterParser.swift` |
| `Scriptlets` | Knows the scriptlets and their arguments (`Groups`), and writes other rules as scriptlets, such as `$redirect` | `AuditedScriptlet.swift` |
| `Rules` | What a rule says: addresses, websites, kinds of files, parts of a page | `ParsedFilterList.swift` |
| `Syntax` | Checks and translates names of websites, CSS selectors, and patterns for addresses | `WebKitRegexTranslator.swift` |
| `Support` | Text as bytes, work on all cores, JSON | `Bytes.swift` |

`RuleCompilerRevision.swift` beside them has the number that tells apps to compile their lists again.

The rest of the repository:

| Folder | What is in it |
|---|---|
| `Scriptlets` | The scriptlets in JavaScript, in the groups of `Sources/AspisEngine/Scriptlets/Groups`. Only clicks are done by the web extension itself. `scripts/build-page-scriptlets.sh` puts them together into the file of `AspisPageScriptlets` |
| `Tests/AspisEngineTests` | Rules in, compiled rules out. `CompiledRules.txt` shows an example of each kind of rule and what becomes of it |
| `Tests/ScriptletTests` | The scriptlets, each group alone in a real page |

## Licence

GPL-3.0-or-later with [additional terms](COPYRIGHT.md). Parts come from uBlock Origin and Firefox: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
