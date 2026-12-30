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

## Licence

GPL-3.0-or-later with [additional terms](COPYRIGHT.md). Parts come from uBlock Origin and Firefox: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
