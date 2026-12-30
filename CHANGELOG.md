# Changelog

Versions follow [Semantic Versioning](https://semver.org). Before 1.0.0 every new minor version may change the interface.

## [Unreleased]

- Compiling takes about a ninth of the time: 0.25 instead of 2.2 seconds for 12 usual lists on an M5, with little more than half the memory.
  The rules stay the same.
- `##svg|a` and `:lang("en)` are left out. Safari does not know such selectors, and would drop others with them.
- `SafariContentBlockerRule.json` is a rule as Safari reads it, in place of `CompiledSlotPayload.encoded`.
- `CSSSelectorValidator.isChunkSafe` is no longer public.
- Building needs Swift 6.2, which comes with Xcode 26. The compiler now also checks memory safety.
- New types for what a rule says: `SiteList` for its websites, `ResourceTypes` and `Modifier` for its options. Procedural rules are `CosmeticRule`s too.
  A rule keeps neither its text nor its blocker, and a list counts what it left out in `skipped`.
- `FilterListMetadata(of:)` reads the header of a list, in place of `FilterPreprocessor.extractMetadata(from:)`.

## [0.1.0] - 2026-12-30

The first version of its own. Until now the engine was a part of [Aspis](https://github.com/GioBar00/aspis), and its history came along.

Since Aspis 1.3.0:

- Filter lists are read about four times as fast.
- A broken list with hundreds of nested brackets in a line no longer ends the app. Such a line is left out.
- Rules with a `$` in the value of an option work, and so do rules with the option `_____`, which means nothing.
