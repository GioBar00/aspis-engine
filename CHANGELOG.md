# Changelog

Versions follow [Semantic Versioning](https://semver.org). Before 1.0.0 every new minor version may change the interface.

## [Unreleased]

## [0.2.0] - 2026-12-31

- Compiling takes about an eighth of the time: 0.28 instead of 2.2 seconds for 12 usual lists on an M5, with little more than half the memory.
  An iPhone 12 Pro Max needs 0.6 instead of 5 seconds.
- `||münchen.example^` also blocks the page itself, as the same rule for an ASCII name always did.
- A host that a blocker blocks whole takes one rule there. Others for it and for hosts below are left away, so more fits into full blockers.
- From iOS 26 and macOS 26 on, a block for files and frames is one rule instead of two. With simpler patterns for hosts, what Safari makes of 12 usual
  lists is a fifth smaller: 170 instead of 210 MB. `SafariRuleCompiler(knowsFrames:)` chooses between the two forms.
- `@@||example.com/shop/$document` turns off everything on these pages, as `@@||example.com^$document` does for a whole website. Until now it only let them open.
  In uBlock Origin's own lists (`ublock-…`), both only let the page open, as they do there.
- What someone hides themselves on a website stays hidden, whatever the lists except there. Their own rules are the last to be lost when all blockers are full.
- The custom blocker only has the exceptions that its blocks need: 859 instead of 4,538 rules with 12 usual lists. Safari makes it in a third of the time, which it
  has to do for each part someone hides. `SafariRuleCompiler.endOfCustomBlocker(for:)` is what changes then, so an app needs no list for it.
- A block that the security blocker has too no longer stands in the ones for ads, privacy and annoyances. With 12 usual lists that is 31,000 rules fewer, and the
  blocker for ads has 3 MB of room instead of none. While Safari's switch for the security blocker is off, these blocks are missing.
- One more rule in a full blocker mostly changes only that one, and no longer those that take its last blocks.
- The report names each procedural selector that is left out, and procedural and scriptlet rules whose only websites cannot be read.
- `##svg|a` and `:lang("en)` are left out. Safari does not know such selectors, and would drop others with them.
- `SafariContentBlockerRule.json` is a rule as Safari reads it, in place of `CompiledSlotPayload.encoded`.
- `CSSSelectorValidator.isChunkSafe` is no longer public.
- Building needs Swift 6.2, which comes with Xcode 26. The compiler now also checks memory safety.
- New types for what a rule says: `SiteList` for its websites, `ResourceTypes` and `Modifier` for its options. A procedural rule is a `ProceduralRule`.
  A rule keeps neither its text nor its blocker, and a list counts what it left out in `skipped`.
- `FilterListMetadata(of:)` reads the header of a list, in place of `FilterPreprocessor.extractMetadata(from:)`.

## [0.1.0] - 2026-12-30

The first version of its own. Until now the engine was a part of [Aspis](https://github.com/GioBar00/aspis), and its history came along.

Since Aspis 1.3.0:

- Filter lists are read about four times as fast.
- A broken list with hundreds of nested brackets in a line no longer ends the app. Such a line is left out.
- Rules with a `$` in the value of an option work, and so do rules with the option `_____`, which means nothing.
