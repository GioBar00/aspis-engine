# Contributing

Every change goes through a pull request, which becomes one commit. For anything larger, open an issue first. Be friendly and stick to the matter.

You need Xcode 26 or later, or its command line tools. The tests take a few seconds and also open pages in a real WebKit view:

```bash
swift test
```

`ASPIS_REAL_LISTS_DIR=FOLDER swift test --filter RealWebKit` compiles the filter lists in a folder of yours instead, as `.txt` files.

## What to know about the code

[How it is built](README.md#how-it-is-built) shows the folders and how they depend on each other.

- **It loads, stores and shows nothing**, and knows no settings. Whoever uses it hands over text and gets rules.
- **Never run code from a filter list.** Lists choose a scriptlet by name and give it values.
- **A list may be broken or hostile.** Whatever the text, the engine must not crash or stand still, and must not make a rule that reaches further than its author meant. Leave a rule out if in doubt, and give the reason in the report.
- **When the compiled rules change**, a test fails. If you meant to change them, raise `RuleCompilerRevision.current`, so that apps compile their
  lists again, and run `ASPIS_WRITE_COMPILED_RULES=1 swift test --filter CompiledRules`. The difference in `Tests/AspisEngineTests/CompiledRules.txt` shows what changed.
- **A new kind of rule** gets a line in that file, not a test: delete what is below the line's section and run the same command. What must do nothing goes under "Left out",
  where the test allows no output. Write a test only for a problem that would reach someone and that neither the compiler nor another test would show.
- Say in `CHANGELOG.md` in a line what changes for whoever uses the engine.

**A new scriptlet** goes into the group that does this kind of work: an entry in its Swift file (`Sources/AspisEngine/Scriptlets/Groups/ScriptletGroup+….swift`), a function in the
JavaScript file with the same name (`Scriptlets/groups`), and tests in its suite, which runs with that group alone. Then run `scripts/build-page-scriptlets.sh`. Helpers two
groups need go into `Scriptlets/shared`. Follow uBlock Origin's behaviour, but write it from the documentation, not from its code. Refuse arguments you do not support: a rule
that silently does less can break a page.

**To try a change in Aspis**, put both repositories side by side and run `swift package --package-path Packages/AspisCore edit aspis-engine --path ../aspis-engine` in Aspis. In
Xcode, drag the folder of the engine into the project's list of files instead, and take it out again before you commit.

## Licence of contributions

What you contribute is licensed like the rest of the code: GPL-3.0-or-later with the additional terms in [COPYRIGHT.md](COPYRIGHT.md),
including the permission to use app stores. You keep your copyright. There is no agreement to sign.

- Contribute only what you may license this way. If you port code from another project, say so in the file and in
  `THIRD_PARTY_NOTICES.md`. If an AI wrote larger parts, say so in the pull request and check that nothing is copied.
- Start each new source file with the notice that the others have.
