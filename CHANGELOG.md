# Changelog

Versions follow [Semantic Versioning](https://semver.org). Before 1.0.0 every new minor version may change the interface.

## [Unreleased]

- Compiling takes about half the time: 1.2 instead of 2.2 seconds for 12 usual lists on an M5. The rules stay the same.
- `CompiledSlotPayload.encoded` no longer throws.

## [0.1.0] - 2026-12-30

The first version of its own. Until now the engine was a part of [Aspis](https://github.com/GioBar00/aspis), and its history came along.

Since Aspis 1.3.0:

- Filter lists are read about four times as fast.
- A broken list with hundreds of nested brackets in a line no longer ends the app. Such a line is left out.
- Rules with a `$` in the value of an option work, and so do rules with the option `_____`, which means nothing.
