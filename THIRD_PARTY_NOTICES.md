# Third-party notices

The engine's code is under the GNU GPL, version 3 or later ([COPYRIGHT.md](COPYRIGHT.md)). It uses no library. This file lists what comes from others.
Whoever ships the engine or its JavaScript has to pass these notices on.

## uBlock Origin

The files in `Scriptlets`, and `Sources/AspisPageScriptlets/page-scriptlets.js`, which is made from them, contain functions ported from uBlock Origin's scriptlets,
changed for Aspis in 2026. The list of safe cookie values there and in `Sources/AspisEngine/Scriptlets/Groups/ScriptletGroup+Storage.swift` is uBlock Origin's too. The
names, arguments and behaviour of all scriptlets follow uBlock Origin's, so that its lists work.
Copyright © 2019-present Raymond Hill and contributors. GPL-3.0-or-later. Source: <https://github.com/gorhill/uBlock>

## Mozilla Firefox

`Scriptlets/programs/google-ima.js`, which is also in `page-scriptlets.js`, stands in for Google's program for video ads. Parts of it follow Firefox's stand-in,
as changed for uBlock Origin. By Mozilla and contributors. [MPL-2.0](https://mozilla.org/MPL/2.0/), which allows its use in a work under the GPL.
Source: <https://github.com/gorhill/uBlock/blob/master/src/web_accessible_resources/google-ima.js>

## Filter lists

The engine contains no filter list. Its tests quote single rules as examples.
