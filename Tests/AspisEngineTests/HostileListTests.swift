// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import AspisEngine
import Foundation
import Testing

/// What a list may not do is in `CompiledRules.txt`, under "Left out".
@Suite("Lists that are broken or mean harm")
struct HostileListTests {
    /// The thread of a task has a small stack, as in the app. Before there was a limit, each of these ended it.
    @Test("A line nested without end is left out, and the rules around it stay", arguments: [
        (":not(", ")"), (":has(", ")"), (":nth-child(1 of ", ")"), ("(", ")"), ("[a=\"", "")
    ])
    func nestedSelectors(open: String, close: String) async {
        let nested = ["a", "a:has-text(x)"].map { "##div" + String(repeating: open, count: 20_000) + $0 + String(repeating: close, count: 20_000) }
        let rules = await Task.detached {
            let list = FilterParser().parse((["##.before"] + nested + ["##.after"]).joined(separator: "\n"), listID: "test", slot: .ads)
            let bundle = WebExtensionCompiler().compile(parsedLists: [list])
            return (SafariRuleCompiler().compile(parsedLists: [list]).payloads[.ads].map { String(decoding: $0.jsonData, as: UTF8.self) }, bundle.globalProcedural.count)
        }.value
        #expect(rules == (#"[{"action":{"selector":".after, .before","type":"css-display-none"},"trigger":{"url-filter":".*"}}]"#, 0))
    }

    @Test("A condition nested without end is not met", arguments: ["!", "("])
    func nestedConditions(sign: String) async {
        let text = "!#if " + String(repeating: sign, count: 100_000) + "ext_ublock\n||a.example^\n!#endif\n||b.example^"
        let blocked = await Task.detached {
            SafariRuleCompiler().compile(parsedLists: [FilterParser().parse(text, listID: "test", slot: .ads)]).dnsDomains
        }.value
        #expect(blocked == ["b.example"])
    }

    @Test("A list cannot ask for updates without end, or for none", arguments: [("5 days", 432_000), ("nan", nil), ("-5 days", nil)] as [(String, TimeInterval?)])
    func expiry(value: String, seconds: TimeInterval?) {
        #expect(FilterPreprocessor.extractMetadata(from: "! Title: x\n! Expires: \(value)").expiresSeconds == seconds)
    }

    @Test("Text from a list's header never reaches the JavaScript of a snapshot")
    func headers() throws {
        let list = FilterParser().parse("x.test##+js(set-constant, a, false)", listID: "ublock-filters", slot: .ads)
        let code = "1 */ globalThis.ran = true; /*"
        let snapshot = ScriptletSnapshot.build(
            from: [WebExtensionCompiler().compile(parsedLists: [list])], lists: [.init(id: "easylist", version: code)], generatedAt: code, shardCount: 1
        )
        #expect(try !snapshot.renderShard(0).contains("globalThis.ran"))
    }
}
