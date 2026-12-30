// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import AspisEngine
import Foundation
import Testing

/// `CompiledRules.txt` has lines of lists, each after `>`, and below them everything the engine makes of them. A kind of rule belongs there
/// and needs no test of its own: add a line, delete what is below its section, and run `ASPIS_WRITE_COMPILED_RULES=1 swift test --filter CompiledRules`.
@Suite("Compiled rules")
struct CompiledRulesTests {
    /// Apps compile their lists again only if the revision changed.
    @Test("Rules become what the file says, and something else only with a new revision")
    func compiledRules() throws {
        let examples = try CompiledExample.all()
        let compiled = try examples.map { try $0.compiled() }
        for (example, output) in zip(examples, compiled) where example.input[0].hasPrefix("# Left out") {
            try #require(output.allSatisfy { $0.hasPrefix("left out") }, "\(example.input[0]): \(output)")
        }

        let revision = "revision \(RuleCompilerRevision.current)"
        let isSameRevision = try String(contentsOf: CompiledExample.file, encoding: .utf8).hasPrefix(revision + "\n")
        guard ProcessInfo.processInfo.environment["ASPIS_WRITE_COMPILED_RULES"] != nil else {
            #expect(isSameRevision, "Write the file again")
            for (example, output) in zip(examples, compiled) {
                #expect(output == example.output, "\(example.input[0]): \(output.difference(from: example.output))")
            }
            return
        }
        let isChanged = zip(examples, compiled).contains { !$0.output.isEmpty && $0.output != $1 }
        try #require(!isChanged || !isSameRevision, "Raise RuleCompilerRevision.current first")
        let texts = [revision] + zip(examples, compiled).map { ($0.input + $1).joined(separator: "\n") }
        try (texts.joined(separator: "\n\n") + "\n").write(to: CompiledExample.file, atomically: true, encoding: .utf8)
    }

    @Test("The parts of an expression that Safari needs written out match the same addresses together as the original", arguments: [
        (#"^https?:\/\/[a-z]{8,15}\.xyz(\/(?:\d{1,5}|0NaN|page)){1,2}(?:\.html|\/)$"#, [
            "https://abcdefgh.xyz/12/page.html", "https://abcdefgh.xyz/12/", "https://abcdefg.xyz/12/", "https://abcdefgh.xyz/1/2/3/",
            "https://abcdefghijklmnop.xyz/1/", "http://abcdefgh.xyz/0NaN.html", "http://abcdefgh.xyz/0NaN.htmlx"
        ]),
        (#"^https:\/\/s\.example/[0-9]+\.js\b"#, ["https://s.example/1.js", "https://s.example/1.js?x", "https://s.example/1.json", "https://s.example/a.js"]),
        (#"^\w+:\/\/172\.(?:1[6-9]|2\d|3[01])(?:\.(?:[1-9]?\d|1\d\d|2(?:[0-4]\d|5[0-5]))){2}[:/]"#, [
            "http://172.16.0.1/", "https://172.31.255.254:8443/x", "http://172.32.0.1/", "http://172.16.0.1.example/", "https://a.example/172.16.0.1/"
        ])
    ])
    func sameMatches(expression: String, addresses: [String]) throws {
        let list = FilterParser().parse("/\(expression)/$script", listID: "x", slot: .ads)
        let payload = try #require(SafariRuleCompiler().compile(parsedLists: [list]).payloads[.ads])
        let filters = try JSONDecoder().decode([SafariContentBlockerRule].self, from: payload.jsonData).map(\.trigger.urlFilter)
        for address in addresses {
            func matches(_ expression: String) -> Bool { address.range(of: expression, options: .regularExpression) != nil }
            #expect(filters.contains(where: matches) == matches(expression), "\(address)")
        }
    }

    @Test("Pausing a website later gives the same rules for links as compiling with it")
    func pausingLater() {
        let list = FilterParser().parse("||a.example^$removeparam=ref", listID: "x", slot: .privacy)
        func bundle(_ paused: [String]) -> WebExtensionRuleBundle { WebExtensionCompiler().compile(parsedLists: [list], allowlistedDomains: paused) }
        let paused = bundle([]).patchingAllowlist(oldAllowlist: [], newAllowlist: ["bank.example"])
        #expect(paused.sha256 == bundle(["bank.example"]).sha256)
        #expect(paused.patchingAllowlist(oldAllowlist: ["bank.example"], newAllowlist: []).sha256 == bundle([]).sha256)
    }

    @Test("Hiding a part later changes only the end of the custom blocker, so an app needs no list for it")
    func hidingLater() throws {
        let list = FilterParser().parse("##.ad\n@@||shop.example^$generichide\n@@||shop.example^$document\nshop.example##.b\n||ads.example^", listID: "x", slot: .custom)
        func compiled(_ rules: String) throws -> (file: String, end: String) {
            let own = FilterParser().parse(rules, listID: ParsedFilterList.ownRulesID, slot: .custom)
            let payload = try #require(SafariRuleCompiler().compile(parsedLists: [list, own], paused: .everywhere(["paused.example"])).payloads[.custom])
            return (String(decoding: payload.jsonData, as: UTF8.self), String(decoding: SafariRuleCompiler().endOfCustomBlocker(for: own), as: UTF8.self))
        }
        let before = try compiled("shop.example##.mine\n||mine.example^\n@@||own.example^$document")
        let after = try compiled("shop.example##.mine\n||mine.example^\n@@||own.example^$document\nnews.example##.new\nshop.example##.new")
        #expect(!before.end.isEmpty && before.end != after.end)
        #expect(before.file.replacing(before.end, with: after.end) == after.file)
    }
}
