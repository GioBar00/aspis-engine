// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

@testable import AspisEngine
import Foundation
import Testing

/// Safari refuses a whole blocker that is too large, and an iPhone has little memory for it.
@Suite("Limits of Safari")
struct LimitTests {
    /// 300 blocks for ads, with an exception, hides, and blocks of the others.
    private static let lists = [
        FilterParser().parse(
            (1...300).map { "||ad-\($0).example.com^" }.joined(separator: "\n") + "\n@@||ad-300.example.com/ok^\n##.generic\nsite.test##.specific",
            listID: "a", slot: .ads
        ),
        FilterParser().parse("||spy.test^$script,domain=a.test|b.test\n*$script,denyallow=c.test,domain=d.test", listID: "p", slot: .privacy),
        FilterParser().parse("##.cookies\n@@||quiet.test^$generichide", listID: "n", slot: .annoyances),
    ]

    private static func rules(_ slot: ContentBlockerSlot, in output: CompilationOutput) throws -> [SafariContentBlockerRule] {
        try JSONDecoder().decode([SafariContentBlockerRule].self, from: try #require(output.payloads[slot]).jsonData)
    }

    @Test("A rule is written as Safari reads it, whatever its texts contain")
    func writing() throws {
        let odd = SafariContentBlockerRule(
            trigger: .init(
                urlFilter: #"^a\.b/"é"# + "\t\u{1}", urlFilterIsCaseSensitive: false, unlessDomain: ["*a.test", "*bücher.test"],
                resourceType: ["script"], loadType: [], loadContext: ["top-frame"]
            ),
            action: .init(type: .cssDisplayNone, selector: #"a[href="/x"] > 日本"#)
        )
        #expect(try JSONDecoder().decode([SafariContentBlockerRule].self, from: CompiledSlotPayload(slot: .custom, rules: [odd, .inertSentinel]).jsonData) == [odd, .inertSentinel])
    }

    @Test("A Safari before version 26 gets no kind of file that it does not know: it would refuse all rules of the blocker")
    func olderSafari() throws {
        for example in try CompiledExample.all() {
            for payload in SafariRuleCompiler(knowsFrames: false).compile(parsedLists: example.lists).payloads.values {
                #expect(!String(decoding: payload.jsonData, as: UTF8.self).contains(/"(top|child)-document"/))
            }
        }
    }

    @Test("What does not fit goes to the other blockers, and what fits nowhere is counted, but is never an exception or a pause", arguments: [
        (rules: 100, bytes: 1_000_000), (rules: 150_000, bytes: 20_000)
    ])
    func spreading(rules: Int, bytes: Int) throws {
        func compile(_ part: Int) -> CompilationOutput {
            SafariRuleCompiler(maxRulesPerSlot: rules / part, maxBytesPerSlot: bytes / part).compile(parsedLists: Self.lists, paused: .everywhere(["paused.test"]))
        }
        func isWithin(_ output: CompilationOutput, _ part: Int) -> Bool {
            output.payloads.values.allSatisfy { $0.ruleCount <= rules / part && $0.jsonData.count <= bytes / part }
        }
        let spread = compile(1), full = compile(5)
        #expect(isWithin(spread, 1) && isWithin(full, 5))
        let blocks = try ContentBlockerSlot.allCases.flatMap { try Self.rules($0, in: spread) }.filter { $0.action.type == .block && $0.trigger.urlFilter.contains("ad-") }
        #expect(Set(blocks.map(\.trigger.urlFilter)).count == 300)
        #expect(full.report.skippedRuleCounts[.slotRuleLimitExceeded] != nil)
        for slot in ContentBlockerSlot.allCases {
            let rules = try Self.rules(slot, in: full)
            #expect(rules.last?.trigger.ifDomain == ["*paused.test"])
            #expect(rules.contains { $0.action.type == .ignorePreviousRules && $0.trigger.urlFilter.contains("ad-300") } || !rules.contains { $0.trigger.urlFilter.contains("ad-") })
        }
    }

    @Test("Someone's own rules stay in their blocker and are never lost, however large the lists are")
    func ownRulesStay() throws {
        let large = FilterParser().parse((1...3_000).map { "||l\($0).example.com^" }.joined(separator: "\n"), listID: "l", slot: .custom)
        let own = FilterParser().parse("||mine.test^\nsite.test##.mine", listID: ParsedFilterList.ownRulesID, slot: .custom)
        let output = SafariRuleCompiler(maxRulesPerSlot: 500).compile(parsedLists: [large, own])
        #expect(output.report.skippedRuleCounts[.slotRuleLimitExceeded] != nil)
        let rules = try Self.rules(.custom, in: output)
        #expect(rules.contains { $0.trigger.urlFilter.contains("mine") } && rules.contains { $0.action.selector == ".mine" })
    }

    @Test("One more rule in a full blocker does not change the others too: Safari would load those again as well")
    func oneMoreRule() throws {
        func compile(_ more: String) -> CompilationOutput {
            let list = FilterParser().parse((1...6_000).map { "||l\($0).example.com^" }.joined(separator: "\n") + more, listID: "l", slot: .ads)
            return SafariRuleCompiler(maxRulesPerSlot: 5_000).compile(parsedLists: [list])
        }
        let before = compile(""), after = compile("\n##.more")
        #expect(ContentBlockerSlot.allCases.filter { before.payloads[$0]?.sha256 != after.payloads[$0]?.sha256 } == [.ads])
        #expect(before.payloads[.privacy]?.isSentinelOnly == false)
    }

    @Test("Where ads are not blocked, neither are those that another blocker holds, and that blocker's own rules stay")
    func movedBlocksFollowTheirPart() throws {
        let output = SafariRuleCompiler(maxBytesPerSlot: 20_000).compile(
            parsedLists: Self.lists, paused: .everywhere(["paused.test"]).merging([.ads: ["paused.test", "shop.test"]]) { $1 }
        )
        let holders = try [ContentBlockerSlot.privacy, .security, .custom].map { try Self.rules($0, in: output) }
            .filter { $0.contains { $0.trigger.urlFilter.contains("ad-") && $0.action.type == .block } }
        #expect(!holders.isEmpty)
        for rules in holders {
            let pause = try #require(rules.firstIndex { $0.trigger.ifDomain?.contains("*shop.test") == true })
            let last = try #require(rules.lastIndex { $0.trigger.urlFilter.contains("ad-") && $0.action.type == .block })
            #expect(last < pause)
            if let own = rules.firstIndex(where: { $0.trigger.urlFilter.contains("spy") }) { #expect(pause < own) }
        }
    }

    @Test("The rules for links never name so many websites that Safari's compiler runs out of memory")
    func websitesOfLinkRules() {
        let others = (1...100).map { "~w\($0).example" }.joined(separator: "|")
        let rules = (1...1_000).map { "||shop\($0).example^$removeparam=ref,domain=\(others)" } + ["||zoo.example^$removeparam=ref"]
        let list = FilterParser().parse(rules.joined(separator: "\n"), listID: "x", slot: .privacy)
        let compiled = WebExtensionCompiler().compile(parsedLists: [list]).dnrRemoveParamRules
        #expect(compiled.reduce(0) { $0 + ($1.condition.excludedInitiatorDomains?.count ?? 0) } <= WebExtensionCompiler.maxDNRWebsites)
        #expect(compiled.contains { $0.condition.urlFilter?.hasPrefix("||zoo.example^") == true }, "A rule that names none always has room")
    }
}
