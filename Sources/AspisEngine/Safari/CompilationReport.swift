// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import AspisRuleSlots
public import Foundation

public struct CompiledSlotPayload: Sendable, Equatable {
    public let slot: ContentBlockerSlot
    public let ruleCount: Int
    public let overflowCount: Int
    public let jsonData: Data
    public let sha256: String
    public let isSentinelOnly: Bool

    /// An empty list becomes the harmless sentinel rule: Safari rejects an empty array.
    public init(slot: ContentBlockerSlot, rules: [SafariContentBlockerRule], overflowCount: Int = 0) {
        self.init(slot: slot, rules: rules.map { WrittenRule($0) }, overflowCount: overflowCount)
    }

    init(slot: ContentBlockerSlot, rules: [WrittenRule], overflowCount: Int) {
        let sentinel = WrittenRule(.inertSentinel)
        self.slot = slot
        isSentinelOnly = rules.isEmpty || rules == [sentinel]
        ruleCount = isSentinelOnly ? 0 : rules.count
        self.overflowCount = overflowCount

        var json = Data(capacity: rules.reduce(sentinel.byteCount + 1) { $0 + $1.byteCount })
        json.append(.openBracket)
        for rule in rules.isEmpty ? [sentinel] : rules {
            if json.count > 1 { json.append(.comma) }
            json.append(contentsOf: rule.json.utf8)
        }
        json.append(.closeBracket)
        jsonData = json
        sha256 = json.sha256Hex
    }
}

public struct SlotCompilationSummary: Codable, Sendable, Equatable {
    public let slot: ContentBlockerSlot
    public let ruleCount: Int
    public let overflowCount: Int
    public let sha256: String
    public let byteCount: Int
}

public struct CompilationReport: Codable, Sendable, Equatable {
    public let compiledAt: Date
    public let slots: [SlotCompilationSummary]
    public let totalNativeRules: Int
    public let scriptletRulesCaptured: Int
    public let proceduralCosmeticRulesCaptured: Int
    public let dnsDomainsExtracted: Int
    public let badFilterCancellations: Int
    public let skippedRuleCounts: [SkipReason: Int]
    // The rules of Aspis: Extra
    public var activeScriptletRules: Int = 0
    public var activeProceduralRules: Int = 0
    public var dnrRemoveParamRules: Int = 0
    public var webExtensionBundleSHA256: String?

    private enum CodingKeys: String, CodingKey {
        case compiledAt, slots, totalNativeRules, scriptletRulesCaptured
        case proceduralCosmeticRulesCaptured, dnsDomainsExtracted
        case badFilterCancellations, skippedRuleCounts
        case activeScriptletRules, activeProceduralRules, dnrRemoveParamRules, webExtensionBundleSHA256
    }
}

public extension CompilationReport {
    init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        compiledAt = try c.decode(Date.self, forKey: .compiledAt)
        slots = try c.decode([SlotCompilationSummary].self, forKey: .slots)
        totalNativeRules = try c.decode(Int.self, forKey: .totalNativeRules)
        scriptletRulesCaptured = try c.decode(Int.self, forKey: .scriptletRulesCaptured)
        proceduralCosmeticRulesCaptured = try c.decode(Int.self, forKey: .proceduralCosmeticRulesCaptured)
        dnsDomainsExtracted = try c.decode(Int.self, forKey: .dnsDomainsExtracted)
        badFilterCancellations = try c.decode(Int.self, forKey: .badFilterCancellations)
        skippedRuleCounts = try c.decode([SkipReason: Int].self, forKey: .skippedRuleCounts)
        activeScriptletRules = try c.decodeIfPresent(Int.self, forKey: .activeScriptletRules) ?? 0
        activeProceduralRules = try c.decodeIfPresent(Int.self, forKey: .activeProceduralRules) ?? 0
        dnrRemoveParamRules = try c.decodeIfPresent(Int.self, forKey: .dnrRemoveParamRules) ?? 0
        webExtensionBundleSHA256 = try c.decodeIfPresent(String.self, forKey: .webExtensionBundleSHA256)
    }
}

public struct CompilationOutput: Sendable {
    public let payloads: [ContentBlockerSlot: CompiledSlotPayload]
    public let report: CompilationReport
    /// The names the DNS Shield blocks.
    public let dnsDomains: Set<String>
    /// Those it lets through, although a name above them is blocked.
    public var dnsAllowedDomains: Set<String> = []
}
