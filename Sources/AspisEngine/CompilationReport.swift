// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import AspisRuleSlots
import Foundation

public struct CompiledSlotPayload: Sendable, Equatable {
    public let slot: ContentBlockerSlot
    public let ruleCount: Int
    public let overflowCount: Int
    public let jsonData: Data
    public let sha256: String
    public let isSentinelOnly: Bool

    /// An empty list becomes the harmless sentinel rule: Safari rejects an empty array.
    public init(slot: ContentBlockerSlot, rules: [SafariContentBlockerRule], overflowCount: Int = 0) {
        self.slot = slot
        isSentinelOnly = rules.isEmpty || rules == [.inertSentinel]
        ruleCount = isSentinelOnly ? 0 : rules.count
        self.overflowCount = overflowCount
        jsonData = Self.encoded(rules.isEmpty ? [.inertSentinel] : rules)
        sha256 = jsonData.sha256Hex
    }

    /// The rules as Safari reads them, written on all cores: a full blocker has 150,000 of them.
    public static func encoded(_ rules: [SafariContentBlockerRule]) -> Data {
        let size = 8_192
        let parts = stride(from: 0, to: rules.count, by: size).map { rules[$0..<min($0 + size, rules.count)] }
            .concurrentMap { part in
                var json = JSONWriter(into: [UInt8]())
                json.array { json in
                    for rule in part { rule.write(to: &json) }
                }
                // Without the brackets, because the parts become one list.
                return json.sink[1..<json.sink.count - 1]
            }
        var data = Data(capacity: parts.reduce(2) { $0 + $1.count + 1 })
        data.append(UInt8(ascii: "["))
        for (number, part) in parts.enumerated() {
            if number > 0 { data.append(UInt8(ascii: ",")) }
            data.append(contentsOf: part)
        }
        data.append(UInt8(ascii: "]"))
        return data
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
