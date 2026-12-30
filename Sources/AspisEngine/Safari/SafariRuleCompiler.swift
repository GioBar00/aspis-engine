// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import AspisRuleSlots
public import Foundation

/// Turns filter lists, the person's own rules and the paused websites into the rules of Safari's five content blockers.
public struct SafariRuleCompiler: Sendable {
    public let maxRulesPerSlot: Int
    public let maxBytesPerSlot: Int
    public let maxCosmeticSelectorsPerChunk: Int
    public let maxCosmeticChunkBytes: Int
    /// Whether Safari knows `child-document`. Then a block for files and frames is one rule, not two.
    public let knowsFrames: Bool

    public init(
        maxRulesPerSlot: Int = ContentBlockerSlot.maxRulesPerSlot,
        maxBytesPerSlot: Int = ContentBlockerSlot.maxBytesPerSlot,
        maxCosmeticSelectorsPerChunk: Int = 250,
        maxCosmeticChunkBytes: Int = 16_384,
        knowsFrames: Bool = Self.currentSafariKnowsFrames
    ) {
        self.maxRulesPerSlot = maxRulesPerSlot
        self.maxBytesPerSlot = maxBytesPerSlot
        self.maxCosmeticSelectorsPerChunk = max(1, maxCosmeticSelectorsPerChunk)
        self.maxCosmeticChunkBytes = max(256, maxCosmeticChunkBytes)
        self.knowsFrames = knowsFrames
    }

    /// An older Safari would refuse every rule of a blocker with a word that it does not know.
    public static var currentSafariKnowsFrames: Bool {
        if #available(iOS 26, macOS 26, visionOS 26, *) { true } else { false }
    }

    /// - Parameter paused: The websites each blocker does nothing on.
    public func compile(
        parsedLists: [ParsedFilterList],
        paused: [ContentBlockerSlot: [String]] = [:],
        now: Date = .now
    ) -> CompilationOutput {
        // 1. What applies across all lists: `$badfilter`, and the exceptions from hiding rules. For someone's own rules only their own count, and
        // these come first, because a full blocker gives away its last blocks.
        let ownLists = parsedLists.filter(\.isOwn), lists = ownLists + parsedLists.filter { !$0.isOwn }
        let slots = ContentBlockerSlot.allCases
        let badFilters = BadFilters(parsedLists)
        let hideExceptions = CosmeticFilteringExceptions(parsedLists, badFilters: badFilters)
        let exceptions = SafariPart.Exceptions(parsedLists, badFilters: badFilters, cosmetic: hideExceptions, sitesWithoutHides: Self.consentPages(in: parsedLists))
        let ownBadFilters = BadFilters(ownLists)
        let ownExceptions = SafariPart.Exceptions(ownLists, badFilters: ownBadFilters, cosmetic: .init(ownLists, badFilters: ownBadFilters))

        // 2. Each rule by itself, on all cores
        let blockedHosts = BlockedHosts.bySlot(parsedLists, badFilters: badFilters)
        let parts = lists.flatMap { list in SafariPart.sources(of: list).map { (list, $0) } }
            .concurrentMap { list, source in
                SafariPart(
                    source, of: list, exceptions: list.isOwn ? ownExceptions : exceptions, blockedHosts: blockedHosts[list.slot], knowsFrames: knowsFrames
                )
            }

        // 3. The parts put together, without repeats. The blockers do not depend on each other here.
        let genericHosts = hideExceptions.genericHosts
        let (merged, (shared, names)) = concurrently {
            slots.concurrentMap { slot in
                SafariBlocker(slot, parts: parts.filter { $0.slot == slot }, maxSelectors: maxCosmeticSelectorsPerChunk, maxSelectorBytes: maxCosmeticChunkBytes)
            }
        } _: {
            (SafariBlocker.Shared(parts, sitesWithoutGenericHides: genericHosts), DNSNames(parts.lazy.flatMap(\.names)).resolved())
        }

        // 4. What every blocker has is counted before the rest is spread
        let pauses = slots.reduce(into: [:]) { $0[$1] = SafariContentBlockerRule.pausing(on: paused[$1] ?? []).map { WrittenRule($0) } }
        let pauseBytes = pauses.values.map(\.byteCount).max() ?? 0
        let limit = Room(rules: max(1, maxRulesPerSlot - (pauses.isEmpty ? 0 : 1)), bytes: maxBytesPerSlot - "[]".utf8.count - pauseBytes)
        var ownLimit = limit
        // Always the same for the paused websites, or pausing one would move other blocks, and Safari would load more blockers again.
        ownLimit.bytes = min(maxBytesPerSlot - maxBytesPerSlot / 50, limit.bytes - (maxBytesPerSlot - limit.bytes))
        for rules in [
            shared.sitesWithoutGenericHides, shared.networkExceptions.elements.map(\.rule), shared.pageExceptions.elements, shared.ownPageExceptions.elements
        ] { ownLimit.reserve(rules) }
        var blockers = merged
        SafariBlocker.removeCopies(in: &blockers, paused: paused)
        SafariBlocker.spreadBlocks(in: &blockers, limit: ownLimit, paused: paused)

        // 5. The finished files
        let payloads = blockers.concurrentMap { [pauses] in $0.payload(with: shared, limit: limit, pause: pauses[$0.slot]) }

        var skipped: [SkipReason: Int] = [:]
        for counts in parsedLists.map(\.skipped) + parts.map(\.skipped) + [[
            .unsupportedModifier: hideExceptions.unsupportedCount, .unsupportedDomainConstraint: exceptions.hiding.unsupportedCount,
            .slotRuleLimitExceeded: payloads.reduce(0) { $0 + $1.overflowCount }
        ]] {
            skipped.merge(counts.filter { $0.value > 0 }, uniquingKeysWith: +)
        }
        return CompilationOutput(
            payloads: Dictionary(uniqueKeysWithValues: payloads.map { ($0.slot, $0) }),
            report: CompilationReport(
                compiledAt: now,
                slots: payloads.map {
                    SlotCompilationSummary(
                        slot: $0.slot, ruleCount: $0.ruleCount, overflowCount: $0.overflowCount, sha256: $0.sha256, byteCount: $0.jsonData.count
                    )
                },
                totalNativeRules: payloads.reduce(0) { $0 + $1.ruleCount },
                scriptletRulesCaptured: parsedLists.reduce(0) { $0 + $1.scriptletRules.count },
                proceduralCosmeticRulesCaptured: parsedLists.reduce(0) { $0 + $1.proceduralRules.count },
                dnsDomainsExtracted: names.blocked.count,
                badFilterCancellations: skipped[.cancelledByBadFilter] ?? 0,
                skippedRuleCounts: skipped
            ),
            dnsDomains: names.blocked,
            dnsAllowedDomains: names.allowed
        )
    }

    /// The end of the custom blocker's file before the rule for the paused websites, as `compile` writes it: what someone hides themselves on a
    /// website, and their exceptions for whole pages. An app can exchange it when only these rules changed, without any list.
    /// - Returns: The rules with a comma between them, and none without any.
    public func endOfCustomBlocker(for ownRules: ParsedFilterList) -> Data {
        let badFilters = BadFilters([ownRules])
        let exceptions = SafariPart.Exceptions([ownRules], badFilters: badFilters, cosmetic: .init([ownRules], badFilters: badFilters))
        let parts = SafariPart.sources(of: ownRules).map {
            SafariPart($0, of: ownRules, exceptions: exceptions, blockedHosts: nil, knowsFrames: knowsFrames)
        }
        let blocker = SafariBlocker(.custom, parts: parts, maxSelectors: maxCosmeticSelectorsPerChunk, maxSelectorBytes: maxCosmeticChunkBytes)
        return Data(blocker.ownEnd.map(\.json).joined(separator: ",").utf8)
    }

    /// The lists hide the whole of a page such as consent.google.com, because a scriptlet answers it with "Reject all". The blockers also
    /// work while Aspis: Extra is off in Safari, and then the hide would leave an empty page nobody can get past.
    private static func consentPages(in lists: [ParsedFilterList]) -> [String] {
        lists.lazy.flatMap(\.scriptletRules).filter { $0.name == "trusted-click-element" && !$0.isException }
            .flatMap(\.sites.expandedDomains).filter { $0.hasPrefix("consent.") }
    }
}
