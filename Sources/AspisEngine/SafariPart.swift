// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md
import AspisRuleSlots

/// What becomes of some rules of a list. One core makes it without looking at any other rule, so all cores work at once.
struct SafariPart: Sendable {
    /// The rules it is made from.
    enum Source: Sendable {
        case hosts(ArraySlice<String>)
        case network(ArraySlice<NetworkRule>)
        case hiding(ArraySlice<CosmeticRule>)
    }

    /// What applies across all lists.
    struct Exceptions: Sendable {
        let badFilters: BadFilters
        let hiding: HidingExceptions
        /// Websites that `$specifichide` and `$elemhide` spare. The order of the rules cannot do that without lifting the blocks before them.
        let sitesWithoutHides: SiteIndex
    }

    let slot: ContentBlockerSlot
    let exceptions: Exceptions

    var blocks: [WrittenRule] = []
    var importantBlocks: [WrittenRule] = []
    var exceptedBlocks: [ExceptedBlock] = []
    /// `@@` rules, for loads and for whole pages.
    var networkExceptions: [WrittenRule] = []
    var pageExceptions: [WrittenRule] = []
    var hides: [(scope: HidingScope, hide: Hide)] = []
    var names: [DNSNames.Entry] = []
    private(set) var skipped: [SkipReason: Int] = [:]
    var writer = JSONWriter()

    init(_ source: Source, slot: ContentBlockerSlot, exceptions: Exceptions) {
        self.slot = slot
        self.exceptions = exceptions
        switch source {
        case .hosts(let hosts): for host in hosts { add(host) }
        case .network(let rules): for rule in rules where !rule.isBadFilter { add(rule) }
        case .hiding(let rules): for rule in rules where !rule.isException { add(rule) }
        }
    }

    /// The parts of a list, in its order.
    static func sources(of list: ParsedFilterList, size: Int = 512) -> [Source] {
        func parts<Rule>(_ rules: [Rule]) -> [ArraySlice<Rule>] {
            stride(from: 0, to: rules.count, by: size).map { rules[$0..<min($0 + size, rules.count)] }
        }
        return parts(list.hosts).map(Source.hosts) + parts(list.networkRules).map(Source.network) + parts(list.cosmeticRules).map(Source.hiding)
    }

    mutating func skip(_ reason: SkipReason) { skipped[reason, default: 0] += 1 }

    mutating func written(_ rule: SafariContentBlockerRule) -> WrittenRule { WrittenRule(rule, with: &writer) }

    /// A name from a hosts list: a block for Safari and for DNS.
    private mutating func add(_ host: String) {
        guard !exceptions.badFilters.domains.contains(host) else { return skip(.cancelledByBadFilter) }
        names.append(.block(host, isDeliberate: true, isImportant: false))
        blocks.append(written(.init(trigger: .init(urlFilter: WebKitRegexTranslator.regexForDomain(host)), action: .init(type: .block))))
    }
}
