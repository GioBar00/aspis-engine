// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md
import AspisRuleSlots

/// An exception for loads. It can only lift blocks that are about its host, or about none.
struct NetworkException: Hashable, Sendable {
    let rule: WrittenRule
    let host: String?
}

/// What becomes of some rules of a list. One core makes it without looking at any other rule, so all cores work at once.
struct SafariPart: Sendable {
    /// The rules it is made from.
    enum Source: Sendable {
        case hosts(ArraySlice<String>)
        case network(ArraySlice<NetworkRule>)
        case hiding(ArraySlice<CosmeticRule>)
    }

    /// What applies across lists: across all of them, or for someone's own rules only across those.
    struct Exceptions: Sendable {
        let badFilters: BadFilters
        let hiding: HidingExceptions
        /// Websites that `$specifichide` and `$elemhide` spare. The order of the rules cannot do that without lifting the blocks before them.
        let sitesWithoutHides: SiteIndex

        /// - Parameter sites: Those without hides besides what the lists say.
        init(_ lists: [ParsedFilterList], badFilters: BadFilters, cosmetic: CosmeticFilteringExceptions, sitesWithoutHides sites: [String] = []) {
            self.badFilters = badFilters
            hiding = HidingExceptions(lists)
            sitesWithoutHides = SiteIndex(cosmetic.specificHosts.union(sites))
        }
    }

    let slot: ContentBlockerSlot
    let isOwn: Bool
    let exceptions: Exceptions
    /// Whether Safari can tell pages and frames apart by the kind of file (`child-document`).
    let knowsFrames: Bool
    /// What `@@…$document` does in this list (`ParsedFilterList.exemptsWholePages`).
    let exemptsWholePages: Bool
    /// Those of its blocker, while the part is made. They take too much memory to keep.
    private(set) var blockedHosts: BlockedHosts?

    var blocks: [WrittenRule] = []
    /// For `SafariBlocker.lightSlot`: the lists' blocks that name no host, and the hosts of all others, or nil for one of someone's own.
    var looseBlocks: [WrittenRule] = []
    var hostsOfBlocks: [String?] = []
    var importantBlocks: [WrittenRule] = []
    var exceptedBlocks: [ExceptedBlock] = []
    /// `@@` rules, for loads and for whole pages.
    var networkExceptions: [NetworkException] = []
    var pageExceptions: [WrittenRule] = []
    var hides: [(scope: HidingScope, hide: Hide)] = []
    var names: [DNSNames.Entry] = []
    private(set) var skipped: [SkipReason: Int] = [:]
    var writer = JSONWriter()

    init(_ source: Source, of list: ParsedFilterList, exceptions: Exceptions, blockedHosts: BlockedHosts?, knowsFrames: Bool) {
        slot = list.slot
        isOwn = list.isOwn
        exemptsWholePages = list.exemptsWholePages
        self.blockedHosts = blockedHosts
        self.exceptions = exceptions
        self.knowsFrames = knowsFrames
        switch source {
        case .hosts(let hosts): for host in hosts { add(host) }
        case .network(let rules): for rule in rules where !rule.isBadFilter { add(rule) }
        case .hiding(let rules): for rule in rules where !rule.isException { add(rule) }
        }
        self.blockedHosts = nil
    }

    /// The parts of a list, in its order.
    static func sources(of list: ParsedFilterList) -> [Source] {
        let size = 512
        return list.hosts.parts(of: size).map(Source.hosts) + list.networkRules.parts(of: size).map(Source.network)
            + list.cosmeticRules.parts(of: size).map(Source.hiding)
    }

    mutating func skip(_ reason: SkipReason) { skipped[reason, default: 0] += 1 }

    mutating func written(_ rule: SafariContentBlockerRule) -> WrittenRule { WrittenRule(rule, with: &writer) }

    /// A name from a hosts list: a block for Safari and for DNS.
    private mutating func add(_ host: String) {
        guard !exceptions.badFilters.domains.contains(host) else { return skip(.cancelledByBadFilter) }
        names.append(.block(host, isDeliberate: true, isImportant: false))
        block(blockedHosts?.parent(of: host) ?? host)
    }

    /// Blocks a host whole. A block that covers others takes the place of the first of them, so that a full blocker does not lose both.
    mutating func block(_ host: String) {
        append(written(.init(trigger: .init(urlFilter: WebKitRegexTranslator.regexForDomain(host)), action: .init(type: .block))), on: host)
    }

    /// - Parameter host: The one that the block is about, with those below it.
    mutating func append(_ block: WrittenRule, on host: @autoclosure () -> String?) {
        guard slot == SafariBlocker.lightSlot else { return blocks.append(block) }
        let host = host()
        if host == nil, !isOwn { return looseBlocks.append(block) }
        blocks.append(block)
        hostsOfBlocks.append(host)
    }
}
