// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// The hosts that one blocker blocks whole. Its other blocks there, and those for hosts below, would only take up room.
struct BlockedHosts: Sendable {
    private let hosts: Set<Substring>

    /// Those of each blocker.
    static func bySlot(_ lists: [ParsedFilterList], badFilters: BadFilters) -> [ContentBlockerSlot: Self] {
        let parts = lists.flatMap { list in SafariPart.sources(of: list).map { (list.slot, $0) } }
            .concurrentMap { slot, source -> (slot: ContentBlockerSlot, hosts: [Substring]) in
                switch source {
                case .hosts(let hosts): (slot, hosts.compactMap { badFilters.domains.contains($0) ? nil : $0[...] })
                case .network(let rules): (slot, rules.compactMap { rule in rule.blockedHost.flatMap { badFilters.cancels(rule) ? nil : $0[...] } })
                case .hiding: (slot, [])
                }
            }
        let slots = ContentBlockerSlot.allCases
        return Dictionary(uniqueKeysWithValues: zip(slots, slots.concurrentMap { slot in
            Self(hosts: Set(parts.lazy.filter { $0.slot == slot }.flatMap(\.hosts)))
        }))
    }

    /// Whether everything that this rule blocks is blocked anyway. Exceptions lift `$important` blocks less often, so those stay.
    /// - Parameter name: The host of a rule without conditions, which need not be read again.
    func cover(_ rule: NetworkRule, for name: String?) -> Bool {
        guard !hosts.isEmpty, !rule.isException, !rule.isImportant else { return false }
        // `||ads.example` is also about `ads.example.com`.
        let known = rule.pattern.utf8.last == .caret ? name : nil
        guard let host = known ?? WebKitRegexTranslator.anchoredHost(of: rule.pattern, hasEnd: true) else { return false }
        return coverParent(of: host) || (hosts.contains(host[...]) && rule.blockedHost == nil)
    }

    /// Whether a host above this one is blocked.
    func coverParent(of host: String) -> Bool {
        let bytes = host.utf8
        // The last part of a name alone is no host.
        guard var dot = bytes.firstIndex(of: .dot), let last = bytes.lastIndex(of: .dot) else { return false }
        while dot < last {
            let parent = host[bytes.index(after: dot)...]
            if hosts.contains(parent) { return true }
            dot = parent.utf8.firstIndex(of: .dot) ?? last
        }
        return false
    }
}
