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

    /// The host whose block does everything that this rule does. Exceptions lift `$important` blocks less often, so those stay.
    /// - Parameter name: The host of a rule without conditions, which need not be read again.
    func host(covering rule: NetworkRule, for name: String?) -> String? {
        guard !hosts.isEmpty, !rule.isException, !rule.isImportant else { return nil }
        // `||ads.example` is also about `ads.example.com`.
        let known = rule.pattern.utf8.last == .caret ? name : nil
        guard let host = known ?? WebKitRegexTranslator.anchoredHost(of: rule.pattern, hasEnd: true) else { return nil }
        return parent(of: host) ?? (hosts.contains(host[...]) && rule.blockedHost == nil ? host : nil)
    }

    /// The highest blocked host above this one. Those in between have no block of their own.
    func parent(of host: String) -> String? {
        let bytes = host.utf8
        // The last part of a name alone is no host.
        guard var dot = bytes.firstIndex(of: .dot), let last = bytes.lastIndex(of: .dot) else { return nil }
        var highest: Substring?
        while dot < last {
            let parent = host[bytes.index(after: dot)...]
            if hosts.contains(parent) { highest = parent }
            dot = parent.utf8.firstIndex(of: .dot) ?? last
        }
        return highest.map(String.init)
    }
}
