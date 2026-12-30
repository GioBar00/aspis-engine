// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Names of websites, found by what they end with. A question about one name takes a lookup for each of its labels, however many names there are.
struct SiteIndex: Sendable {
    private let hosts: Set<Substring>
    /// For each name the hosts below it, without itself.
    private let hostsBelow: [Substring: [String]]
    /// For the name of each entity its hosts.
    private let hostsOfEntity: [Substring: [String]]

    var isEmpty: Bool { hosts.isEmpty }

    init(_ names: Set<String>) {
        var below: [Substring: [String]] = [:]
        var ofEntity: [Substring: Set<String>] = [:]
        for name in names {
            for parent in Self.endings(of: name[...]).dropFirst() { below[parent, default: []].append(name) }
            // An entity stands for a name under one or two more labels.
            var site = name[...]
            for _ in 1...2 {
                guard let dot = site.lastIndex(of: ".") else { break }
                site = site[..<dot]
                for ending in Self.endings(of: site) { ofEntity[ending, default: []].insert(name) }
            }
        }
        hosts = Set(names.map { $0[...] })
        hostsBelow = below
        hostsOfEntity = ofEntity.mapValues(Array.init)
    }

    /// Whether the host or a name above it is among the names.
    func covers(_ host: String) -> Bool { !isEmpty && Self.endings(of: host[...]).contains(where: hosts.contains) }

    func hosts(below host: String) -> [String] { hostsBelow[host[...]] ?? [] }

    func hosts(of entity: EntityDomain) -> [String] { hostsOfEntity[entity.name[...]] ?? [] }

    /// `a.b.example` gives itself, `b.example` and `example`.
    private static func endings(of host: Substring) -> some Sequence<Substring> {
        sequence(first: host) { name in name.utf8.firstIndex(of: UInt8(ascii: ".")).map { name[name.utf8.index(after: $0)...] } }
    }
}
