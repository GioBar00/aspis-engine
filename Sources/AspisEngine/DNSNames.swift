// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// The names for the DNS Shield, gathered from the rules for Safari.
struct DNSNames {
    /// Every name that a list blocks.
    private(set) var blocked: Set<String> = []
    /// Names that DNS blocks even where a list makes an exception for some websites: from a hosts list, which is written for DNS, or from
    /// the person's own rules.
    private var deliberate: Set<String> = []
    private var important: Set<String> = []
    private var allowed: Set<String> = []
    private var allowedAsPages: Set<String> = []
    /// Names that some rule needs, on some websites or for some files.
    private var partlyAllowed: Set<String> = []

    /// What a rule says about a name.
    enum Entry: Sendable {
        case block(String, isDeliberate: Bool, isImportant: Bool)
        case allow(String)
        /// `@@||name^$document`
        case allowAsPage(String)
        case allowPartly(String)
    }

    init(_ entries: some Sequence<Entry>) {
        for entry in entries {
            switch entry {
            case .block(let name, let isDeliberate, let isImportant):
                blocked.insert(name)
                if isDeliberate { deliberate.insert(name) }
                if isImportant { important.insert(name) }
            case .allow(let name): allowed.insert(name)
            case .allowAsPage(let name): allowedAsPages.insert(name)
            case .allowPartly(let name): partlyAllowed.insert(name)
            }
        }
    }

    /// Honors unqualified `@@||domain^`, except when overridden by `$important`, and `@@||domain^$document`.
    func resolved() -> (blocked: Set<String>, allowed: Set<String>) {
        let needed = namesToKeepReachable()
        let allowed = allowed.subtracting(important).union(allowedAsPages).union(needed.allowed)
        return (blocked.subtracting(needed.unblocked).subtracting(allowed), allowed)
    }

    /// DNS blocks a name for everyone or not at all. So where a list blocks a name but needs it on some websites, DNS has to leave it alone,
    /// and the blockers inside Safari apply the precise rule.
    ///
    /// - Returns: Names to take off the blocklist, and names to allow below one that stays on it.
    private func namesToKeepReachable() -> (unblocked: Set<String>, allowed: Set<String>) {
        var unblocked: Set<String> = []
        var allowed: Set<String> = []
        for name in partlyAllowed {
            let blockers = WebExtensionRuleBundle.domainSuffixes(of: name).filter(blocked.contains)
            guard !blockers.isEmpty, !blockers.contains(where: { deliberate.contains($0) || important.contains($0) }) else { continue }
            if blockers.contains(name) { unblocked.insert(name) }
            if blockers.contains(where: { $0 != name }) { allowed.insert(name) }
        }
        return (unblocked, allowed)
    }
}
