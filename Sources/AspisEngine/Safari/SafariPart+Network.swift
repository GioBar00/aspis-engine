// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md
import AspisRuleSlots

/// A block that leaves out some hosts or websites, followed by the `ignore-previous-rules` rules for them. The rules for pages and frames
/// have another place in the blocker than those for files.
struct ExceptedBlock: Hashable, Sendable {
    var forPages: [WrittenRule] = []
    var forOthers: [WrittenRule] = []
}

extension SafariPart {
    /// The pages a rule is about. WebKit takes only one of these conditions in each trigger.
    private struct PageCondition {
        var ifDomain: [String] = []
        var unlessDomain: [String] = []
        var ifTopURL: [String] = []
        var unlessTopURL: [String] = []

        var isEmpty: Bool { ifDomain.isEmpty && unlessDomain.isEmpty && ifTopURL.isEmpty && unlessTopURL.isEmpty }
    }

    /// The loads one native rule is about.
    private struct Loads {
        /// Nil for all of them.
        var types: ResourceTypes?
        /// Whether the rule turns blocking off on whole pages.
        var isPageException = false

        /// Whether the rule can also be about a page or a frame.
        var includeDocuments: Bool { types.map { !$0.isDisjoint(with: .documents) } ?? true }
    }

    mutating func add(_ rule: NetworkRule) {
        if exceptions.badFilters.cancels(rule) { return skip(.cancelledByBadFilter) }
        if !rule.modifiers.isEmpty, let block = RedirectRule.frameBlock(for: rule) { return add(block) }

        if rule.isException, !rule.types.contains(.page), rule.modifiers.isEmpty, let host = WebKitRegexTranslator.anchoredHost(of: rule.pattern) {
            names.append(.allowPartly(host))
        }
        // `$generichide`, `$specifichide` and `$elemhide` are compiled before all others.
        if rule.cosmeticFilteringException != nil { return }
        // `$to=` and `$denyallow=`, and blocks for a site without some of its subdomains
        if let block = exceptedBlock(for: rule) { return exceptedBlocks.append(block) }
        // Without a modifier that Aspis does not know, a rule would block more than its author meant, so it is left out.
        if !rule.modifiers.isEmpty || rule.hasConflictingLoadType { return skip(.unsupportedModifier) }
        // Never widen scope when a malformed domain constraint was dropped.
        if rule.sites.widensInSafari { return skip(.unsupportedDomainConstraint) }

        let name = rule.unconditionalDomain
        if let name { addName(name, of: rule) }
        if let host = blockedHosts?.host(covering: rule, for: name) { block(host) } else { compile(rule) }
    }

    private mutating func addName(_ name: String, of rule: NetworkRule) {
        switch (rule.isException, rule.types.contains(.page)) {
        case (true, true): names.append(.allowAsPage(name))
        case (true, false): names.append(.allow(name))
        case (false, false): names.append(.block(name, isDeliberate: slot == .custom, isImportant: rule.isImportant))
        case (false, true): break
        }
    }

    private mutating func compile(_ rule: NetworkRule) {
        let conditions: [PageCondition]
        switch Self.pageConditions(for: rule.sites) {
        case .success(let found): conditions = found
        case .failure(let error): return skip(error.reason)
        }

        switch WebKitRegexTranslator.translate(pattern: rule.pattern, isRegex: rule.isRegex) {
        case .regexes(let urlFilters):
            let pages = exemptsWholePages && conditions.allSatisfy(\.isEmpty) ? Self.exemptingPages(of: rule, at: urlFilters) : nil
            if let pages { pageExceptions.append(written(pages)) }
            let allLoads = loads(of: rule, exemptsPages: pages != nil)
            for condition in conditions {
                for urlFilter in urlFilters {
                    for loads in allLoads {
                        let native = written(native(rule, urlFilter: urlFilter, on: condition, for: loads))
                        if loads.isPageException {
                            pageExceptions.append(native)
                        } else if rule.isException {
                            networkExceptions.append(.init(rule: native, host: WebKitRegexTranslator.anchoredHost(of: rule.pattern, hasEnd: true)))
                        } else if rule.isImportant {
                            importantBlocks.append(native)
                        } else {
                            append(native, on: WebKitRegexTranslator.anchoredHost(of: rule.pattern, hasEnd: true))
                        }
                    }
                }
            }
        case .unsupported(let reason):
            skip(reason)
        }
    }

    /// Turns off everything on the pages of `@@||example.com^$document` or `@@||example.com/shop/$document`. Nil for any other rule, also
    /// for one that names no host: it could be about pages of every website.
    private static func exemptingPages(of rule: NetworkRule, at urlFilters: [String]) -> SafariContentBlockerRule? {
        guard rule.isPageException, rule.loadType == nil, rule.pattern.hasPrefix("||"), urlFilters != [".*"] else { return nil }
        if let host = WebKitRegexTranslator.extractPureDomain(from: rule.pattern) { return .exemptingPages(of: ["*" + host]) }
        return rule.isCaseSensitive ? nil : .exemptingPages(at: urlFilters)
    }

    /// A block and the rules for what it leaves out: the hosts of `$denyallow=` and `$to=~host`, or the subdomains in
    /// `$domain=a.com|~b.a.com`. `nil` for a rule without any of these, or one that WebKit cannot express.
    private mutating func exceptedBlock(for rule: NetworkRule) -> ExceptedBlock? {
        // An exception cannot have exceptions: a rule behind it could not bring back only what it lifted.
        guard !rule.isException, !rule.modifiers.isEmpty || !rule.sites.excluded.isEmpty,
              !rule.hasConflictingLoadType, !rule.sites.widensInSafari, rule.sites.excludedEntities.isEmpty, rule.sites.patterns.isEmpty
        else { return nil }
        let sites = SafariContentBlockerRule.domains(rule.sites.expandedDomains)
        let otherSites = SafariContentBlockerRule.domains(rule.sites.excludedDomains)
        let hosts = RequestHosts(modifiers: rule.modifiers)
        guard hosts != nil || (rule.modifiers.isEmpty && !sites.isEmpty && !otherSites.isEmpty) else { return nil }

        let urlFilters: [String]
        if let hosts {
            guard let filters = hosts.urlFilters(pattern: rule.pattern, isRegex: rule.isRegex) else { return nil }
            urlFilters = filters
        } else {
            guard case .regexes(let filters) = WebKitRegexTranslator.translate(pattern: rule.pattern, isRegex: rule.isRegex) else { return nil }
            urlFilters = filters
        }
        let allLoads = loads(of: rule, separatesFrames: true)
        guard !urlFilters.isEmpty, !allLoads.isEmpty else { return nil }

        var block = ExceptedBlock()
        let unlessSites = sites.isEmpty ? otherSites : []
        func add(_ urlFilters: [String], on sites: [String], lifts: Bool, to part: inout Self) {
            for urlFilter in urlFilters {
                for loads in allLoads {
                    let condition = PageCondition(ifDomain: sites, unlessDomain: unlessSites)
                    let native = part.written(part.native(rule, urlFilter: urlFilter, on: condition, for: loads, lifts: lifts))
                    if loads.includeDocuments { block.forPages.append(native) } else { block.forOthers.append(native) }
                }
            }
        }
        add(urlFilters, on: sites, lifts: false, to: &self)
        if let hosts { add(hosts.exclude.map(WebKitRegexTranslator.regexForDomain), on: sites, lifts: true, to: &self) }
        if !sites.isEmpty && !otherSites.isEmpty { add(urlFilters, on: otherSites, lifts: true, to: &self) }
        return block
    }

    // MARK: - Parts of a rule

    private struct PageConditionError: Error { let reason: SkipReason }

    /// The conditions for the websites of a rule, each for rules of its own, or why WebKit cannot express them. Included entities
    /// (`google.*`) become the entity under common suffixes. Excluded ones are written as an expression, since a block would hold
    /// under every suffix that such a list forgets.
    private static func pageConditions(for list: SiteList) -> Result<[PageCondition], PageConditionError> {
        if list == .everywhere { return .success([PageCondition()]) }
        let sites = SafariContentBlockerRule.domains(list.expandedDomains)
        let patterns = Set(list.patterns.flatMap(\.urlFilters)).sorted()
        let otherSites = SafariContentBlockerRule.domains(list.excludedDomains)
        let otherEntities = list.excludedEntities
        if !sites.isEmpty || !list.patterns.isEmpty {
            if !otherSites.isEmpty || !otherEntities.isEmpty { return .failure(.init(reason: .mixedDomainConstraints)) }
            let conditions = (sites.isEmpty ? [] : [PageCondition(ifDomain: sites)]) + (patterns.isEmpty ? [] : [PageCondition(ifTopURL: patterns)])
            return conditions.isEmpty ? .failure(.init(reason: .unsupportedDomainConstraint)) : .success(conditions)
        }
        guard !otherEntities.isEmpty else { return .success([PageCondition(unlessDomain: otherSites)]) }
        let names = Set(list.excludedDomains).map(WebKitRegexTranslator.regexForDomain)
        return .success([PageCondition(unlessTopURL: (otherEntities.map(\.urlFilter) + names).sorted())])
    }

    /// The loads a rule is about, each for a native rule of its own.
    /// - Parameters:
    ///   - exemptsPages: Whether another rule already turns off everything on the pages it is about.
    ///   - separatesFrames: Whether files and frames need rules of their own, though Safari could take one for both.
    private func loads(of rule: NetworkRule, exemptsPages: Bool = false, separatesFrames: Bool = false) -> [Loads] {
        func only(_ types: ResourceTypes) -> [Loads] {
            if types.isEmpty { return [] }
            if (knowsFrames && !separatesFrames) || types.isSuperset(of: .documents) { return [Loads(types: types)] }
            return [types.subtracting(.documents), types.intersection(.documents)].filter { !$0.isEmpty }.map { Loads(types: $0) }
        }
        let named = rule.types.subtracting(rule.excludedTypes)
        if rule.isPageException {
            if exemptsPages { return only(named.subtracting(.page)) }
            return [Loads(types: rule.types.intersection(.documents), isPageException: true)] + only(named.subtracting(.documents))
        }
        if !rule.types.isEmpty { return only(named) }

        var allowed = ResourceTypes.all.subtracting(rule.excludedTypes)
        // WebKit's `raw` takes in these four, so it would bring back the one the rule excludes.
        if !rule.excludedTypes.isDisjoint(with: [.fetch, .websocket, .ping, .other]) { allowed.remove(.raw) }
        if !rule.excludedTypes.isDisjoint(with: .documents) { return only(allowed) }
        if rule.isException || rule.matchesAllTypes || Self.isWholeHostPattern(rule.pattern) {
            return rule.excludedTypes.isEmpty ? [Loads()] : only(allowed)
        }
        // uBlock Origin blocks a whole page or popup only with a rule for its host (`||ads.example^`, `||1.2.3.4^`, `||name.*^`) or an
        // explicit `$document` / `$popup` / `$all`. In WebKit any other block (`/ad-manager/*`, `$~image`) would also stop a page whose own
        // address contains the pattern.
        return only(allowed.subtracting([.page, .popup]))
    }

    /// - Parameter lifts: Whether it is an exception that belongs to a block.
    private func native(
        _ rule: NetworkRule, urlFilter: String, on condition: PageCondition, for loads: Loads, lifts: Bool = false
    ) -> SafariContentBlockerRule {
        func orNil(_ list: [String]) -> [String]? { list.isEmpty ? nil : list }
        let loadContext = knowsFrames ? nil : loads.types?.loadContext
        return SafariContentBlockerRule(
            trigger: .init(
                urlFilter: urlFilter,
                urlFilterIsCaseSensitive: rule.isCaseSensitive ? true : nil,
                ifDomain: orNil(condition.ifDomain),
                unlessDomain: orNil(condition.unlessDomain),
                ifTopURL: orNil(condition.ifTopURL),
                unlessTopURL: orNil(condition.unlessTopURL),
                resourceType: loadContext == nil ? loads.types?.webKitNames : ["document"],
                loadType: rule.loadType.map { [$0.rawValue] },
                loadContext: loadContext.map { [$0] }
            ),
            action: .init(type: rule.isException || lifts ? .ignorePreviousRules : .block)
        )
    }

    /// `||host^`, `||1.2.3.4^` or `||name.*^`: uBlock Origin blocks whole pages only with such a rule.
    fileprivate static func isWholeHostPattern(_ pattern: String) -> Bool {
        pattern.withBytes { pattern in
            guard pattern.starts(with: "||") else { return false }
            var end = pattern.count
            if end > 2, pattern[end - 1] == .bar { end -= 1 }
            if end > 2, pattern[end - 1] == .caret { end -= 1 }
            let isEntity = end > 3 && pattern[end - 1] == .star && pattern[end - 2] == .dot
            if isEntity { end -= 2 }

            var labels = 1
            var last = UInt8.dot
            for index in 2..<end {
                let byte = pattern[index]
                if byte == .dot {
                    guard last != .dot, last != .hyphen else { return false }
                    labels += 1
                } else {
                    guard byte.isLetter || byte.isDigit || !byte.isASCII || (byte == .hyphen && last != .dot) else { return false }
                }
                last = byte
            }
            // A host has at least two labels (`ad-` or `localhost` are patterns, not hosts); an entity one or more.
            return labels >= (isEntity ? 1 : 2) && last != .dot && last != .hyphen
        }
    }
}

extension NetworkRule {
    /// The host that this rule blocks whole, whatever is loaded and on whatever website.
    var blockedHost: String? {
        guard !isException, !isBadFilter, !isImportant, !isCaseSensitive, !hasConflictingLoadType, types.isEmpty, SafariPart.isWholeHostPattern(pattern)
        else { return nil }
        return unconditionalDomain
    }
}
