// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import AspisRuleSlots
import Foundation

/// A rule as Safari's content blockers read it.
public struct SafariContentBlockerRule: Codable, Equatable, Sendable, Hashable {
    public struct Trigger: Codable, Equatable, Sendable, Hashable {
        public let urlFilter: String
        public var urlFilterIsCaseSensitive: Bool?
        public var ifDomain: [String]?
        public var unlessDomain: [String]?
        /// Regular expressions for the address of the page. A trigger can have only one of these four conditions.
        public var ifTopURL: [String]?
        public var unlessTopURL: [String]?
        public var resourceType: [String]?
        public var loadType: [String]?
        public var loadContext: [String]?

        enum CodingKeys: String, CodingKey {
            case urlFilter = "url-filter"
            case urlFilterIsCaseSensitive = "url-filter-is-case-sensitive"
            case ifDomain = "if-domain"
            case unlessDomain = "unless-domain"
            case ifTopURL = "if-top-url"
            case unlessTopURL = "unless-top-url"
            case resourceType = "resource-type"
            case loadType = "load-type"
            case loadContext = "load-context"
        }

        public init(
            urlFilter: String, urlFilterIsCaseSensitive: Bool? = nil, ifDomain: [String]? = nil, unlessDomain: [String]? = nil,
            ifTopURL: [String]? = nil, unlessTopURL: [String]? = nil, resourceType: [String]? = nil, loadType: [String]? = nil, loadContext: [String]? = nil
        ) {
            self.urlFilter = urlFilter
            self.urlFilterIsCaseSensitive = urlFilterIsCaseSensitive
            self.ifDomain = ifDomain
            self.unlessDomain = unlessDomain
            self.ifTopURL = ifTopURL
            self.unlessTopURL = unlessTopURL
            self.resourceType = resourceType
            self.loadType = loadType
            self.loadContext = loadContext
        }
    }

    public struct Action: Codable, Equatable, Sendable, Hashable {
        public enum ActionType: String, Codable, Equatable, Sendable, Hashable {
            case block = "block"
            case cssDisplayNone = "css-display-none"
            case ignorePreviousRules = "ignore-previous-rules"
        }

        public let type: ActionType
        public var selector: String?

        public init(type: ActionType, selector: String? = nil) {
            self.type = type
            self.selector = selector
        }
    }

    public let trigger: Trigger
    public let action: Action

    public init(trigger: Trigger, action: Action) {
        self.trigger = trigger
        self.action = action
    }

    /// Stands in a blocker without rules, because Safari rejects an empty list. It matches nothing.
    public static let inertSentinel = SafariContentBlockerRule(
        trigger: Trigger(urlFilter: "^https?://aspis-noop\\.invalid/"),
        action: Action(type: .block)
    )

    /// `ignore-previous-rules` for everything on the pages of these sites, given as `*example.com`.
    static func exemptingPages(of domains: [String]) -> SafariContentBlockerRule {
        SafariContentBlockerRule(
            trigger: Trigger(urlFilter: ".*", ifDomain: domains),
            action: Action(type: .ignorePreviousRules)
        )
    }

    /// The same for the pages at these addresses, given as regular expressions.
    static func exemptingPages(at addresses: [String]) -> SafariContentBlockerRule {
        SafariContentBlockerRule(trigger: Trigger(urlFilter: ".*", ifTopURL: addresses), action: Action(type: .ignorePreviousRules))
    }

    /// The rule for the paused websites, or nil without any. It has to be the last one of each blocker, to lift all others.
    public static func pausing(on websites: [String]) -> SafariContentBlockerRule? {
        let domains = Set(websites.compactMap(DomainNormalizer.normalizeWebKitDomain)).sorted()
        return domains.isEmpty ? nil : exemptingPages(of: domains)
    }

    /// Hides these parts wherever this rule applies.
    public func hiding(_ selectors: [String]) -> SafariContentBlockerRule {
        SafariContentBlockerRule(trigger: trigger, action: Action(type: .cssDisplayNone, selector: selectors.joined(separator: ", ")))
    }

    /// Follows the blocks that a blocker holds for a full one, and lifts them on the websites where that other blocker does nothing.
    /// It names an address that cannot exist, so that it is there, and can be found, while there is no such website.
    public static func pausingMovedBlocks(of slot: ContentBlockerSlot, on websites: [String]) -> SafariContentBlockerRule {
        SafariContentBlockerRule(
            trigger: Trigger(urlFilter: "^[^:]+:", ifDomain: domains(websites) + ["*moved-\(slot.rawValue).aspis-noop.invalid"]),
            action: Action(type: .ignorePreviousRules)
        )
    }

    /// Names as `if-domain` and `unless-domain` take them, each once and in order. A name that WebKit would refuse is left out, because it
    /// would refuse all rules with it.
    static func domains(_ names: some Collection<String>) -> [String] {
        Set(names.compactMap(DomainNormalizer.ruleScope)).map { "*" + $0 }.sorted()
    }
}

extension SafariContentBlockerRule {
    /// The rule as it is in the file of a blocker.
    public var json: String { WrittenRule(self).json }

    /// How many bytes the rule takes in the file of a blocker, with the comma after it.
    public var byteCount: Int { WrittenRule(self).byteCount }

    /// The keys are in the order of the alphabet, so that the same rules are always the same file.
    func write(to json: inout JSONWriter) {
        json.object { json in
            json.key("action")
            json.object { json in
                if let selector = action.selector {
                    json.key("selector")
                    json.string(selector)
                }
                json.key("type")
                json.string(action.type.rawValue)
            }
            json.key("trigger")
            json.object { json in
                func write(_ values: [String]?, as key: Trigger.CodingKeys) {
                    guard let values else { return }
                    json.key(key.rawValue)
                    json.array { json in
                        for value in values { json.string(value) }
                    }
                }
                write(trigger.ifDomain, as: .ifDomain)
                write(trigger.ifTopURL, as: .ifTopURL)
                write(trigger.loadContext, as: .loadContext)
                write(trigger.loadType, as: .loadType)
                write(trigger.resourceType, as: .resourceType)
                write(trigger.unlessDomain, as: .unlessDomain)
                write(trigger.unlessTopURL, as: .unlessTopURL)
                json.key(Trigger.CodingKeys.urlFilter.rawValue)
                json.string(trigger.urlFilter)
                if let isCaseSensitive = trigger.urlFilterIsCaseSensitive {
                    json.key(Trigger.CodingKeys.urlFilterIsCaseSensitive.rawValue)
                    json.bool(isCaseSensitive)
                }
            }
        }
    }
}
