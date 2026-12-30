// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Rules about addresses: `@@||ads.example^$script,domain=a.example`.
extension RuleParser {
    mutating func readNetworkRule(_ line: Bytes) {
        let isException = line.starts(with: "@@")
        let rest = line.extracting((isException ? 2 : 0)..<line.count)
        let startOfOptions = rest.startOfOptions
        let pattern = rest.extracting(rest.trimmed(0..<(startOfOptions ?? rest.count)))

        var rule = NetworkRule(pattern: String(pattern), isException: isException)
        rule.isRegex = pattern.count > 1 && pattern.first == .slash && pattern.last == .slash
        if let startOfOptions {
            let options = rest.extracting(startOfOptions + 1..<rest.count)
            var start = 0
            while start <= options.count {
                let end = options.endOfOption(from: start)
                rule.apply(options.extracting(options.trimmed(start..<end)))
                start = end + 1
            }
        }

        // `$removeparam=gclid` alone is a rule for every address, which only the web extension applies.
        if pattern.isEmpty, rule.sites == .everywhere, !rule.modifiers.contains(where: { $0.kind == .removeParam }) { return list.skip(.emptyPattern) }
        list.networkRules.append(rule)
    }
}

private extension Span where Element == UInt8 {
    /// The `$` before the options, if the rule has any.
    var startOfOptions: Int? {
        // The `$` in `/regex$/` is none.
        if first == .slash, let end = endOfExpression(from: 0) {
            if end + 1 == count { return nil }
            if self[end + 1] == .dollar { return end + 1 }
        }
        // The first one with the name of an option behind it. A later one can be part of an option's value: `$domain=/^shop[0-9]+\.com$/`.
        var last: Int?
        while let dollar = firstIndex(of: .dollar, from: last.map { $0 + 1 } ?? 0) {
            let name = firstIndex(from: dollar + 1) { $0 != .tilde } ?? count
            let end = firstIndex(from: name) { $0 == .comma || $0 == .equals || $0 == .dollar } ?? count
            if FilterOption(named: extracting(name..<end)) != nil { return dollar }
            last = dollar
        }
        guard let last, last + 1 < count, self[last + 1] != .slash, self[last + 1] != .questionMark else { return nil }
        return last
    }

    /// The comma after the option that begins here. One inside a regular expression does not count: `removeparam=/a,b/`, `replace=/a,b/c/`. An
    /// address is none, so a slash has to follow the `=` at once: `reason=https://x.example/a/1,script`.
    func endOfOption(from start: Int) -> Int {
        var index = start
        while index < count, self[index] != .comma {
            if self[index] == .equals, index + 1 < count, self[index + 1] == .slash {
                let name = extracting(trimmed(start..<index))
                var end = endOfExpression(from: index + 1)
                if let middle = end, name.starts(with: "replace") || name.starts(with: "uritransform") { end = endOfExpression(from: middle) }
                guard let end else { return count }
                index = end
            } else if self[index] == .backslash {
                index += 1
            }
            index += 1
        }
        return Swift.min(index, count)
    }
}

private extension NetworkRule {
    mutating func apply(_ text: Bytes) {
        guard !text.isEmpty else { return }
        let equals = text.firstIndex(of: .equals)
        let isNegated = text.first == .tilde
        let name = text.extracting((isNegated ? 1 : 0)..<(equals ?? text.count))
        let value = equals.map { $0 + 1..<text.count }

        switch FilterOption(named: name) {
        case .type(let type):
            if isNegated { excludedTypes.insert(type) } else { types.insert(type) }
        case .party(let party):
            let wanted = isNegated ? (party == .thirdParty ? .firstParty : .thirdParty) : party
            hasConflictingLoadType = hasConflictingLoadType || (loadType != nil && loadType != wanted)
            loadType = loadType ?? wanted
        case .sites where !isNegated && value?.isEmpty == false:
            if let value { sites.append(text.extracting(value), separator: .bar) }
        case .everyType where !isNegated: matchesAllTypes = true
        case .important where !isNegated: isImportant = true
        case .badFilter where !isNegated: isBadFilter = true
        case .matchCase where !isNegated: isCaseSensitive = true
        case .remark where !isNegated: break
        case .modifier(let kind) where !isNegated && kind != .other: modifiers.append(Modifier(kind: kind, value: value.map { String(text.extracting($0)) }))
        // `$script,_____,domain=…` means nothing. uBlock Origin's lists keep a regular expression and what follows it apart with it.
        case nil where name.allSatisfy { $0 == .underscore } && !isNegated: break
        default:
            // Two rules can write the same option in capitals and small letters.
            let written = String(text.extracting(0..<(equals ?? text.count))).lowercased()
            modifiers.append(Modifier(kind: .other, value: value.map { written + "=" + String(text.extracting($0)) } ?? written))
        }
    }
}
