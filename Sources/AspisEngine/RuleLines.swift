// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Execution environment flags used to evaluate uBlock Origin `!#if` preprocessor directives.
public struct PreprocessorEnvironment: Equatable, Sendable {
    public var tokens: Set<String>

    /// Standard Safari on Apple platforms (macOS desktop vs iOS/iPadOS mobile).
    ///
    /// Without AdGuard's own tokens (`adguard_app_…`): the rules in those branches are written for AdGuard, and Aspis cannot run them.
    public static func safari(isMobile: Bool) -> PreprocessorEnvironment {
        var set: Set<String> = [
            "env_safari",
            "env_mv3",
            // As uBlock Origin Lite answers: it is uBlock, and the one with the narrower means.
            "ext_ublock",
            "ext_ubol",
            "cap_user_stylesheet",
            "safari"
        ]
        if isMobile {
            set.insert("env_mobile")
        }
        return PreprocessorEnvironment(tokens: set)
    }

    public static var currentPlatformSafari: PreprocessorEnvironment {
        #if os(iOS)
        return .safari(isMobile: true)
        #else
        return .safari(isMobile: false)
        #endif
    }
}

/// The rules of a list, one in each line: without comments, and without what `!#if`, `!#else` and `!#endif` leave out here.
struct RuleLines: Sendable {
    let text: String
    /// Where each rule is in the bytes of the text, without the white space around it.
    let ranges: [Range<Int>]
    /// Whether the list begins with `[Adblock Plus 2.0]` or the like.
    let hasHeader: Bool

    init(of list: String, environment: PreprocessorEnvironment) {
        var text = list
        // One from Foundation would be copied each time its bytes are needed.
        text.makeContiguousUTF8()
        var ranges: [Range<Int>] = []
        var hasHeader = false
        var branches = ConditionStack(environment: environment)
        text.withBytes { bytes in
            var position = 0
            while let range = bytes.nextLine(from: &position) {
                let line = bytes.extracting(range)
                if line.first == .exclamationMark {
                    if line.starts(with: "!#") { branches.handle(String(line.extracting(2..<line.count))) }
                } else if !line.isEmpty, branches.isActive {
                    if FilterListMetadata.isHeader(line) {
                        hasHeader = hasHeader || ranges.isEmpty
                    } else {
                        ranges.append(range)
                    }
                }
            }
        }
        self.text = text
        self.ranges = ranges
        self.hasHeader = hasHeader
    }
}

extension Span where Element == UInt8 {
    /// The line that begins here, without the white space around it. As in uBlock Origin, it ends with a line feed, a carriage return or both.
    func nextLine(from position: inout Int) -> Range<Int>? {
        guard position < count else { return nil }
        let start = position
        let end = firstIndex(from: start) { $0 == .lineFeed || $0 == .carriageReturn } ?? count
        position = end + (has("\r\n", at: end) ? 2 : 1)
        return trimmed(start..<end)
    }
}

/// Follows the conditions of a list, which can be in one another.
private struct ConditionStack {
    private struct Branch {
        let isParentActive: Bool
        let isMatched: Bool
        var isInElse = false

        var isActive: Bool { isParentActive && isMatched != isInElse }
    }

    let environment: PreprocessorEnvironment
    private var branches: [Branch] = []

    init(environment: PreprocessorEnvironment) { self.environment = environment }

    /// Whether the rules here count.
    var isActive: Bool { branches.last?.isActive ?? true }

    /// - Parameter directive: What follows `!#`.
    mutating func handle(_ directive: String) {
        let words = directive.split(maxSplits: 1, whereSeparator: \.isWhitespace)
        switch directive.first?.isWhitespace == true ? nil : words.first {
        case "if" where words.count == 2:
            branches.append(Branch(isParentActive: isActive, isMatched: isActive && environment.evaluate(String(words[1]))))
        case "else" where !branches.isEmpty:
            branches[branches.count - 1].isInElse = true
        case "endif":
            _ = branches.popLast()
        default:
            break
        }
    }
}

extension PreprocessorEnvironment {
    /// Evaluates simple boolean expressions with `!`, `&&`, `||`, and parentheses. One with hundreds of parts is no real one, and could be
    /// nested so deep that it ends the app.
    func evaluate(_ expression: String) -> Bool {
        let tokens = tokenize(expression)
        guard (1...100).contains(tokens.count) else { return false }
        var index = 0
        return parseOr(tokens, &index)
    }

    private enum ExprToken: Equatable {
        case ident(String)
        case not
        case and
        case or
        case lparen
        case rparen
    }

    private func tokenize(_ input: String) -> [ExprToken] {
        var result: [ExprToken] = []
        let chars = Array(input)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c.isWhitespace {
                i += 1
            } else if c == "!" {
                result.append(.not)
                i += 1
            } else if c == "(" {
                result.append(.lparen)
                i += 1
            } else if c == ")" {
                result.append(.rparen)
                i += 1
            } else if c == "&", i + 1 < chars.count, chars[i + 1] == "&" {
                result.append(.and)
                i += 2
            } else if c == "|", i + 1 < chars.count, chars[i + 1] == "|" {
                result.append(.or)
                i += 2
            } else {
                var ident = ""
                while i < chars.count {
                    let ch = chars[i]
                    if ch.isLetter || ch.isNumber || ch == "_" || ch == "-" || ch == "." {
                        ident.append(ch)
                        i += 1
                    } else {
                        break
                    }
                }
                if !ident.isEmpty {
                    result.append(.ident(ident))
                } else {
                    i += 1
                }
            }
        }
        return result
    }

    private func parseOr(_ tokens: [ExprToken], _ index: inout Int) -> Bool {
        var lhs = parseAnd(tokens, &index)
        while index < tokens.count, tokens[index] == .or {
            index += 1
            let rhs = parseAnd(tokens, &index)
            lhs = lhs || rhs
        }
        return lhs
    }

    private func parseAnd(_ tokens: [ExprToken], _ index: inout Int) -> Bool {
        var lhs = parseUnary(tokens, &index)
        while index < tokens.count, tokens[index] == .and {
            index += 1
            let rhs = parseUnary(tokens, &index)
            lhs = lhs && rhs
        }
        return lhs
    }

    private func parseUnary(_ tokens: [ExprToken], _ index: inout Int) -> Bool {
        if index < tokens.count, tokens[index] == .not {
            index += 1
            return !parseUnary(tokens, &index)
        }
        return parsePrimary(tokens, &index)
    }

    private func parsePrimary(_ tokens: [ExprToken], _ index: inout Int) -> Bool {
        guard index < tokens.count else { return false }
        switch tokens[index] {
        case .lparen:
            index += 1
            let val = parseOr(tokens, &index)
            if index < tokens.count, tokens[index] == .rparen {
                index += 1
            }
            return val
        case .ident(let name):
            index += 1
            if name == "true" { return true }
            if name == "false" { return false }
            return self.tokens.contains(name)
        default:
            index += 1
            return false
        }
    }
}
