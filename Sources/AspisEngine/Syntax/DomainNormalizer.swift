// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Single source of truth for domain normalization, validation, RFC 3492 Punycode encoding,
/// and subdomain scope matching across Aspis layers.
public enum DomainNormalizer {
    /// Endings of files, not of websites: a line `ad.js` in a list is not a name.
    /// Prevents bare ABP URL-substring rules like `ad.js` or `pixel.png` from ever being
    /// taken for the name of a website.
    private static let nonTLDFileExtensions: Set<String> = [
        "js", "mjs", "cjs", "css", "scss", "less", "map",
        "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "bmp", "tiff",
        "html", "htm", "shtml", "xhtml",
        "php", "phtml", "asp", "aspx", "jsp", "jspx", "cgi", "cfm", "ashx", "axd",
        "json", "jsonp", "xml", "rss", "atom", "txt", "csv", "log",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "swf", "flv", "mp4", "mp3", "webm", "m3u8", "ts", "ogg", "wav", "m4a", "m4v",
        "woff", "woff2", "ttf", "otf", "eot",
        "wasm", "zip", "gz", "tar", "rar", "7z", "exe", "dmg", "apk", "dll", "bin"
    ]

    /// The website in what someone typed, said or shared: "https://www.example.com/news" is "example.com".
    public static func website(from text: String) -> String? {
        guard let domain = normalizeDomain(text, stripSchemeAndPath: true, allowIPv4: true) else { return nil }
        let withoutWWW = domain.hasPrefix("www.") ? String(domain.dropFirst(4)) : domain
        return withoutWWW.contains(".") ? withoutWWW : domain
    }

    /// The name and those it is below, as the web extension looks them up (`domainSuffixes` in `background/state.js`).
    static func suffixes(of name: String) -> [String] {
        let parts = name.split(separator: ".")
        return parts.indices.map { parts[$0...].joined(separator: ".") }
    }

    /// The name of a server as someone typed it, for the DNS Shield. A `*` stands for any characters, but not in the last two parts,
    /// where it would mean half the internet. A name includes those below it, so `*.example.com` is `example.com`.
    public static func serverName(from text: String) -> String? {
        if let name = normalizeDomain(text, stripSchemeAndPath: true) { return name }
        var value = withoutSchemeAndPath(text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()).replacing(/\*+/, with: "*")
        while value.hasPrefix("*.") { value.removeFirst(2) }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard let last = labels.lastIndex(where: { $0.contains("*") }) else { return normalizeDomain(value) }
        guard let end = normalizeDomain(labels[(last + 1)...].joined(separator: ".")),
              labels[...last].allSatisfy({ $0.count <= 63 && $0.wholeMatch(of: /[a-z0-9*_-]+/) != nil })
        else { return nil }
        let name = (labels[...last].map(String.init) + [end]).joined(separator: ".")
        return name.utf8.count <= 253 ? name : nil
    }

    private static func withoutSchemeAndPath(_ text: String) -> String {
        var value = text[...]
        for scheme in ["https://", "http://"] where value.lowercased().hasPrefix(scheme) {
            value = value.dropFirst(scheme.count)
            break
        }
        return String(value.prefix { !"/?#".contains($0) })
    }

    /// Whether this is a name as `normalizeDomain` gives it. Nearly every name in a list is one already.
    static func isNormalized(_ name: Bytes) -> Bool {
        guard name.count <= 253 else { return false }
        var labelStart = 0
        var labels = 1
        var hasLetter = false
        for index in name.indices {
            let byte = name[index]
            if byte == .dot {
                guard index > labelStart, index - labelStart <= 63, name[index - 1] != .hyphen else { return false }
                labelStart = index + 1
                labels += 1
                hasLetter = false
            } else if byte == .hyphen {
                guard index > labelStart else { return false }
                hasLetter = true
            } else if byte.isLowercaseLetter {
                hasLetter = true
            } else if !byte.isDigit {
                return false
            }
        }
        // No name ends in a number or in a single letter.
        return labels > 1 && hasLetter && name.last != .hyphen && (2...63).contains(name.count - labelStart)
    }

    /// Normalizes and validates a hostname/domain into lowercase ASCII (with RFC 3492 Punycode
    /// encoding for non-ASCII IDN labels).
    ///
    /// Returns `nil` for empty strings, ports (`example.com:8080`), embedded wildcards
    /// (`**example.com`, `foo*bar.com`, `google.*`), invalid characters, malformed labels,
    /// or single-label names without a dot.
    public static func normalizeDomain(
        _ raw: String,
        stripSchemeAndPath: Bool = false,
        allowIPv4: Bool = false
    ) -> String? {
        if raw.withBytes(isNormalized) { return raw }
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return nil }

        if stripSchemeAndPath {
            value = withoutSchemeAndPath(value)
            if value.hasPrefix("*.") {
                value = String(value.dropFirst(2))
            }
        }

        // Strip a single trailing DNS root dot (e.g., `example.com.`)
        if value.hasSuffix(".") {
            value = String(value.dropLast())
        }

        // Most of what is no name has a character in it that no name can have. The rest is found below.
        guard value.utf8.allSatisfy({ !$0.isASCII || $0.isInNames || $0.isLetter || $0 == .dot }) else { return nil }
        let rawLabels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard rawLabels.count >= 2 else { return nil }

        // Check IPv4 dotted-quad first
        if isIPv4Address(rawLabels) {
            return allowIPv4 ? rawLabels.joined(separator: ".") : nil
        }

        // A character no name can have is found here too, and so is a dot too many.
        var encodedLabels: [String] = []
        encodedLabels.reserveCapacity(rawLabels.count)
        for rawLabel in rawLabels {
            guard let label = encodedLabel(rawLabel) else { return nil }
            encodedLabels.append(label)
        }
        guard let tld = encodedLabels.last, isEnding(tld) else { return nil }

        let normalized = encodedLabels.joined(separator: ".")
        guard normalized.utf8.count <= 253 else { return nil }
        return normalized
    }

    /// One part of a name, in lowercase ASCII.
    static func encodedLabel(_ raw: Substring, allowsUnderscore: Bool = false) -> String? {
        guard !raw.isEmpty, raw.count <= 63 else { return nil }
        let lowered = raw.lowercased()
        guard let label = lowered.utf8.allSatisfy(\.isASCII) ? lowered : punycodeEncodeLabel(lowered),
              label.utf8.count <= 63, !label.hasPrefix("-"), !label.hasSuffix("-"),
              label.utf8.allSatisfy({ $0.isInNames || (allowsUnderscore && $0 == .underscore) })
        else { return nil }
        return label
    }

    /// No name ends in a number or in a single letter.
    private static func isEnding(_ label: String) -> Bool {
        label.count >= 2 && !label.utf8.allSatisfy(\.isDigit)
    }

    /// What a rule may name as a place: a website, an address (`127.0.0.1`, `[::1]`), or the ending of many names (`pl`, `local`).
    /// WebKit takes an IPv6 address, but never matches it (tried on macOS 27.3), so `~[::1]` leaves nothing out. Only pages on this device
    /// have that address, and no list names another. Only for rules: what a person types as a website needs `normalizeDomain`, because an ending there is a mistake.
    static func ruleScope(_ raw: String) -> String? {
        if let domain = normalizeDomain(raw, allowIPv4: true) { return domain }
        if raw.hasPrefix("[") { return raw.wholeMatch(of: /\[[0-9A-Fa-f:.]+\]/) == nil ? nil : raw.lowercased() }
        return encodedLabel(raw[...]).flatMap { isEnding($0) ? $0 : nil }
    }

    /// Normalizes a domain into Safari Content Blocker `if-domain` / `unless-domain` syntax
    /// (`*example.com`), strictly rejecting malformed domains, wildcards, or ports that would
    /// cause WebKit to reject the entire rule slot.
    public static func normalizeWebKitDomain(_ raw: String) -> String? {
        guard let normalized = normalizeDomain(raw, stripSchemeAndPath: true, allowIPv4: true) else {
            return nil
        }
        return "*\(normalized)"
    }

    /// Validates a bare line from a plain-domain list (e.g., Peter Lowe's plain domain format),
    /// rejecting URL syntax, IPv4 addresses, and common non-TLD web asset filenames (`ad.js`, `pixel.png`).
    public static func normalizePlainDomainLine(_ line: String) -> String? {
        // White space around it would do no harm to `normalizeDomain`.
        guard !line.utf8.contains(where: { $0 == .space || $0 == .tab }), let domain = normalizeDomain(line),
              let ending = domain.split(separator: ".").last, !nonTLDFileExtensions.contains(String(ending))
        else { return nil }
        return domain
    }

    /// Returns `true` when `host` equals `scope` or is a subdomain of `scope` (e.g. `sub.example.com` matches `example.com`).
    public static func domain(_ host: String, matchesScope scope: String) -> Bool {
        host == scope
            || (host.hasSuffix(scope) && host.utf8.dropLast(scope.utf8.count).last == .dot)
    }

    // MARK: - Punycode (RFC 3492)

    /// One part of a name in ASCII (`xn--…`), as the DNS and Safari want it. `nil` if it cannot be part of a name.
    /// - Parameter label: In lowercase.
    public static func punycodeEncodeLabel(_ label: String) -> String? {
        // A no-break space is not ASCII either, but no part of a name.
        guard !label.isEmpty, !label.unicodeScalars.contains(where: \.properties.isWhitespace) else { return nil }
        let characters = label.unicodeScalars.map { Int($0.value) }
        let basic = characters.filter { $0 < 0x80 }.map { UInt8($0) }
        guard basic.allSatisfy(\.isInNames) else { return nil }
        guard basic.count < characters.count else { return label }

        var output = Array("xn--".utf8) + basic
        if !basic.isEmpty { output.append(.hyphen) }
        // Each character takes a place at least.
        guard characters.count + 4 <= 63 else { return nil }

        // The other characters follow from the lowest to the highest, each as the distance from the one before.
        var current = 0x80
        var distance = 0
        var bias = 72
        var written = basic.count
        while let next = characters.lazy.filter({ $0 >= current }).min() {
            distance += (next - current) * (written + 1)
            current = next
            for character in characters {
                if character < current { distance += 1 }
                guard character == current else { continue }
                appendPunycode(distance, bias: bias, to: &output)
                written += 1
                bias = punycodeBias(after: distance, written: written, isFirst: written == basic.count + 1)
                distance = 0
            }
            distance += 1
            current += 1
        }
        return output.count <= 63 ? String(decoding: output, as: UTF8.self) : nil
    }

    private static let punycodeDigits = Array("abcdefghijklmnopqrstuvwxyz0123456789".utf8)

    private static func appendPunycode(_ number: Int, bias: Int, to output: inout [UInt8]) {
        var rest = number
        var position = 36
        while true {
            let threshold = min(max(position - bias, 1), 26)
            guard rest >= threshold else { break }
            output.append(punycodeDigits[threshold + (rest - threshold) % (36 - threshold)])
            rest = (rest - threshold) / (36 - threshold)
            position += 36
        }
        output.append(punycodeDigits[rest])
    }

    private static func punycodeBias(after distance: Int, written: Int, isFirst: Bool) -> Int {
        var rest = isFirst ? distance / 700 : distance / 2
        rest += rest / written
        var bias = 0
        while rest > 35 * 26 / 2 {
            rest /= 35
            bias += 36
        }
        return bias + 36 * rest / (rest + 38)
    }

    private static func isIPv4Address(_ labels: [Substring]) -> Bool {
        labels.count == 4 && labels.allSatisfy { label in
            (1...3).contains(label.utf8.count) && label.utf8.allSatisfy(\.isDigit) && Int(label).map { $0 <= 255 } == true
        }
    }
}
