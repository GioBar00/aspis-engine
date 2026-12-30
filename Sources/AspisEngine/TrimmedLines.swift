// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// The lines of a list without the white space around them, also empty ones. As in uBlock Origin, a line ends with a line feed, a carriage
/// return or both.
struct TrimmedLines: Sequence, IteratorProtocol {
    private var rest: Substring.UTF8View

    init(_ text: String) {
        var text = text
        // A text from Foundation would be walked several times slower.
        text.makeContiguousUTF8()
        rest = text[...].utf8
    }

    mutating func next() -> String? {
        guard !rest.isEmpty else { return nil }
        let line = rest.prefix { $0 != UInt8(ascii: "\n") && $0 != UInt8(ascii: "\r") }
        rest = rest[line.endIndex...]
        if rest.popFirst() == UInt8(ascii: "\r"), rest.first == UInt8(ascii: "\n") { rest.removeFirst() }

        let isSpace: (UInt8) -> Bool = { $0 == UInt8(ascii: " ") || (0x09...0x0D).contains($0) }
        var trimmed = line.drop(while: isSpace)
        while let last = trimmed.last, isSpace(last) { trimmed.removeLast() }
        // Only a line that begins or ends with something else than ASCII can have other white space there.
        if trimmed.first ?? 0 < 0x80, trimmed.last ?? 0 < 0x80 { return String(Substring(trimmed)) }
        var text = Substring(trimmed).trimmingCharacters(in: .whitespacesAndNewlines)
        text.makeContiguousUTF8()
        return text
    }
}
