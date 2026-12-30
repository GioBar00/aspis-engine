// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import Foundation

/// The JavaScript that runs the scriptlets in a page. It belongs to the engine of the same version: that one decides which rules a
/// scriptlet gets, and with which arguments.
public enum PageScriptlets {
    /// The name the extension gives the file.
    public static let fileName = "page-scriptlets.js"

    /// `scripts/build-page-scriptlets.sh` makes it from the files in `Scriptlets`.
    public static func source() throws -> Data {
        guard let file = Bundle.module.url(forResource: fileName, withExtension: nil) else { throw CocoaError(.fileNoSuchFile) }
        return try Data(contentsOf: file)
    }
}
