import Foundation

public struct BeamIPAErrorDescriptor: Sendable, Equatable {
    public let code: String
    public let legacyDetail: String
    public let category: String
    public let title: String
    public let anchor: String
    public let rawCode: String?
    public let sanitizedMessage: String

    public init(
        code: String,
        legacyDetail: String,
        category: String,
        title: String,
        anchor: String,
        rawCode: String?,
        sanitizedMessage: String
    ) {
        self.code = code
        self.legacyDetail = legacyDetail
        self.category = category
        self.title = title
        self.anchor = anchor
        self.rawCode = rawCode
        self.sanitizedMessage = sanitizedMessage
    }

    public var troubleshootingURL: URL {
        var components = URLComponents(string: "https://beamipa.app/troubleshooting")!
        components.queryItems = [URLQueryItem(name: "code", value: code)]
        components.fragment = anchor
        return components.url ?? URL(string: "https://beamipa.app/troubleshooting")!
    }
}

public enum BeamIPAErrorCatalog {
    public static func scrub(_ raw: String, maxLength: Int = 420) -> String {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return "" }
        text = text.replacingOccurrences(of: "\\s+", with: " ", options: .regularExpression)

        let rules: [(String, String)] = [
            ("[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}", "[redacted-email]"),
            ("\\b(Bearer|Token)\\s+[A-Za-z0-9._~+/=-]{12,}", "$1 [redacted-token]"),
            ("\\b(ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{12,}\\b", "[redacted-gh-token]"),
            ("\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9._-]{10,}\\.[A-Za-z0-9._-]{8,}\\b", "[redacted-jwt]"),
            ("/Users/[^/\\s\"'`]+", "/Users/[user]"),
            ("[A-Za-z]:\\\\Users\\\\[^\\\\\\s\"'`]+", "C:\\\\Users\\\\[user]"),
            ("\\b[0-9a-fA-F]{40}\\b", "[udid]"),
            ("\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{16}\\b", "[udid]"),
            ("([?&](?:token|secret|password|passphrase|key|code|session)=)[^&\\s]+", "$1[redacted]"),
        ]
        for (pattern, template) in rules {
            if let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) {
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: template)
            }
        }
        if text.count > maxLength {
            let idx = text.index(text.startIndex, offsetBy: maxLength - 3)
            text = String(text[..<idx]) + "..."
        }
        return text
    }

    public static func extractRawCode(_ raw: String) -> String? {
        let patterns: [(String, Bool)] = [
            ("\\b(0x[0-9a-fA-F]{6,8})\\b", true),
            ("(?:\\bec\\s*=|\\berror\\s+code\\s*:?|\\bcode\\s*:?|\\()\\s*(-?\\d{3,6})\\b", false),
            ("(?:^|\\s|\\()(-(29003|36607|45070|20101|20209|22411|22421|21000))\\b", false),
            ("\\b(7300|7460|27015)\\b", false),
            ("\\b(?:http|status)\\s*(\\d{3})\\b", false),
            ("\\bexit(?:ed)?\\s*(?:with\\s*)?(?:code|status)?\\s*(\\d{1,3})\\b", false),
        ]
        for (index, (pattern, lowercase)) in patterns.enumerated() {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
                continue
            }
            let range = NSRange(raw.startIndex..<raw.endIndex, in: raw)
            if let match = regex.firstMatch(in: raw, options: [], range: range),
               match.numberOfRanges > 1,
               let capture = Range(match.range(at: 1), in: raw) {
                var val = String(raw[capture])
                if lowercase { val = val.lowercased() }
                if index == 4 { val = "http_\(val)" }
                if index == 5 { val = "exit_\(val)" }
                return val
            }
        }
        return nil
    }

    public static func classify(_ rawMessage: String, operation: String = "general") -> BeamIPAErrorDescriptor {
        let sanitized = scrub(rawMessage)
        let rawCode = extractRawCode(rawMessage)
        let s = rawMessage.lowercased()
        let op = operation.lowercased()

        func make(
            _ code: String,
            _ legacy: String,
            _ category: String,
            _ title: String,
            _ anchor: String
        ) -> BeamIPAErrorDescriptor {
            BeamIPAErrorDescriptor(
                code: code,
                legacyDetail: legacy,
                category: category,
                title: title,
                anchor: anchor,
                rawCode: rawCode,
                sanitizedMessage: sanitized.isEmpty ? title : sanitized
            )
        }

        if (s.contains("banned") && (s.contains("profile") || s.contains("provisioning") || s.contains("team") || s.contains("apple id")))
            || s.contains("7460")
        {
            return make("BEAM-SIGN-BANNED", "profile_banned", "provisioning", "Provisioning Profile Banned by Apple", "err-profile-banned")
        }
        if s.contains("0xe8008015") || s.contains("valid provisioning profile") || s.contains("valid profile") || s.contains("applicationverificationfailed") {
            return make("BEAM-SIGN-0XE8008015", "0xe8008015", "install", "0xe8008015 — Valid Provisioning Profile Not Found", "err-0xe8008015")
        }
        if s.contains("0xe8008016") || s.contains("0xe8008018") || s.contains("entitlements are not valid") {
            return make("BEAM-SIGN-0XE8008016", "profile_mismatch", "install", "0xe8008016 — Invalid Executable Entitlements", "err-0xe8008016")
        }
        if s.contains("0xe8008022") && (s.contains("encrypted") || s.contains("fairplay") || s.contains("cryptid")) {
            return make("BEAM-SIGN-0XE8008022", "encrypted_ipa", "ipa_inspect", "0xe8008022 — Encrypted IPA / FairPlay DRM", "err-0xe8008022")
        }
        if s.contains("-29003") || s.contains("midfinishprovisioning") {
            return make("BEAM-ANI-29003", "anisette", "anisette", "Anisette V4 Provisioning Error (-29003)", "err-ani-29003")
        }
        if s.contains("-36607") || s.contains("unable to sign you in to your apple") {
            return make("BEAM-ANI-36607", "anisette", "anisette", "Apple Account Sign-In Rejected (-36607)", "err-ani-36607")
        }
        if s.contains("-45070") {
            return make("BEAM-ANI-45070", "anisette", "anisette", "Provisioning Account Locked / Rate-Limited (-45070)", "err-ani-45070")
        }
        if s.contains("sign in with your apple") || s.contains("sign in with apple id") || s.contains("not signed in") || s.contains("please sign in") || s.contains("not authenticated") || s.contains("no apple id") || s.contains("session expired") {
            return make("BEAM-AUTH-NO_AUTH", "no_auth", "apple_signin", "No Active Apple ID Session or .p12 Certificate", "err-no-auth")
        }
        if s.contains("anisette") || s.contains("grandslam") || s.contains("gsa ") || s.contains("adi.") || s.contains("-22411") || s.contains("-80043") || s.contains("-80045") || s.contains("-80046") || s.contains("6969") || op == "anisette" {
            return make("BEAM-ANI-GENERAL", "anisette", "anisette", "Anisette / GSA Provisioning Header Failure", "err-anisette")
        }
        if s.contains("-22406") || s.contains("-20101") || s.contains("-20209") || s.contains("incorrect") || s.contains("wrong password") || s.contains("invalid password") || s.contains("app-specific") || s.contains("credentials") {
            return make("BEAM-AUTH-BAD_CREDS", "bad_credentials", "apple_signin", "Incorrect Apple ID Password or App-Specific Password Used", "err-bad-creds")
        }
        if s.contains("2fa") || s.contains("two-factor") || s.contains("verification code") || s.contains("security code") || s.contains("trusted device") || s.contains("code did not match") {
            return make("BEAM-AUTH-2FA_FAILED", "twofa_cancelled", "apple_signin", "Two-Factor Authentication Failed or Canceled", "err-2fa")
        }
        if s.contains("no developer team") || s.contains("no apple developer team") || s.contains("no development team") || s.contains("developer agreement") {
            return make("BEAM-AUTH-NO_TEAM", "no_dev_team", "apple_signin", "No Apple Development Team Returned", "err-no-team")
        }
        if s.contains("maximum number of apps") || s.contains("maximum number of installed") || s.contains("3 active sideloaded") || s.contains("3-app") || s.contains("3 app limit") {
            return make("BEAM-LIMIT-3APP", "3_app_limit", "install", "Free Apple ID 3-App Sideload Limit Reached", "err-3-app-limit")
        }
        if s.contains("7300") || s.contains("10 app") || s.contains("maximum number of registered") {
            return make("BEAM-LIMIT-10APPID", "10_app_id_limit", "provisioning", "Free Apple ID 10 App ID Weekly Limit (7300)", "err-10-app-id")
        }
        if s.contains("mismatch") || s.contains("doesn't match") || s.contains("does not match") || s.contains("doesn't include signing certificate") || s.contains("failed to download provisioning profile") || s.contains("provisioning profile") {
            return make("BEAM-SIGN-MISMATCH", "profile_mismatch", "sign", "Provisioning Profile / Certificate / Bundle ID Mismatch", "err-profile-mismatch")
        }
        if s.contains("code 65") || s.contains("code=65") || s.contains("xcode did not produce") || s.contains("no account for team") || (s.contains("xcode") && (s.contains("profile") || s.contains("provisioning"))) {
            return make("BEAM-SIGN-XCODE65", "xcode_profile_failed", "sign", "Xcode / Developer Portal Profile Creation Failed (Exit 65)", "err-xcode-65")
        }
        if s.contains("keychain") || s.contains("errsec") || s.contains("-34018") || s.contains("-25308") || s.contains("-25293") || s.contains("passphrase") || s.contains(".p12") {
            return make("BEAM-SIGN-KEYCHAIN", "keychain_error", "sign", "Keychain / .p12 Import or Codesign Error", "err-keychain")
        }
        if s.contains("zsign") || s.contains("mach-o") || s.contains("signature blob") || s.contains("embedded.mobileprovision") {
            return make("BEAM-SIGN-ZSIGN", "zsign_error", "sign", "IPA Mach-O Binary Signing Failed", "err-zsign")
        }
        if s.contains("developer mode") {
            return make("BEAM-DEV-MODE", "developer_mode", "install", "Developer Mode Disabled on iOS Device", "err-dev-mode")
        }
        if s.contains("untrusted") {
            return make("BEAM-DEV-UNTRUSTED", "untrusted_dev", "install", "Untrusted Developer Certificate on Device", "err-untrusted-dev")
        }
        if s.contains("pin") || s.contains("pairing") || s.contains("lockdown") || s.contains("bonjour") || s.contains("no device") || s.contains("27015") || op == "pairing" || op == "device_scan" {
            return make("BEAM-DEV-PAIR_PIN", "pairing_pin", "pairing", "Device Detection / Apple TV PIN Pairing Failed", "err-pairing-pin")
        }
        if op == "github_build" || (s.contains("xcodebuild") && s.contains("build")) {
            return make("BEAM-GH-BUILD", "github_build", "github_build", "GitHub Source Build Failed", "err-github-build")
        }
        if op == "github_import" || (s.contains("no .ipa") && s.contains("github")) {
            return make("BEAM-GH-IMPORT", "github_import", "github_import", "GitHub Repository / Release .ipa Fetch Failed", "err-github-import")
        }
        if op == "updater" || s.contains("updater") || s.contains("checksum") {
            return make("BEAM-UPDATER", "updater", "updater", "In-App Updater Check or Download Failed", "err-updater")
        }
        if op == "customizer" {
            return make("BEAM-CUSTOMIZE", "customizer", "customizer", "IPA Customizer / Extension Stripping Failed", "err-customizer")
        }
        if op == "web_queue" || op == "sync" || op == "stack" {
            return make("BEAM-QUEUE-SYNC", "queue_sync", "web_queue", "Web Queue / App Stack / Device Sync Failed", "err-queue-sync")
        }
        if s.contains("network") || s.contains("timed out") || s.contains("timeout") || s.contains("offline") || s.contains("ssl") || s.contains("could not connect") || s.contains("connection was lost") || s.contains("internet connection") || s.contains("hostname could not be found") || s.contains("http 429") || s.contains("rate limit") {
            return make("BEAM-NET", "network", "network", "Network / TLS / Timeout Error", "err-network")
        }
        return make("BEAM-UNEXPECTED", "other", "general", "Unexpected Application Error", "err-unexpected")
    }
}
