import Foundation
import Testing
@testable import BeamIPACore

struct BeamIPAErrorCatalogTests {
    @Test func scrubsEmailsTokensPathsAndUDIDs() {
        let dirty = "Failed for jane.doe@icloud.com at /Users/jane/Library/BeamIPA on device 0123456789abcdef0123456789abcdef01234567 with Bearer secret_token_1234567890"
        let clean = BeamIPAErrorCatalog.scrub(dirty)
        #expect(!clean.contains("jane.doe@icloud.com"))
        #expect(!clean.contains("/Users/jane"))
        #expect(!clean.contains("0123456789abcdef0123456789abcdef01234567"))
        #expect(!clean.contains("secret_token_1234567890"))
        #expect(clean.contains("[redacted-email]"))
        #expect(clean.contains("/Users/[user]"))
        #expect(clean.contains("[udid]"))
        #expect(clean.contains("[redacted-token]"))
    }

    @Test func classifiesAndExtractsRawCodes() {
        let d1 = BeamIPAErrorCatalog.classify("midFinishProvisioning failed (ec=-29003)", operation: "anisette")
        #expect(d1.code == "BEAM-ANI-29003")
        #expect(d1.rawCode == "-29003")
        #expect(d1.troubleshootingURL.absoluteString == "https://beamipa.app/troubleshooting?code=BEAM-ANI-29003#err-ani-29003")

        let d2 = BeamIPAErrorCatalog.classify("Install failed: 0xe8008015 valid provisioning profile missing", operation: "install")
        #expect(d2.code == "BEAM-SIGN-0XE8008015")
        #expect(d2.rawCode == "0xe8008015")

        let d3 = BeamIPAErrorCatalog.classify("The provisioning profile is banned for this team.", operation: "sign")
        #expect(d3.code == "BEAM-SIGN-BANNED")
        #expect(d3.legacyDetail == "profile_banned")

        let d4 = BeamIPAErrorCatalog.classify("Sign in with your Apple ID (built-in Anisette v4) first.", operation: "sign")
        #expect(d4.code == "BEAM-AUTH-NO_AUTH")
        #expect(d4.legacyDetail == "no_auth")

        let d5 = BeamIPAErrorCatalog.classify("Provisioning profile not found", operation: "sign")
        #expect(d5.code == "BEAM-SIGN-MISMATCH")
        #expect(d5.legacyDetail == "profile_mismatch")
    }
}
