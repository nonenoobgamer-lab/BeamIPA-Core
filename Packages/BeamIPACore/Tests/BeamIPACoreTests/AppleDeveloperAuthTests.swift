import XCTest
@testable import BeamIPACore

final class AppleDeveloperAuthTests: XCTestCase {
    func testShouldRotateAnisetteServerIncludes22411AndActionError() {
        XCTAssertTrue(
            AppleDeveloperAuthClient.shouldRotateAnisetteServer(
                for: "This action cannot be completed at this time (-22411)"
            )
        )
        XCTAssertTrue(
            AppleDeveloperAuthClient.shouldRotateAnisetteServer(
                for: "This Action Cannot Be Completed At This Time."
            )
        )
        XCTAssertTrue(AppleDeveloperAuthClient.shouldRotateAnisetteServer(for: "Apple GrandSlam returned HTTP 503."))
        XCTAssertTrue(AppleDeveloperAuthClient.shouldRotateAnisetteServer(for: "Anisette rejected (-36607)"))
        XCTAssertTrue(AppleDeveloperAuthClient.shouldRotateAnisetteServer(for: "Anisette invalid (-22421)"))
        XCTAssertFalse(AppleDeveloperAuthClient.shouldRotateAnisetteServer(for: "Incorrect Apple ID or password (-22406)."))
    }

    func testNormalizedLocalUserIDSynthesizesNonEmptyDigestWhenMissing() {
        let missingLU = AnisetteHeaders(
            machineID: "MACHINE123",
            oneTimePassword: "OTP123",
            routingInfo: "17106176",
            deviceUniqueIdentifier: "DEVICE-UUID-1234",
            localUserID: "   "
        )
        let normalized = AppleDeveloperAuthClient.normalizedLocalUserID(missingLU)
        XCTAssertEqual(normalized.count, 64)
        XCTAssertEqual(normalized, AppleDeveloperAuthClient.normalizedLocalUserID(missingLU))

        let presentLU = AnisetteHeaders(
            machineID: "MACHINE123",
            oneTimePassword: "OTP123",
            routingInfo: "17106176",
            deviceUniqueIdentifier: "DEVICE-UUID-1234",
            localUserID: "EXISTINGLUHEX"
        )
        XCTAssertEqual(AppleDeveloperAuthClient.normalizedLocalUserID(presentLU), "EXISTINGLUHEX")
    }

    func testLooksLikeAppSpecificPasswordMatchesOnlyAppleFormat() {
        XCTAssertTrue(AppleDeveloperAuthClient.looksLikeAppSpecificPassword("abcd-efgh-ijkl-mnop"))
        XCTAssertTrue(AppleDeveloperAuthClient.looksLikeAppSpecificPassword(" wxyz-abcd-efgh-ijkl "))
        XCTAssertFalse(AppleDeveloperAuthClient.looksLikeAppSpecificPassword("MyMainPassword!123"))
        XCTAssertFalse(AppleDeveloperAuthClient.looksLikeAppSpecificPassword("ABCD-EFGH-IJKL-MNOP"))
    }
}
