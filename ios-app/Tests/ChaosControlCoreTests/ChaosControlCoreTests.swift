// SPDX-License-Identifier: Apache-2.0
// Unit tests for ChaosControlCore (Caliber v2.1 tokens, MAX_APPROVALS = 1, CCB1 transport, terminal handoff).

import ChaosControlCore
import XCTest

final class ChaosControlCoreTests: XCTestCase {
    func testCaliberV21TokensAndZeroForbiddenLegacyBlue() {
        XCTAssertEqual(CaliberControlMeta.appDisplayName, "Chaos Control")
        XCTAssertEqual(CaliberControlMeta.caliberVersion, "2.1")
        XCTAssertEqual(CaliberControlMeta.iosFittsMinPt, 48.0)
        XCTAssertEqual(CaliberControlMeta.maxPrimaryCTAs, 1)
        XCTAssertFalse(CaliberControlMeta.productionTunerEnabled)

        let dark = CaliberTokens.dark
        XCTAssertEqual(dark.bgL0PageHex, 0x0F172A)
        XCTAssertEqual(dark.bgL1CardHex, 0x162033)
        XCTAssertEqual(dark.borderHex, 0x64748B)
        XCTAssertEqual(dark.textPrimaryHex, 0xFFFFFF)
        XCTAssertEqual(dark.primaryCtaHex, 0xE11D48)

        let light = CaliberTokens.light
        XCTAssertEqual(light.primaryCtaHex, 0xC4162A)

        // Verify 0% legacy blue accent across all 12x8 component specs in dark and light modes.
        let forbiddenLegacyBlue: UInt32 = (0x0055 << 8) | 0x96
        for isDark in [false, true] {
            let specs = CaliberControlKit.allSpecs(dark: isDark)
            XCTAssertEqual(specs.count, 12 * 8)
            for spec in specs {
                XCTAssertNotEqual(spec.bgHex, forbiddenLegacyBlue)
                XCTAssertNotEqual(spec.fgHex, forbiddenLegacyBlue)
                XCTAssertNotEqual(spec.borderHex, forbiddenLegacyBlue)
                XCTAssertNotEqual(spec.focusRingHex, forbiddenLegacyBlue)
                XCTAssertGreaterThanOrEqual(spec.minTouchTargetPt, 48.0)
                XCTAssertEqual(spec.maxPrimaryCTAs, 1)
            }
        }
    }

    func testSingleApprovalLawAndPhysicalTouchGate() throws {
        XCTAssertEqual(ChaosSingleApprovalLaw.maxApprovals, 1)
        XCTAssertEqual(ChaosSingleApprovalLaw.midRunApprovalsAllowed, 0)
        XCTAssertEqual(ChaosSingleApprovalLaw.postRunApprovalsAllowed, 0)

        try ChaosPhysicalTouchApprovalGate.verify(touchKind: .direct, obscured: false, approvalsConsumed: 0)

        XCTAssertThrowsError(
            try ChaosPhysicalTouchApprovalGate.verify(touchKind: .direct, obscured: true, approvalsConsumed: 0)
        ) { error in
            XCTAssertEqual(error as? ChaosCompanionBridgeError, .physicalTouchRequired)
        }
        XCTAssertThrowsError(
            try ChaosPhysicalTouchApprovalGate.verify(touchKind: .synthetic, obscured: false, approvalsConsumed: 0)
        ) { error in
            XCTAssertEqual(error as? ChaosCompanionBridgeError, .physicalTouchRequired)
        }
        XCTAssertThrowsError(
            try ChaosPhysicalTouchApprovalGate.verify(touchKind: .direct, obscured: false, approvalsConsumed: 1)
        ) { error in
            XCTAssertEqual(error as? ChaosCompanionBridgeError, .approvalBudgetExceeded)
        }
    }

    func testLeaseValidationAndTier1WebBatchGuard() throws {
        let validDigest = String(repeating: "a", count: 64)
        let lease = ChaosCampaignLeaseSummary(
            campaignId: "camp-001",
            stepsSha256: validDigest,
            expiresAtMs: 2_000_000
        )
        XCTAssertTrue(lease.canApproveOnce)
        try lease.validate(nowMs: 1_000_000)

        XCTAssertThrowsError(try lease.validate(nowMs: 2_000_000)) { error in
            XCTAssertEqual(error as? ChaosCompanionBridgeError, .leaseExpired)
        }

        try ChaosCompanionBridgeGuard.validatePhase0Commands(["ping", "ui.tree", "stop_bg"])
        XCTAssertThrowsError(try ChaosCompanionBridgeGuard.validatePhase0Commands(["ui.tap"]))

        try ChaosCompanionBridgeGuard.validateTier1WebBatch(["start_bg", "deeplink", "ui.tree", "stop_bg"])
        XCTAssertThrowsError(try ChaosCompanionBridgeGuard.validateTier1WebBatch(["start_bg", "ui.tree"])) { error in
            XCTAssertEqual(error as? ChaosCompanionBridgeError, .missingStopBgTeardown)
        }
    }

    func testCcb1TransportValidationRedactionAndTerminalContract() throws {
        let validPin = String(repeating: "b", count: 64)
        let secureCandidate = ChaosTransportCandidate(
            kind: .relay,
            wsURL: "wss://relay.example.com/ws",
            httpURL: "https://relay.example.com",
            spkiPinSHA256: validPin
        )
        XCTAssertTrue(secureCandidate.isSecureOrLoopback)

        let insecureCandidate = ChaosTransportCandidate(
            kind: .relay,
            wsURL: "ws://remote.example.com/ws"
        )
        XCTAssertFalse(insecureCandidate.isSecureOrLoopback)

        let beacon = ChaosCcb1BeaconDescriptor(
            timestampMs: 1_760_000_000_000,
            ttlMs: 300_000,
            deviceNickname: "workstation",
            transports: [secureCandidate]
        )
        let failover = ChaosMultiTransportFailover()
        XCTAssertTrue(failover.applyBeacon(beacon, nowMs: 1_760_000_010_000))
        XCTAssertEqual(failover.currentBanner(), "Ready · Relay")

        let scrubbed = ChaosMultiTransportFailover.scrubTransportDetail(
            "failed wss://secret.example.com/ws?token=abc bearer tok123 user@example.com [fe80::1]:9443 2001:db8::42 2001:db8:85a3::8a2e:370:7334 fd00::1 ::2 ::ffff:192.0.2.1"
        )
        for leak in ["secret.example.com", "tok123", "user@example.com", "fe80", "2001", ":42", "8a2e", "7334", "fd00", "::2", "192.0.2.1"] {
            XCTAssertFalse(scrubbed.contains(leak), "Leaked fragment \(leak) in \(scrubbed)")
        }

        let peer = ChaosDeviceRosterEntry(
            deviceId: "dev-linux-01",
            nickname: "desktop",
            platform: "linux",
            transport: .relay,
            spkiSha256: validPin,
            online: true
        )
        let contract = try ChaosLocalHostTerminalContract.build(chaostermInstalled: true, peer: peer)
        XCTAssertEqual(contract.preferredURI, "chaosterm://local")
        XCTAssertEqual(contract.maxApprovals, 1)
        XCTAssertTrue(contract.remoteConnectURI?.contains("device_id=dev-linux-01") == true)

        let injectedPeer = ChaosDeviceRosterEntry(
            deviceId: "dev-1&epoch=999",
            nickname: "desktop",
            platform: "linux",
            transport: .relay,
            spkiSha256: validPin,
            online: true
        )
        XCTAssertThrowsError(try ChaosLocalHostTerminalContract.build(chaostermInstalled: true, peer: injectedPeer)) { err in
            XCTAssertEqual(err as? ChaosCompanionBridgeError, .invalidPeerIdentifier)
        }
    }
}
