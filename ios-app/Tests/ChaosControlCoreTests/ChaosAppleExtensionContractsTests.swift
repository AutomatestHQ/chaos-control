// SPDX-License-Identifier: Apache-2.0
// Unsigned SwiftPM/XCTest contract verification for CaliberControlKit,
// ChaosBroadcastUploadExt, and ChaosLiveActivityExt (#293).

import ChaosControlCore
import XCTest

final class ChaosAppleExtensionContractsTests: XCTestCase {
    func testCaliberControlKitReducedMotionAndPhysicsParity() {
        XCTAssertEqual(CaliberMotionLaw.confirmPulse.durationSeconds(reduceMotion: true), 0.0)
        XCTAssertEqual(CaliberMotionLaw.opticalIconSwap.durationSeconds(reduceMotion: true), 0.0)
        XCTAssertEqual(CaliberMotionLaw.confirmPulse.durationSeconds(highFrequency: true), 0.0)
        XCTAssertGreaterThan(CaliberMotionLaw.confirmPulse.durationSeconds(reduceMotion: false), 0.0)
        XCTAssertGreaterThan(CaliberMotionLaw.opticalIconSwap.durationSeconds(reduceMotion: false), 0.0)

        let rb = CaliberMotionPhysics.rubberBandBoundary(displacement: 100.0, dimension: 400.0)
        let expected = (0.55 * 100.0 * 400.0) / (100.0 + 0.55 * 400.0)
        XCTAssertEqual(rb, expected, accuracy: 1e-9)
        XCTAssertEqual(
            CaliberMotionPhysics.rubberBandBoundary(displacement: -100.0, dimension: 400.0),
            -expected,
            accuracy: 1e-9
        )
        XCTAssertTrue(CaliberMotionPhysics.validateFittsTarget(points: 48.0))
        XCTAssertFalse(CaliberMotionPhysics.validateFittsTarget(points: 44.0))
        XCTAssertTrue(CaliberMotionPhysics.validateDohertyBudget(ackMs: 100, settleMs: 380))
        XCTAssertFalse(CaliberMotionPhysics.validateDohertyBudget(ackMs: 101, settleMs: 380))
    }

    func testChaosBroadcastUploadExtJetsamNv12AndIpcRingContract() throws {
        XCTAssertEqual(ChaosBroadcastUploadExtContract.extensionTargetName, "ChaosBroadcastUploadExt")
        XCTAssertEqual(ChaosBroadcastUploadExtContract.hardJetsamBytes, 50 * 1024 * 1024)
        XCTAssertEqual(ChaosBroadcastUploadExtContract.safeWorkingCeilingBytes, 32 * 1024 * 1024)

        let ios26Plan = try ChaosBroadcastUploadExtContract.planBroadcast(
            iosMajorVersion: 26,
            pixelFormat: .nv12,
            targetWidth: 1280,
            targetHeight: 720,
            poolDepth: 3,
            subscribersCount: 0
        )
        XCTAssertEqual(ios26Plan.captureAPI, .replayKitSampleHandler)
        XCTAssertEqual(ios26Plan.pixelFormat, .nv12)
        XCTAssertLessThanOrEqual(
            ios26Plan.estimatedWorkingBytes,
            ChaosBroadcastUploadExtContract.safeWorkingCeilingBytes
        )
        XCTAssertEqual(ios26Plan.idleFpsWhenUnsubscribed, 0)
        XCTAssertTrue(ios26Plan.zeroBFrames)

        let ios27Plan = try ChaosBroadcastUploadExtContract.planBroadcast(
            iosMajorVersion: 27,
            pixelFormat: .nv12,
            targetWidth: 1920,
            targetHeight: 1080,
            poolDepth: 3,
            subscribersCount: 1
        )
        XCTAssertEqual(ios27Plan.captureAPI, .screenCaptureKitStream)
        XCTAssertEqual(ios27Plan.idleFpsWhenUnsubscribed, 30)

        XCTAssertThrowsError(
            try ChaosBroadcastUploadExtContract.planBroadcast(
                iosMajorVersion: 26,
                pixelFormat: .bgra
            )
        ) { err in
            XCTAssertEqual(err as? ChaosExtensionContractError, .forbiddenPixelFormat("BGRA"))
        }

        XCTAssertThrowsError(
            try ChaosBroadcastUploadExtContract.planBroadcast(
                iosMajorVersion: 26,
                pixelFormat: .nv12,
                targetWidth: 3840,
                targetHeight: 2160,
                poolDepth: 4
            )
        )

        let hdr = try ChaosAppGroupRingFrameHeader(
            sequence: 42,
            generationEpoch: 7,
            width: 1280,
            height: 720,
            payloadBytes: 1_382_400
        )
        let encoded = hdr.encodeBytes()
        XCTAssertEqual(encoded.count, ChaosAppGroupRingFrameHeader.serializedByteCount)
        let decoded = try ChaosAppGroupRingFrameHeader.decodeBytes(encoded)
        XCTAssertEqual(decoded, hdr)

        var badBytes = encoded
        badBytes[0] = 0x00
        XCTAssertThrowsError(try ChaosAppGroupRingFrameHeader.decodeBytes(badBytes))
    }

    func testChaosLiveActivityExtPayloadCeilingAndStopGuideKillswitch() throws {
        XCTAssertEqual(ChaosLiveActivityExtContract.extensionTargetName, "ChaosLiveActivityExt")
        XCTAssertEqual(ChaosLiveActivityExtContract.maxPayloadBytes, 4_096)
        XCTAssertEqual(ChaosLiveActivityExtContract.maxBannerHeightPt, 160)

        let attrs = ChaosLiveActivityStaticAttributes(
            campaignId: "camp-ios-293",
            targetNickname: "workstation"
        )
        let state = ChaosLiveActivityDynamicState(
            stepLabel: "Syncing background VirtualDisplay",
            generationEpoch: 3,
            streamingActive: true
        )
        let sizeBytes = try ChaosLiveActivityExtContract.validateGuidePayload(
            staticAttrs: attrs,
            dynamicState: state,
            bannerHeightPt: 120
        )
        XCTAssertGreaterThan(sizeBytes, 0)
        XCTAssertLessThanOrEqual(sizeBytes, ChaosLiveActivityExtContract.maxPayloadBytes)

        XCTAssertThrowsError(
            try ChaosLiveActivityExtContract.validateGuidePayload(
                staticAttrs: attrs,
                dynamicState: state,
                bannerHeightPt: 161
            )
        ) { err in
            XCTAssertEqual(err as? ChaosExtensionContractError, .invalidBannerHeight(161))
        }

        let oversizedState = ChaosLiveActivityDynamicState(
            stepLabel: String(repeating: "x", count: 4_200),
            generationEpoch: 3,
            streamingActive: true
        )
        XCTAssertThrowsError(
            try ChaosLiveActivityExtContract.validateGuidePayload(
                staticAttrs: attrs,
                dynamicState: oversizedState,
                bannerHeightPt: 120
            )
        )

        let rfc1918State = ChaosLiveActivityDynamicState(
            stepLabel: "Connect to 192.168." + "1.50",
            generationEpoch: 3,
            streamingActive: true
        )
        XCTAssertThrowsError(
            try ChaosLiveActivityExtContract.validateGuidePayload(
                staticAttrs: attrs,
                dynamicState: rfc1918State,
                bannerHeightPt: 120
            )
        ) { err in
            XCTAssertEqual(err as? ChaosExtensionContractError, .rfc1918PlaceholderForbidden)
        }

        for privateLeak in ["10.0." + "0.5", "172.16." + "1.2", "fe80:" + ":1"] {
            let leakState = ChaosLiveActivityDynamicState(
                stepLabel: "Host \(privateLeak)",
                generationEpoch: 3,
                streamingActive: true
            )
            XCTAssertThrowsError(
                try ChaosLiveActivityExtContract.validateGuidePayload(
                    staticAttrs: attrs,
                    dynamicState: leakState,
                    bannerHeightPt: 120
                )
            ) { err in
                XCTAssertEqual(err as? ChaosExtensionContractError, .rfc1918PlaceholderForbidden)
            }
        }

        XCTAssertThrowsError(
            try ChaosLiveActivityExtContract.triggerStopGuideKillswitch(currentEpoch: Int.max)
        )

        XCTAssertThrowsError(
            try ChaosBroadcastUploadExtContract.planBroadcast(
                iosMajorVersion: 27,
                pixelFormat: .nv12,
                targetWidth: Int.max - 1,
                targetHeight: Int.max - 1,
                poolDepth: 4
            )
        )

        let receipt = try ChaosLiveActivityExtContract.triggerStopGuideKillswitch(currentEpoch: 3)
        XCTAssertEqual(receipt.newGenerationEpoch, 4)
        XCTAssertEqual(receipt.haltReason, "USER_STOPPED_GUIDE")
        XCTAssertEqual(receipt.epochErrorCode, "USER_TAKEOVER_EPOCH_REVOKED")
        XCTAssertEqual(receipt.dismissalPolicy, "immediate")
    }
}
