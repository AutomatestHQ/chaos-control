// SPDX-License-Identifier: Apache-2.0
// Pure-Swift state & IPC contracts for ChaosBroadcastUploadExt (ReplayKit / SCStream)
// and ChaosLiveActivityExt (ActivityKit Guide HUD) verified by unsigned SwiftPM/XCTest (#293).

import Foundation

public enum ChaosExtensionContractError: Error, Equatable, Sendable {
    case unsupportedIosVersion(Int)
    case forbiddenPixelFormat(String)
    case invalidDimensions(Int, Int)
    case invalidPoolDepth(Int)
    case negativeBudgetInput
    case jetsamCeilingExceeded(Int)
    case invalidRingFrameBounds
    case invalidBannerHeight(Int)
    case liveActivityPayloadExceeded(Int)
    case rfc1918PlaceholderForbidden
    case invalidGenerationEpoch(Int)
    case emptyRequiredField(String)
}

public enum ChaosBroadcastPixelFormat: String, Equatable, Sendable {
    case nv12 = "NV12"
    case bgra = "BGRA"
}

public enum ChaosBroadcastCaptureAPI: String, Equatable, Sendable {
    case replayKitSampleHandler = "ReplayKit.RPBroadcastSampleHandler"
    case screenCaptureKitStream = "ScreenCaptureKit.SCStream"
}

public struct ChaosBroadcastMemoryPlan: Equatable, Sendable {
    public let captureAPI: ChaosBroadcastCaptureAPI
    public let pixelFormat: ChaosBroadcastPixelFormat
    public let targetWidth: Int
    public let targetHeight: Int
    public let poolDepth: Int
    public let estimatedWorkingBytes: Int
    public let idleFpsWhenUnsubscribed: Int
    public let zeroBFrames: Bool
}

public struct ChaosAppGroupRingFrameHeader: Equatable, Sendable {
    public static let magic: UInt32 = 0x4343_4252 // "CCBR"
    public static let serializedByteCount: Int = 32

    public let sequence: UInt64
    public let generationEpoch: UInt64
    public let width: UInt32
    public let height: UInt32
    public let payloadBytes: UInt32

    public init(
        sequence: UInt64,
        generationEpoch: UInt64,
        width: UInt32,
        height: UInt32,
        payloadBytes: UInt32
    ) throws {
        guard width > 0, height > 0, width % 2 == 0, height % 2 == 0 else {
            throw ChaosExtensionContractError.invalidDimensions(Int(width), Int(height))
        }
        guard payloadBytes > 0, Int(payloadBytes) <= ChaosBroadcastUploadExtContract.appGroupRingBufferBytes else {
            throw ChaosExtensionContractError.invalidRingFrameBounds
        }
        self.sequence = sequence
        self.generationEpoch = generationEpoch
        self.width = width
        self.height = height
        self.payloadBytes = payloadBytes
    }

    public func encodeBytes() -> [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(Self.serializedByteCount)
        appendBE(Self.magic, to: &bytes)
        appendBE(sequence, to: &bytes)
        appendBE(generationEpoch, to: &bytes)
        appendBE(width, to: &bytes)
        appendBE(height, to: &bytes)
        appendBE(payloadBytes, to: &bytes)
        return bytes
    }

    public static func decodeBytes(_ bytes: [UInt8]) throws -> ChaosAppGroupRingFrameHeader {
        guard bytes.count == serializedByteCount else {
            throw ChaosExtensionContractError.invalidRingFrameBounds
        }
        let gotMagic = readBE32(bytes, offset: 0)
        guard gotMagic == magic else {
            throw ChaosExtensionContractError.invalidRingFrameBounds
        }
        let seq = readBE64(bytes, offset: 4)
        let epoch = readBE64(bytes, offset: 12)
        let width = readBE32(bytes, offset: 20)
        let height = readBE32(bytes, offset: 24)
        let payloadBytes = readBE32(bytes, offset: 28)
        return try ChaosAppGroupRingFrameHeader(
            sequence: seq,
            generationEpoch: epoch,
            width: width,
            height: height,
            payloadBytes: payloadBytes
        )
    }

    private func appendBE(_ value: UInt32, to out: inout [UInt8]) {
        out.append(UInt8((value >> 24) & 0xFF))
        out.append(UInt8((value >> 16) & 0xFF))
        out.append(UInt8((value >> 8) & 0xFF))
        out.append(UInt8(value & 0xFF))
    }

    private func appendBE(_ value: UInt64, to out: inout [UInt8]) {
        for shift in stride(from: 56, through: 0, by: -8) {
            out.append(UInt8((value >> UInt64(shift)) & 0xFF))
        }
    }

    private static func readBE32(_ bytes: [UInt8], offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    private static func readBE64(_ bytes: [UInt8], offset: Int) -> UInt64 {
        var acc: UInt64 = 0
        for i in 0..<8 {
            acc = (acc << 8) | UInt64(bytes[offset + i])
        }
        return acc
    }
}

public enum ChaosBroadcastUploadExtContract {
    public static let extensionTargetName: String = "ChaosBroadcastUploadExt"
    public static let hardJetsamBytes: Int = 50 * 1024 * 1024
    public static let safeWorkingCeilingBytes: Int = 32 * 1024 * 1024
    public static let appGroupRingBufferBytes: Int = 4 * 1024 * 1024

    public static func planBroadcast(
        iosMajorVersion: Int,
        pixelFormat: ChaosBroadcastPixelFormat = .nv12,
        targetWidth: Int = 1280,
        targetHeight: Int = 720,
        poolDepth: Int = 3,
        encoderOverheadBytes: Int = 8 * 1024 * 1024,
        subscribersCount: Int = 1
    ) throws -> ChaosBroadcastMemoryPlan {
        guard iosMajorVersion >= 17 else {
            throw ChaosExtensionContractError.unsupportedIosVersion(iosMajorVersion)
        }
        guard pixelFormat == .nv12 else {
            throw ChaosExtensionContractError.forbiddenPixelFormat(pixelFormat.rawValue)
        }
        guard targetWidth > 0, targetHeight > 0, targetWidth % 2 == 0, targetHeight % 2 == 0 else {
            throw ChaosExtensionContractError.invalidDimensions(targetWidth, targetHeight)
        }
        guard (1...4).contains(poolDepth) else {
            throw ChaosExtensionContractError.invalidPoolDepth(poolDepth)
        }
        guard encoderOverheadBytes >= 0, subscribersCount >= 0 else {
            throw ChaosExtensionContractError.negativeBudgetInput
        }

        // Hardware NV12 uses 1.5 bytes/pixel (Y plane + interleaved UV plane), overflow-safe.
        let (pixels, pOverflow) = targetWidth.multipliedReportingOverflow(by: targetHeight)
        if pOverflow {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(Int.max)
        }
        let (scaledPixels, sOverflow) = pixels.multipliedReportingOverflow(by: 3)
        if sOverflow {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(Int.max)
        }
        let frameBytes = scaledPixels / 2
        let (poolBytes, poolOverflow) = frameBytes.multipliedReportingOverflow(by: poolDepth)
        if poolOverflow {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(Int.max)
        }
        let (withRing, ringOverflow) = poolBytes.addingReportingOverflow(appGroupRingBufferBytes)
        if ringOverflow {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(Int.max)
        }
        let (totalBytes, totalOverflow) = withRing.addingReportingOverflow(encoderOverheadBytes)
        if totalOverflow {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(Int.max)
        }
        let captureAPI: ChaosBroadcastCaptureAPI =
            iosMajorVersion >= 27 ? .screenCaptureKitStream : .replayKitSampleHandler
        let ceiling = iosMajorVersion < 27 ? safeWorkingCeilingBytes : hardJetsamBytes
        if totalBytes > ceiling {
            throw ChaosExtensionContractError.jetsamCeilingExceeded(totalBytes)
        }
        return ChaosBroadcastMemoryPlan(
            captureAPI: captureAPI,
            pixelFormat: .nv12,
            targetWidth: targetWidth,
            targetHeight: targetHeight,
            poolDepth: poolDepth,
            estimatedWorkingBytes: totalBytes,
            idleFpsWhenUnsubscribed: subscribersCount <= 0 ? 0 : 30,
            zeroBFrames: true
        )
    }
}

public struct ChaosLiveActivityStaticAttributes: Codable, Equatable, Sendable {
    public let campaignId: String
    public let targetNickname: String
    public let caliberVersion: String

    public init(
        campaignId: String,
        targetNickname: String,
        caliberVersion: String = CaliberControlMeta.caliberVersion
    ) {
        self.campaignId = campaignId
        self.targetNickname = targetNickname
        self.caliberVersion = caliberVersion
    }
}

public struct ChaosLiveActivityDynamicState: Codable, Equatable, Sendable {
    public let stepLabel: String
    public let generationEpoch: Int
    public let streamingActive: Bool
    public let statusDotHex: UInt32

    public init(
        stepLabel: String,
        generationEpoch: Int,
        streamingActive: Bool,
        statusDotHex: UInt32 = CaliberTokens.dark.pillOkFgHex
    ) {
        self.stepLabel = stepLabel
        self.generationEpoch = generationEpoch
        self.streamingActive = streamingActive
        self.statusDotHex = statusDotHex
    }
}

public struct ChaosStopGuideKillswitchReceipt: Equatable, Sendable {
    public let newGenerationEpoch: Int
    public let haltReason: String
    public let epochErrorCode: String
    public let dismissalPolicy: String
}

public enum ChaosLiveActivityExtContract {
    public static let extensionTargetName: String = "ChaosLiveActivityExt"
    public static let maxPayloadBytes: Int = 4_096
    public static let maxBannerHeightPt: Int = 160

    private struct Envelope: Codable {
        let staticAttrs: ChaosLiveActivityStaticAttributes
        let dynamicState: ChaosLiveActivityDynamicState
    }

    private static func containsPrivateOrLinkLocalLiteral(_ text: String) -> Bool {
        let lower = text.lowercased()
        let ipv4Tokens = lower.split { ch in
            !(ch.isNumber || ch == ".")
        }
        for rawTok in ipv4Tokens {
            let tok = rawTok.trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let parts = tok.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 4,
                  let a = Int(parts[0]), let b = Int(parts[1]),
                  let c = Int(parts[2]), let d = Int(parts[3]),
                  (0...255).contains(a), (0...255).contains(b),
                  (0...255).contains(c), (0...255).contains(d) else {
                continue
            }
            if a == 10 || (a == 192 && b == 168) || (a == 172 && (16...31).contains(b)) || (a == 169 && b == 254) {
                return true
            }
        }
        let ipv6Tokens = lower.split { ch in
            !(ch.isHexDigit || ch == ":")
        }
        for tok in ipv6Tokens where tok.contains(":") {
            let first = tok.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            if first.count == 4, let h = UInt16(first, radix: 16) {
                // fe80::/10 link-local or fc00::/7 ULA
                if (h & 0xFFC0) == 0xFE80 || (h & 0xFE00) == 0xFC00 {
                    return true
                }
            }
        }
        return false
    }

    public static func validateGuidePayload(
        staticAttrs: ChaosLiveActivityStaticAttributes,
        dynamicState: ChaosLiveActivityDynamicState,
        bannerHeightPt: Int = 120
    ) throws -> Int {
        guard !staticAttrs.campaignId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ChaosExtensionContractError.emptyRequiredField("campaignId")
        }
        guard !staticAttrs.targetNickname.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ChaosExtensionContractError.emptyRequiredField("targetNickname")
        }
        guard !dynamicState.stepLabel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw ChaosExtensionContractError.emptyRequiredField("stepLabel")
        }
        guard bannerHeightPt > 0 && bannerHeightPt <= maxBannerHeightPt else {
            throw ChaosExtensionContractError.invalidBannerHeight(bannerHeightPt)
        }
        guard dynamicState.generationEpoch >= 0 else {
            throw ChaosExtensionContractError.invalidGenerationEpoch(dynamicState.generationEpoch)
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(Envelope(staticAttrs: staticAttrs, dynamicState: dynamicState))
        if let text = String(data: data, encoding: .utf8), containsPrivateOrLinkLocalLiteral(text) {
            throw ChaosExtensionContractError.rfc1918PlaceholderForbidden
        }
        if data.count > maxPayloadBytes {
            throw ChaosExtensionContractError.liveActivityPayloadExceeded(data.count)
        }
        return data.count
    }

    public static func triggerStopGuideKillswitch(currentEpoch: Int) throws -> ChaosStopGuideKillswitchReceipt {
        guard currentEpoch >= 0 && currentEpoch < Int.max else {
            throw ChaosExtensionContractError.invalidGenerationEpoch(currentEpoch)
        }
        return ChaosStopGuideKillswitchReceipt(
            newGenerationEpoch: currentEpoch + 1,
            haltReason: "USER_STOPPED_GUIDE",
            epochErrorCode: "USER_TAKEOVER_EPOCH_REVOKED",
            dismissalPolicy: "immediate"
        )
    }
}
