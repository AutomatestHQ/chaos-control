// SPDX-License-Identifier: Apache-2.0
// Chaos Control iOS 17+ Companion Bridge & Zero-Trust Single-Approval-Law (ADR-003/007) Contract.
// Compiles cleanly under `xcrun --sdk iphonesimulator swiftc -typecheck -target arm64-apple-ios17.0-simulator`.

import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif

public enum ChaosSingleApprovalLaw {
    public static let appDisplayName: String = "Chaos Control"
    public static let maxApprovals: Int = 1
    public static let maxDiscoveryGateApprovals: Int = 1
    public static let maxExecutionGateApprovals: Int = 1
    public static let totalCampaignApprovalsMax: Int = 2
    public static let midRunApprovalsAllowed: Int = 0
    public static let postRunApprovalsAllowed: Int = 0
    public static let midRunApprovalPolicy: String = "FORBIDDEN"
    public static let postRunApprovalPolicy: String = "FORBIDDEN"

    /// Mirrors Python/Java Phase-0 read-only allowlist (zero mutating opcodes).
    public static let phase0ReadonlyOps: Set<String> = [
        "ping",
        "tree",
        "ui.tree",
        "screenshot",
        "ui.screenshot",
        "device.capabilities",
        "device.guide",
        "session.open",
        "session.close",
        "stop_bg",
    ]
}

public enum ChaosCompanionBridgeError: Error, Equatable, Sendable {
    case approvalBudgetExceeded
    case midRunApprovalForbidden
    case postRunApprovalForbidden
    case phase0MutationForbidden(String)
    case leaseExpired
    case invalidLeaseDigest
    case emptyCampaignId
}

public struct ChaosCampaignLeaseSummary: Equatable, Sendable {
    public let campaignId: String
    public let stepsSha256: String
    public let maxApprovalBudget: Int
    public let approvalsConsumed: Int
    public let midRunApprovalPolicy: String
    public let postRunApprovalPolicy: String
    public let expiresAtMs: Int64

    public init(
        campaignId: String,
        stepsSha256: String,
        maxApprovalBudget: Int = ChaosSingleApprovalLaw.maxApprovals,
        approvalsConsumed: Int = 0,
        midRunApprovalPolicy: String = ChaosSingleApprovalLaw.midRunApprovalPolicy,
        postRunApprovalPolicy: String = ChaosSingleApprovalLaw.postRunApprovalPolicy,
        expiresAtMs: Int64
    ) {
        self.campaignId = campaignId
        self.stepsSha256 = stepsSha256
        self.maxApprovalBudget = maxApprovalBudget
        self.approvalsConsumed = approvalsConsumed
        self.midRunApprovalPolicy = midRunApprovalPolicy
        self.postRunApprovalPolicy = postRunApprovalPolicy
        self.expiresAtMs = expiresAtMs
    }

    public func validate(nowMs: Int64) throws {
        let trimmedId = campaignId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedId.isEmpty else {
            throw ChaosCompanionBridgeError.emptyCampaignId
        }
        guard maxApprovalBudget == ChaosSingleApprovalLaw.maxApprovals,
              approvalsConsumed >= 0,
              approvalsConsumed <= ChaosSingleApprovalLaw.maxApprovals else {
            throw ChaosCompanionBridgeError.approvalBudgetExceeded
        }
        guard midRunApprovalPolicy == ChaosSingleApprovalLaw.midRunApprovalPolicy else {
            throw ChaosCompanionBridgeError.midRunApprovalForbidden
        }
        guard postRunApprovalPolicy == ChaosSingleApprovalLaw.postRunApprovalPolicy else {
            throw ChaosCompanionBridgeError.postRunApprovalForbidden
        }
        guard expiresAtMs > nowMs else {
            throw ChaosCompanionBridgeError.leaseExpired
        }
        let cleanHex = stepsSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard cleanHex.count == 64,
              cleanHex.unicodeScalars.allSatisfy({
                  ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102)
              }) else {
            throw ChaosCompanionBridgeError.invalidLeaseDigest
        }
    }
}

public enum ChaosCompanionBridgeGuard {
    public static func validatePhase0Commands(_ cmds: [String]) throws {
        for raw in cmds {
            let norm = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !ChaosSingleApprovalLaw.phase0ReadonlyOps.contains(norm) {
                throw ChaosCompanionBridgeError.phase0MutationForbidden(norm)
            }
        }
    }
}

#if canImport(SwiftUI)
@available(iOS 17.0, *)
public struct ChaosCompanionApprovalCard: View {
    public let lease: ChaosCampaignLeaseSummary
    public let transportBanner: String
    public let dark: Bool
    public let onApproveOnce: () -> Void

    public init(
        lease: ChaosCampaignLeaseSummary,
        transportBanner: String,
        dark: Bool = true,
        onApproveOnce: @escaping () -> Void
    ) {
        self.lease = lease
        self.transportBanner = transportBanner
        self.dark = dark
        self.onApproveOnce = onApproveOnce
    }

    public var body: some View {
        let tokens = CaliberTokens.resolve(dark: dark)
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(ChaosSingleApprovalLaw.appDisplayName)
                    .font(.headline.weight(.semibold))
                    .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                Spacer()
                Text(transportBanner)
                    .font(.caption.monospaced())
                    .foregroundStyle(Color(caliberHex: tokens.pillOkFgHex))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(Color(caliberHex: tokens.pillOkBgHex))
                    .clipShape(Capsule())
            }
            Text("Single upfront approval (\(ChaosSingleApprovalLaw.maxApprovals) max, zero mid-run prompts)")
                .font(.subheadline)
                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            let canApproveOnce = lease.maxApprovalBudget == ChaosSingleApprovalLaw.maxApprovals
                && lease.approvalsConsumed == 0
                && lease.midRunApprovalPolicy == ChaosSingleApprovalLaw.midRunApprovalPolicy
                && lease.postRunApprovalPolicy == ChaosSingleApprovalLaw.postRunApprovalPolicy
            Button(action: onApproveOnce) {
                Text("Approve Campaign Once")
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity, minHeight: CaliberControlMeta.iosFittsMinPt)
                    .foregroundStyle(Color(caliberHex: tokens.onPrimaryCtaHex))
                    .background(Color(caliberHex: tokens.primaryCtaHex))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .opacity(canApproveOnce ? 1.0 : 0.52)
            }
            .disabled(!canApproveOnce)
            .buttonStyle(.plain)
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .stroke(Color(caliberHex: tokens.borderHex), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}
#endif
