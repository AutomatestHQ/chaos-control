// SPDX-License-Identifier: Apache-2.0
// Chaos Control iOS 17+ Native SwiftUI Tier-1 Client Entrypoint (Caliber Design System v2.1).

import ChaosControlCore
import Foundation
#if canImport(SwiftUI)
import SwiftUI

@main
public struct ChaosControlApp: App {
    public init() {}

    public var body: some Scene {
        WindowGroup {
            ChaosControlRootView()
        }
    }
}

@MainActor
public struct ChaosControlRootView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme

    @State private var relayURLInput: String = ""
    @State private var spkiPinInput: String = ""
    @State private var transportBanner: String = "Unpaired"
    @State private var pairingStatusNote: String = "Enter your self-hosted Chaos Control relay wss:// endpoint and optional SPKI pin."
    @State private var roster: [ChaosDeviceRosterEntry] = []
    @State private var pendingLease: ChaosCampaignLeaseSummary?
    @State private var approvalMessage: String = "Single upfront approval law active (MAX_APPROVALS = 1, zero mid-run popups)."
    @State private var advancedExpanded: Bool = false
    @State private var showDiagnosticsSheet: Bool = false

    private var isDark: Bool {
        colorScheme != .light
    }

    private var tokens: CaliberTokens {
        CaliberTokens.resolve(dark: isDark)
    }

    private var transportDotHex: UInt32 {
        if transportBanner.hasPrefix("Connected") {
            return tokens.pillOkFgHex
        }
        if transportBanner.hasPrefix("Offline") || transportBanner.hasPrefix("Error") {
            return tokens.pillErrFgHex
        }
        return tokens.pillWarnFgHex
    }

    @State private var failover = ChaosMultiTransportFailover()

    public init() {}

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    headerCard
                    pairingCard
                    advancedSealedCard
                    rosterCard
                    approvalGateCard
                }
                .padding(16)
            }
            .background(Color(caliberHex: tokens.bgL0PageHex).ignoresSafeArea())
            .navigationTitle(CaliberControlMeta.appDisplayName)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .sheet(isPresented: $showDiagnosticsSheet) {
            diagnosticsSheetView
        }
        .dynamicTypeSize(.xSmall ... .accessibility3)
    }

    private var headerCard: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 12) {
                Text(CaliberControlMeta.appDisplayName)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                Spacer()
                HStack(spacing: 6) {
                    Circle()
                        .fill(Color(caliberHex: transportDotHex))
                        .frame(width: 6, height: 6)
                    Text(transportBanner)
                        .font(.caption.monospaced())
                        .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(Color(caliberHex: tokens.bgL2ElevatedHex))
                .clipShape(Capsule())
                .overlay(
                    Capsule().strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1)
                )
            }
            Text("Tier-1 Zero-Trust E2EE Companion · Caliber v\(CaliberControlMeta.caliberVersion)")
                .font(.footnote)
                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1))
    }

    private var pairingCard: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let actionSpec = CaliberControlKit.spec(id: .actionButton, state: .normal, dark: isDark)
        return VStack(alignment: .leading, spacing: 12) {
            Text("Relay & E2EE Pairing")
                .font(.headline.weight(.semibold))
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
            TextField("wss://your-relay.example.com/ws", text: $relayURLInput)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
                .autocorrectionDisabled(true)
                .padding(12)
                .background(Color(caliberHex: tokens.bgL2ElevatedHex))
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1)
                )
            TextField("Optional 64-hex SPKI SHA-256 pin", text: $spkiPinInput)
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .autocorrectionDisabled(true)
                .font(.footnote.monospaced())
                .padding(12)
                .background(Color(caliberHex: tokens.bgL2ElevatedHex))
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1)
                )
            Text(pairingStatusNote)
                .font(.footnote)
                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            let isPrimaryCTA = (pendingLease == nil)
            Button(action: applyManualRelayCandidate) {
                Text("Validate & Stage Relay")
                    .font(.body.weight(.semibold))
                    .frame(maxWidth: .infinity, minHeight: actionSpec.minTouchTargetPt)
                    .foregroundStyle(
                        Color(caliberHex: isPrimaryCTA ? actionSpec.fgHex : tokens.textPrimaryHex)
                    )
                    .background(
                        Color(caliberHex: isPrimaryCTA ? actionSpec.bgHex : tokens.bgL2ElevatedHex)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(
                                Color(caliberHex: isPrimaryCTA ? actionSpec.borderHex : tokens.borderHex),
                                lineWidth: 1
                            )
                    )
            }
            .buttonStyle(.plain)
            .animation(
                CaliberMotionPhysics.animation(
                    for: .confirmPulse,
                    duration: CaliberMotionLaw.confirmPulse.durationSeconds(reduceMotion: reduceMotion)
                ),
                value: transportBanner
            )
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1))
    }

    private var advancedSealedCard: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        return VStack(alignment: .leading, spacing: 10) {
            Button(action: {
                let dur = CaliberMotionLaw.opticalIconSwap.durationSeconds(reduceMotion: reduceMotion)
                if let anim = CaliberMotionPhysics.animation(for: .opticalIconSwap, duration: dur) {
                    withAnimation(anim) {
                        advancedExpanded.toggle()
                    }
                } else {
                    advancedExpanded.toggle()
                }
            }) {
                HStack {
                    Text(advancedExpanded ? "Advanced ▾" : "Advanced ▸")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                    Spacer()
                    Text("Sealed Read-Only")
                        .font(.caption)
                        .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
                }
                .frame(minHeight: CaliberControlMeta.iosFittsMinPt)
            }
            .buttonStyle(.plain)

            if advancedExpanded {
                VStack(alignment: .leading, spacing: 8) {
                    sealedFieldRow(label: "Relay Endpoint", value: relayURLInput.isEmpty ? "Unconfigured" : "Sealed (wss://)")
                    sealedFieldRow(label: "SPKI Pin", value: spkiPinInput.isEmpty ? "Optional" : "sha256:sealed")
                    sealedFieldRow(label: "Approval Law", value: "MAX_APPROVALS = \(ChaosSingleApprovalLaw.maxApprovals)")
                    sealedFieldRow(label: "Caliber Spec", value: "v\(CaliberControlMeta.caliberVersion)")
                }
            }
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1))
    }

    private func sealedFieldRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.caption)
                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 10)
        .background(Color(caliberHex: tokens.bgL2ElevatedHex))
        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var rosterCard: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Device Roster")
                    .font(.headline.weight(.semibold))
                    .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                Spacer()
                Button("Diagnostics") {
                    showDiagnosticsSheet = true
                }
                .font(.footnote.weight(.medium))
                .frame(minHeight: CaliberControlMeta.iosFittsMinPt)
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
            }
            if roster.isEmpty {
                Text("No enrolled peers yet. Pair via QR or enter your self-hosted relay endpoint above.")
                    .font(.footnote)
                    .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            } else {
                ForEach(roster) { peer in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(peer.nickname)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                            Text("\(peer.platform) · \(peer.transport.displayLabel)")
                                .font(.caption.monospaced())
                                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
                        }
                        Spacer()
                        Text(peer.online ? "Online" : "Idle")
                            .font(.caption.monospaced())
                            .foregroundStyle(
                                Color(caliberHex: peer.online ? tokens.pillOkFgHex : tokens.pillWarnFgHex)
                            )
                    }
                    .padding(12)
                    .background(Color(caliberHex: tokens.bgL2ElevatedHex))
                    .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                }
            }
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1))
    }

    private var approvalGateCard: some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let actionSpec = CaliberControlKit.spec(id: .actionButton, state: .normal, dark: isDark)
        return VStack(alignment: .leading, spacing: 12) {
            Text("Single-Upfront Approval Gate")
                .font(.headline.weight(.semibold))
                .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
            Text(approvalMessage)
                .font(.footnote)
                .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            if let lease = pendingLease {
                Button(action: { approvePendingLease(lease) }) {
                    Text("Approve Campaign Once")
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity, minHeight: actionSpec.minTouchTargetPt)
                        .foregroundStyle(Color(caliberHex: actionSpec.fgHex))
                        .background(Color(caliberHex: actionSpec.bgHex))
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .opacity(lease.canApproveOnce ? 1.0 : 0.52)
                }
                .disabled(!lease.canApproveOnce)
                .buttonStyle(.plain)
            } else {
                Text("Zero pending execution leases. Mid-run and post-run prompts remain permanently disabled.")
                    .font(.caption)
                    .foregroundStyle(Color(caliberHex: tokens.textSecondaryHex))
            }
        }
        .padding(16)
        .background(Color(caliberHex: tokens.bgL1CardHex))
        .clipShape(shape)
        .overlay(shape.strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1))
    }

    private var diagnosticsSheetView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    Text("Companion Diagnostics")
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                    Spacer()
                    Button(action: { showDiagnosticsSheet = false }) {
                        Text("✕")
                            .font(.body.weight(.semibold))
                            .frame(
                                minWidth: CaliberControlMeta.iosFittsMinPt,
                                minHeight: CaliberControlMeta.iosFittsMinPt
                            )
                            .foregroundStyle(Color(caliberHex: tokens.textPrimaryHex))
                            .background(Color(caliberHex: tokens.bgL2ElevatedHex))
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 10, style: .continuous)
                                    .strokeBorder(Color(caliberHex: tokens.borderHex), lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Close")
                }
                sealedFieldRow(label: "Transport Status", value: transportBanner)
                sealedFieldRow(label: "Caliber Version", value: CaliberControlMeta.caliberVersion)
                sealedFieldRow(label: "Mid-Run Approvals", value: "\(ChaosSingleApprovalLaw.midRunApprovalsAllowed)")
            }
            .padding(16)
        }
        .background(Color(caliberHex: tokens.bgL0PageHex).ignoresSafeArea())
    }

    private func applyManualRelayCandidate() {
        let trimmedURL = relayURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedPin = spkiPinInput.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let candidate = ChaosTransportCandidate(
            kind: .relay,
            wsURL: trimmedURL,
            spkiPinSHA256: trimmedPin
        )
        guard candidate.isSecureOrLoopback else {
            transportBanner = failover.recordFailure(.relay, errorKind: "invalid relay URL or SPKI pin")
            pairingStatusNote = "Use a valid wss:// relay URL (or ws://127.0.0.1 loopback) and optional 64-hex SPKI pin."
            return
        }
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        let beacon = ChaosCcb1BeaconDescriptor(
            timestampMs: nowMs,
            ttlMs: 300_000,
            deviceNickname: "self-hosted",
            transports: [candidate]
        )
        if failover.applyBeacon(beacon, nowMs: nowMs) {
            transportBanner = failover.currentBanner()
            pairingStatusNote = "Relay transport staged cleanly. Zero credentials stored outside Keychain."
        }
    }

    private func approvePendingLease(_ lease: ChaosCampaignLeaseSummary) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000.0)
        do {
            try ChaosPhysicalTouchApprovalGate.verify(
                touchKind: .direct,
                obscured: false,
                approvalsConsumed: lease.approvalsConsumed
            )
            try lease.validate(nowMs: nowMs)
            pendingLease = ChaosCampaignLeaseSummary(
                campaignId: lease.campaignId,
                stepsSha256: lease.stepsSha256,
                targetNickname: lease.targetNickname,
                maxApprovalBudget: lease.maxApprovalBudget,
                approvalsConsumed: 1,
                expiresAtMs: lease.expiresAtMs
            )
            approvalMessage = "Approved once for \(lease.targetNickname) (budget 1/1 consumed; zero mid-run popups)."
        } catch {
            approvalMessage = "Approval denied: \(error)"
        }
    }
}
#endif
