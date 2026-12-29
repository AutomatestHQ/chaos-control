// SPDX-License-Identifier: Apache-2.0
// Caliber Design System v2.1 iOS/iPadOS SwiftUI 12-component x 8-state control kit.

import Foundation
#if canImport(UIKit)
import UIKit
#endif
#if canImport(CoreText)
import CoreText
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif

public enum CaliberControlMeta {
    public static let appDisplayName: String = "Chaos Control"
    public static let caliberVersion: String = "2.1"
    public static let dataGeometry: String = "caliber-v1"
    public static let rubberBandConstant: Double = 0.55
    public static let minEnterScale: Double = 0.92
    public static let iosFittsMinPt: Double = 48.0
    public static let maxPrimaryCTAs: Int = 1
    public static let dohertyAckBudgetMs: Int = 100
    public static let dohertySettleBudgetMs: Int = 380
    public static let minCompactWidthPt: Double = 320.0
    public static let dynamicTypeMaxScale: Double = 2.0
    public static let fontVariantNumeric: String = "tabular-nums slashed-zero"
    public static let displayLineHeightRatio: Double = 1.15
    public static let bodyFontWeight: Int = 400
    public static let productionTunerEnabled: Bool = false
}

public struct CaliberTokens: Equatable, Sendable {
    public let dark: Bool
    public let bgL0PageHex: UInt32
    public let bgL1CardHex: UInt32
    public let bgL2ElevatedHex: UInt32
    public let borderHex: UInt32
    public let hairlineHex: UInt32
    public let textPrimaryHex: UInt32
    public let textSecondaryHex: UInt32
    public let primaryCtaHex: UInt32
    public let onPrimaryCtaHex: UInt32
    public let focusRingHex: UInt32
    public let pillOkBgHex: UInt32
    public let pillOkFgHex: UInt32
    public let pillWarnBgHex: UInt32
    public let pillWarnFgHex: UInt32
    public let pillErrBgHex: UInt32
    public let pillErrFgHex: UInt32
    public let scrimAlpha: Double

    public static let light = CaliberTokens(
        dark: false,
        bgL0PageHex: 0xFFFFFF,
        bgL1CardHex: 0xF8FAFC,
        bgL2ElevatedHex: 0xF1F5F9,
        borderHex: 0x526378,
        hairlineHex: 0xCBD5E1,
        textPrimaryHex: 0x0F172A,
        textSecondaryHex: 0x475569,
        primaryCtaHex: 0xC4162A,
        onPrimaryCtaHex: 0xFFFFFF,
        focusRingHex: 0x00335C,
        pillOkBgHex: 0xD1FAE5,
        pillOkFgHex: 0x065F46,
        pillWarnBgHex: 0xFEF3C7,
        pillWarnFgHex: 0x92400E,
        pillErrBgHex: 0xFFE4E6,
        pillErrFgHex: 0x9F1239,
        scrimAlpha: 0.40
    )

    public static let dark = CaliberTokens(
        dark: true,
        bgL0PageHex: 0x0F172A,
        bgL1CardHex: 0x162033,
        bgL2ElevatedHex: 0x1E293B,
        borderHex: 0x64748B,
        hairlineHex: 0x293548,
        textPrimaryHex: 0xFFFFFF,
        textSecondaryHex: 0x94A3B8,
        primaryCtaHex: 0xE11D48,
        onPrimaryCtaHex: 0xFFFFFF,
        focusRingHex: 0xFFFFFF,
        pillOkBgHex: 0x162033,
        pillOkFgHex: 0x6EE7B7,
        pillWarnBgHex: 0x162033,
        pillWarnFgHex: 0xFCD34D,
        pillErrBgHex: 0x162033,
        pillErrFgHex: 0xFDA4AF,
        scrimAlpha: 0.60
    )

    public static func resolve(dark: Bool) -> CaliberTokens {
        dark ? .dark : .light
    }
}

public enum CaliberMotionLaw: Int, CaseIterable, Sendable {
    case confirmPulse = 11
    case sharedElementMorph = 12
    case opticalIconSwap = 13
    case rubberBandBoundary = 14
    case maskedDirectionalReveal = 15
    case stagedFocusScrim = 16
    case frequencyZeroGate = 17
    case fittsHitTargetGuard = 18
    case hicksProgressiveDisclosure = 19
    case dohertyFlowBudget = 20

    public var symbol: String {
        switch self {
        case .confirmPulse: return "ConfirmPulse"
        case .sharedElementMorph: return "SharedElementMorph"
        case .opticalIconSwap: return "OpticalIconSwap"
        case .rubberBandBoundary: return "RubberBandBoundary"
        case .maskedDirectionalReveal: return "MaskedDirectionalReveal"
        case .stagedFocusScrim: return "StagedFocusScrim"
        case .frequencyZeroGate: return "FrequencyZeroGate"
        case .fittsHitTargetGuard: return "FittsHitTargetGuard"
        case .hicksProgressiveDisclosure: return "HicksProgressiveDisclosure"
        case .dohertyFlowBudget: return "DohertyFlowBudget"
        }
    }

    public func durationSeconds(highFrequency: Bool = false, reduceMotion: Bool = false) -> Double {
        if highFrequency || reduceMotion || self == .frequencyZeroGate {
            return 0.0
        }
        switch self {
        case .confirmPulse: return 0.18
        case .sharedElementMorph: return 0.28
        case .opticalIconSwap: return 0.14
        case .rubberBandBoundary: return 0.24
        case .maskedDirectionalReveal: return 0.22
        case .stagedFocusScrim: return 0.20
        case .fittsHitTargetGuard, .hicksProgressiveDisclosure, .dohertyFlowBudget: return 0.18
        case .frequencyZeroGate: return 0.0
        }
    }

    public var bounce: Double {
        switch self {
        case .confirmPulse: return 0.18
        case .sharedElementMorph: return 0.12
        case .opticalIconSwap: return 0.16
        case .rubberBandBoundary: return 0.20
        default: return 0.0
        }
    }
}

public enum CaliberMotionPhysics {
    public static func rubberBandBoundary(displacement: Double, dimension: Double) -> Double {
        guard displacement.isFinite, dimension.isFinite, dimension > 0.0, displacement != 0.0 else {
            return 0.0
        }
        let absD = abs(displacement)
        let scaledR = CaliberControlMeta.rubberBandConstant * dimension
        let resisted: Double
        if absD >= scaledR {
            resisted = scaledR / (1.0 + scaledR / absD)
        } else {
            resisted = absD / (1.0 + absD / scaledR)
        }
        guard resisted.isFinite else {
            return 0.0
        }
        return displacement < 0.0 ? -resisted : resisted
    }

    public static func concentricOuterRadius(innerRadius: Double, padding: Double) -> Double {
        max(0.0, innerRadius) + max(0.0, padding)
    }

    @MainActor
    public static func isReduceMotionEnabled() -> Bool {
        #if canImport(UIKit)
        return UIAccessibility.isReduceMotionEnabled
        #else
        return false
        #endif
    }

    public static func validateFittsTarget(points: Double) -> Bool {
        points >= CaliberControlMeta.iosFittsMinPt
    }

    public static func validatePrimaryCTACount(_ count: Int) -> Bool {
        count >= 0 && count <= CaliberControlMeta.maxPrimaryCTAs
    }

    public static func validateDohertyBudget(ackMs: Int, settleMs: Int) -> Bool {
        ackMs >= 0 && ackMs <= CaliberControlMeta.dohertyAckBudgetMs
            && settleMs >= 0 && settleMs <= CaliberControlMeta.dohertySettleBudgetMs
    }
}

public enum CaliberComponentID: String, CaseIterable, Sendable {
    case squircleBadge = "CaliberSquircleBadge"
    case actionButton = "CaliberActionButton"
    case calmPill = "CaliberCalmPill"
    case cardSurface = "CaliberCardSurface"
    case sharedModalSheet = "CaliberSharedModalSheet"
    case segmentedSwitch = "CaliberSegmentedSwitch"
    case statusIndicator = "CaliberStatusIndicator"
    case disclosurePanel = "CaliberDisclosurePanel"
    case toastBanner = "CaliberToastBanner"
    case searchCommandBar = "CaliberSearchCommandBar"
    case metricTile = "CaliberMetricTile"
    case emptyErrorState = "CaliberEmptyErrorState"

    public var primaryMotionLaw: CaliberMotionLaw {
        switch self {
        case .squircleBadge, .segmentedSwitch: return .opticalIconSwap
        case .actionButton: return .confirmPulse
        case .calmPill, .statusIndicator, .searchCommandBar, .metricTile: return .frequencyZeroGate
        case .cardSurface: return .sharedElementMorph
        case .sharedModalSheet: return .stagedFocusScrim
        case .disclosurePanel: return .maskedDirectionalReveal
        case .toastBanner: return .dohertyFlowBudget
        case .emptyErrorState: return .hicksProgressiveDisclosure
        }
    }

    public var usesTabularSlashedZero: Bool {
        switch self {
        case .squircleBadge, .statusIndicator, .searchCommandBar, .metricTile: return true
        default: return false
        }
    }

    public var innerRadiusPt: Double {
        switch self {
        case .statusIndicator: return 4.0
        case .squircleBadge, .calmPill: return 6.0
        case .sharedModalSheet: return 12.0
        case .cardSurface, .emptyErrorState: return 10.0
        default: return 8.0
        }
    }

    public var paddingPt: Double {
        switch self {
        case .segmentedSwitch: return 4.0
        case .squircleBadge, .statusIndicator: return 6.0
        case .calmPill: return 8.0
        case .searchCommandBar: return 10.0
        case .sharedModalSheet, .emptyErrorState: return 16.0
        case .cardSurface: return 14.0
        default: return 12.0
        }
    }
}

public enum CaliberComponentState: String, CaseIterable, Sendable {
    case normal = "default"
    case hover = "hover"
    case focusVisible = "focus_visible"
    case active = "active"
    case disabled = "disabled"
    case loading = "loading"
    case empty = "empty"
    case error = "error"
}

public struct CaliberComponentSpec: Equatable, Sendable {
    public let id: CaliberComponentID
    public let state: CaliberComponentState
    public let bgHex: UInt32
    public let fgHex: UInt32
    public let borderHex: UInt32
    public let borderWidthPt: Double
    public let focusRingHex: UInt32
    public let focusRingWidthPt: Double
    public let minTouchTargetPt: Double
    public let innerRadiusPt: Double
    public let paddingPt: Double
    public let outerRadiusPt: Double
    public let opacity: Double
    public let scale: Double
    public let usesTabularSlashedZero: Bool
    public let maxPrimaryCTAs: Int
    public let primaryMotionLaw: CaliberMotionLaw
    public let dynamicTypeMaxScale: Double
    public let minCompactWidthPt: Double
    public let productionTunerEnabled: Bool
}

public enum CaliberControlKit {
    public static func spec(
        id: CaliberComponentID,
        state: CaliberComponentState,
        dark: Bool
    ) -> CaliberComponentSpec {
        let t = CaliberTokens.resolve(dark: dark)
        var bg: UInt32
        var fg: UInt32
        var border: UInt32 = t.borderHex
        let borderWidth: Double = 1.0
        var focusWidth: Double = 0.0
        var opacity: Double = 1.0
        var scale: Double = 1.0

        switch id {
        case .actionButton:
            bg = t.primaryCtaHex
            fg = t.onPrimaryCtaHex
            border = dark ? t.borderHex : t.primaryCtaHex
        case .calmPill, .statusIndicator:
            bg = t.pillOkBgHex
            fg = t.pillOkFgHex
        case .cardSurface, .disclosurePanel, .metricTile:
            bg = t.bgL1CardHex
            fg = t.textPrimaryHex
        case .sharedModalSheet, .toastBanner, .searchCommandBar, .segmentedSwitch, .squircleBadge:
            bg = t.bgL2ElevatedHex
            fg = t.textPrimaryHex
        case .emptyErrorState:
            bg = t.bgL1CardHex
            fg = t.textSecondaryHex
        }

        switch state {
        case .normal:
            break
        case .hover:
            if id != .actionButton {
                bg = t.bgL2ElevatedHex
            }
        case .focusVisible:
            focusWidth = 2.0
        case .active:
            if id != .actionButton {
                bg = t.bgL2ElevatedHex
            }
            scale = 0.98
        case .disabled:
            opacity = 0.52
        case .loading:
            opacity = 0.78
        case .empty:
            bg = t.bgL1CardHex
            fg = t.textSecondaryHex
        case .error:
            bg = t.pillErrBgHex
            fg = t.pillErrFgHex
            border = t.primaryCtaHex
        }

        return CaliberComponentSpec(
            id: id,
            state: state,
            bgHex: bg,
            fgHex: fg,
            borderHex: border,
            borderWidthPt: borderWidth,
            focusRingHex: t.focusRingHex,
            focusRingWidthPt: focusWidth,
            minTouchTargetPt: CaliberControlMeta.iosFittsMinPt,
            innerRadiusPt: id.innerRadiusPt,
            paddingPt: id.paddingPt,
            outerRadiusPt: CaliberMotionPhysics.concentricOuterRadius(
                innerRadius: id.innerRadiusPt,
                padding: id.paddingPt
            ),
            opacity: opacity,
            scale: scale,
            usesTabularSlashedZero: id.usesTabularSlashedZero,
            maxPrimaryCTAs: CaliberControlMeta.maxPrimaryCTAs,
            primaryMotionLaw: id.primaryMotionLaw,
            dynamicTypeMaxScale: CaliberControlMeta.dynamicTypeMaxScale,
            minCompactWidthPt: CaliberControlMeta.minCompactWidthPt,
            productionTunerEnabled: CaliberControlMeta.productionTunerEnabled
        )
    }

    public static func allSpecs(dark: Bool) -> [CaliberComponentSpec] {
        var specs: [CaliberComponentSpec] = []
        specs.reserveCapacity(CaliberComponentID.allCases.count * CaliberComponentState.allCases.count)
        for id in CaliberComponentID.allCases {
            for state in CaliberComponentState.allCases {
                specs.append(spec(id: id, state: state, dark: dark))
            }
        }
        return specs
    }
}

#if canImport(SwiftUI)
public extension Color {
    init(caliberHex hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

public extension CaliberMotionPhysics {
    static func animation(for law: CaliberMotionLaw, duration: Double) -> Animation? {
        guard duration > 0.0 else { return nil }
        if #available(iOS 17.0, macOS 14.0, *) {
            return .spring(duration: duration, bounce: law.bounce)
        }
        return .spring(response: duration, dampingFraction: max(0.05, 1.0 - law.bounce))
    }
}

public struct CaliberNumericStyle: ViewModifier {
    public init() {}

    public func body(content: Content) -> some View {
        #if canImport(UIKit) && canImport(CoreText)
        let base = UIFont.monospacedDigitSystemFont(ofSize: 14, weight: .regular)
        let features: [[UIFontDescriptor.FeatureKey: Int]] = [
            [
                .type: kNumberSpacingType,
                .selector: kMonospacedNumbersSelector
            ],
            [
                .type: kTypographicExtrasType,
                .selector: kSlashedZeroOnSelector
            ]
        ]
        let desc = base.fontDescriptor.addingAttributes([.featureSettings: features])
        let featured = UIFont(descriptor: desc, size: 14)
        let scaled = UIFontMetrics(forTextStyle: .body).scaledFont(for: featured)
        content.font(Font(scaled)).monospacedDigit()
        #else
        content.monospacedDigit()
        #endif
    }
}

public struct CaliberCompactReflowModifier: ViewModifier {
    public init() {}

    public func body(content: Content) -> some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .dynamicTypeSize(.xSmall ... .accessibility3)
            .multilineTextAlignment(.leading)
    }
}

public struct CaliberMotionModifier<V: Equatable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var envReduceMotion
    public let law: CaliberMotionLaw
    public let highFrequency: Bool
    public let value: V

    public init(law: CaliberMotionLaw, highFrequency: Bool = false, value: V) {
        self.law = law
        self.highFrequency = highFrequency
        self.value = value
    }

    public func body(content: Content) -> some View {
        let reduced = envReduceMotion || CaliberMotionPhysics.isReduceMotionEnabled()
        let duration = law.durationSeconds(highFrequency: highFrequency, reduceMotion: reduced)
        content.animation(CaliberMotionPhysics.animation(for: law, duration: duration), value: value)
    }
}

public struct CaliberActionRow: View {
    public let approveTitle: String
    public let destructiveTitle: String?
    public let dark: Bool
    public let onApprove: () -> Void
    public let onDestructive: (() -> Void)?

    public init(
        approveTitle: String,
        destructiveTitle: String? = nil,
        dark: Bool,
        onApprove: @escaping () -> Void,
        onDestructive: (() -> Void)? = nil
    ) {
        self.approveTitle = approveTitle
        self.destructiveTitle = destructiveTitle
        self.dark = dark
        self.onApprove = onApprove
        self.onDestructive = onDestructive
    }

    public var body: some View {
        let actionSpec = CaliberControlKit.spec(id: .actionButton, state: .normal, dark: dark)
        let t = CaliberTokens.resolve(dark: dark)
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                if let destructiveTitle, let onDestructive {
                    Button(destructiveTitle, role: .destructive, action: onDestructive)
                        .frame(minWidth: actionSpec.minTouchTargetPt, minHeight: actionSpec.minTouchTargetPt)
                        .foregroundStyle(Color(caliberHex: t.pillErrFgHex))
                }
                Spacer(minLength: 8)
                primaryButton(spec: actionSpec)
            }
            VStack(alignment: .leading, spacing: 8) {
                primaryButton(spec: actionSpec)
                if let destructiveTitle, let onDestructive {
                    Button(destructiveTitle, role: .destructive, action: onDestructive)
                        .frame(minWidth: actionSpec.minTouchTargetPt, minHeight: actionSpec.minTouchTargetPt)
                        .foregroundStyle(Color(caliberHex: t.pillErrFgHex))
                }
            }
        }
        .modifier(CaliberCompactReflowModifier())
    }

    private func primaryButton(spec: CaliberComponentSpec) -> some View {
        let buttonShape = RoundedRectangle(cornerRadius: spec.outerRadiusPt, style: .continuous)
        return Button(approveTitle, action: onApprove)
            .padding(.horizontal, spec.paddingPt)
            .frame(minWidth: spec.minTouchTargetPt, minHeight: spec.minTouchTargetPt)
            .background(Color(caliberHex: spec.bgHex))
            .foregroundStyle(Color(caliberHex: spec.fgHex))
            .clipShape(buttonShape)
            .overlay(
                buttonShape.strokeBorder(Color(caliberHex: spec.borderHex), lineWidth: spec.borderWidthPt)
            )
    }
}

public struct CaliberControlComponentView: View {
    @Environment(\.accessibilityReduceMotion) private var envReduceMotion
    public let id: CaliberComponentID
    public let state: CaliberComponentState
    public let title: String
    public let valueText: String
    public let dark: Bool

    public init(
        id: CaliberComponentID,
        state: CaliberComponentState = .normal,
        title: String,
        valueText: String = "",
        dark: Bool = false
    ) {
        self.id = id
        self.state = state
        self.title = title
        self.valueText = valueText
        self.dark = dark
    }

    public var body: some View {
        let s = CaliberControlKit.spec(id: id, state: state, dark: dark)
        let reduced = envReduceMotion || CaliberMotionPhysics.isReduceMotionEnabled()
        let animDuration = id.primaryMotionLaw.durationSeconds(
            highFrequency: id.primaryMotionLaw == .frequencyZeroGate,
            reduceMotion: reduced
        )
        let shape = RoundedRectangle(cornerRadius: s.outerRadiusPt, style: .continuous)

        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.subheadline.weight(.medium))
                .foregroundStyle(Color(caliberHex: s.fgHex))
                .multilineTextAlignment(.leading)
            if !valueText.isEmpty {
                if s.usesTabularSlashedZero {
                    Text(valueText)
                        .foregroundStyle(Color(caliberHex: s.fgHex))
                        .modifier(CaliberNumericStyle())
                } else {
                    Text(valueText)
                        .foregroundStyle(Color(caliberHex: s.fgHex))
                        .multilineTextAlignment(.leading)
                }
            }
        }
        .padding(s.paddingPt)
        .frame(minWidth: s.minTouchTargetPt, minHeight: s.minTouchTargetPt, alignment: .leading)
        .background(Color(caliberHex: s.bgHex))
        .clipShape(shape)
        .overlay(
            shape.strokeBorder(Color(caliberHex: s.borderHex), lineWidth: s.borderWidthPt)
        )
        .overlay {
            if s.focusRingWidthPt > 0.0 {
                RoundedRectangle(cornerRadius: s.outerRadiusPt + 3.0, style: .continuous)
                    .strokeBorder(Color(caliberHex: s.focusRingHex), lineWidth: s.focusRingWidthPt)
                    .padding(-3)
            }
        }
        .opacity(s.opacity)
        .scaleEffect(s.scale)
        .animation(
            CaliberMotionPhysics.animation(for: id.primaryMotionLaw, duration: animDuration),
            value: state
        )
        .accessibilityLabel(title)
        .accessibilityValue(valueText)
        .accessibilityAddTraits(id == .actionButton ? .isButton : [])
    }
}
#endif
