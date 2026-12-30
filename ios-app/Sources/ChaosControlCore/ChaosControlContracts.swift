// SPDX-License-Identifier: Apache-2.0
// Chaos Control Tier-1 iOS Client Contracts (ADR-003/005/006/007/009 + ChaosEnvelope v3 + CCB1).

import Foundation
#if canImport(Network)
import Network
#endif
#if canImport(Security)
import Security
#endif
#if canImport(SwiftUI)
import SwiftUI
#endif
#if os(iOS)
import BackgroundTasks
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

    public static let safeTier1WebOps: Set<String> = [
        "start_bg",
        "deeplink",
        "wait_ms",
        "ui.tree",
        "ui.observe_state",
        "ui.tap",
        "ui.replace_text",
        "ui.scroll_until_visible",
        "stop_bg",
    ]
}

public enum ChaosCompanionBridgeError: Error, Equatable, Sendable {
    case approvalBudgetExceeded
    case midRunApprovalForbidden
    case postRunApprovalForbidden
    case physicalTouchRequired
    case phase0MutationForbidden(String)
    case unsafeTier1Command(String)
    case missingStopBgTeardown
    case leaseExpired
    case invalidLeaseDigest
    case emptyCampaignId
    case invalidSpkiPin
    case invalidPeerIdentifier
}

public enum ChaosTouchInputKind: String, Sendable {
    case direct
    case indirect
    case synthetic
}

public enum ChaosPhysicalTouchApprovalGate {
    public static func verify(
        touchKind: ChaosTouchInputKind,
        obscured: Bool,
        approvalsConsumed: Int
    ) throws {
        guard approvalsConsumed >= 0, approvalsConsumed < ChaosSingleApprovalLaw.maxApprovals else {
            throw ChaosCompanionBridgeError.approvalBudgetExceeded
        }
        guard touchKind == .direct && !obscured else {
            throw ChaosCompanionBridgeError.physicalTouchRequired
        }
    }
}

public struct ChaosCampaignLeaseSummary: Equatable, Sendable, Identifiable {
    public var id: String { campaignId }
    public let campaignId: String
    public let stepsSha256: String
    public let targetNickname: String
    public let maxApprovalBudget: Int
    public let approvalsConsumed: Int
    public let midRunApprovalPolicy: String
    public let postRunApprovalPolicy: String
    public let expiresAtMs: Int64

    public init(
        campaignId: String,
        stepsSha256: String,
        targetNickname: String = "desktop",
        maxApprovalBudget: Int = ChaosSingleApprovalLaw.maxApprovals,
        approvalsConsumed: Int = 0,
        midRunApprovalPolicy: String = ChaosSingleApprovalLaw.midRunApprovalPolicy,
        postRunApprovalPolicy: String = ChaosSingleApprovalLaw.postRunApprovalPolicy,
        expiresAtMs: Int64
    ) {
        self.campaignId = campaignId
        self.stepsSha256 = stepsSha256
        self.targetNickname = targetNickname
        self.maxApprovalBudget = maxApprovalBudget
        self.approvalsConsumed = approvalsConsumed
        self.midRunApprovalPolicy = midRunApprovalPolicy
        self.postRunApprovalPolicy = postRunApprovalPolicy
        self.expiresAtMs = expiresAtMs
    }

    public var canApproveOnce: Bool {
        maxApprovalBudget == ChaosSingleApprovalLaw.maxApprovals
            && approvalsConsumed == 0
            && midRunApprovalPolicy == ChaosSingleApprovalLaw.midRunApprovalPolicy
            && postRunApprovalPolicy == ChaosSingleApprovalLaw.postRunApprovalPolicy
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
        guard Self.isHex64(cleanHex) else {
            throw ChaosCompanionBridgeError.invalidLeaseDigest
        }
    }

    public static func isHex64(_ value: String) -> Bool {
        guard value.count == 64 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) || (scalar.value >= 97 && scalar.value <= 102)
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

    public static func validateTier1WebBatch(_ cmds: [String]) throws {
        guard !cmds.isEmpty else {
            throw ChaosCompanionBridgeError.missingStopBgTeardown
        }
        let normalized = cmds.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        for cmd in normalized {
            if !ChaosSingleApprovalLaw.safeTier1WebOps.contains(cmd) {
                throw ChaosCompanionBridgeError.unsafeTier1Command(cmd)
            }
        }
        guard normalized.last == "stop_bg" else {
            throw ChaosCompanionBridgeError.missingStopBgTeardown
        }
        if normalized.dropLast().contains("stop_bg") {
            throw ChaosCompanionBridgeError.unsafeTier1Command("stop_bg")
        }
    }
}

public enum ChaosTransportKind: String, CaseIterable, Codable, Sendable {
    case relay
    case tunnel
    case lan

    public var displayLabel: String {
        switch self {
        case .relay: return "Relay"
        case .tunnel: return "Tunnel"
        case .lan: return "LAN"
        }
    }

    public var defaultPriority: Int {
        switch self {
        case .relay: return 0
        case .tunnel: return 1
        case .lan: return 2
        }
    }
}

public struct ChaosTransportCandidate: Equatable, Codable, Sendable, Identifiable {
    public var id: String { "\(kind.rawValue):\(wsURL)" }
    public let kind: ChaosTransportKind
    public let wsURL: String
    public let httpURL: String
    public let spkiPinSHA256: String
    public let priority: Int

    public init(
        kind: ChaosTransportKind,
        wsURL: String,
        httpURL: String = "",
        spkiPinSHA256: String = "",
        priority: Int? = nil
    ) {
        self.kind = kind
        self.wsURL = wsURL
        self.httpURL = httpURL
        self.spkiPinSHA256 = spkiPinSHA256
        self.priority = priority ?? kind.defaultPriority
    }

    private static func isValidTransportURL(_ raw: String, secureScheme: String, loopbackScheme: String) -> Bool {
        guard let url = URL(string: raw),
              let scheme = url.scheme?.lowercased(),
              let rawHost = url.host?.lowercased() else {
            return false
        }
        if let port = url.port, !(1...65535).contains(port) {
            return false
        }
        guard url.user == nil && url.password == nil && url.query == nil && url.fragment == nil else {
            return false
        }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if scheme == secureScheme {
            return !host.isEmpty
        }
        if scheme == loopbackScheme && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
            return true
        }
        return false
    }

    public var isValidSpkiPin: Bool {
        spkiPinSHA256.isEmpty || ChaosCampaignLeaseSummary.isHex64(spkiPinSHA256)
    }

    public var isSecureOrLoopback: Bool {
        guard Self.isValidTransportURL(wsURL, secureScheme: "wss", loopbackScheme: "ws") else {
            return false
        }
        if !httpURL.isEmpty && !Self.isValidTransportURL(httpURL, secureScheme: "https", loopbackScheme: "http") {
            return false
        }
        return isValidSpkiPin
    }
}

public struct ChaosCcb1BeaconDescriptor: Equatable, Sendable {
    public static let wirePrefix: String = "CCB1."
    public static let minTTLMs: Int64 = 1_000
    public static let maxTTLMs: Int64 = 86_400_000
    public static let maxFutureSkewMs: Int64 = 60_000

    public let version: Int
    public let timestampMs: Int64
    public let ttlMs: Int64
    public let deviceNickname: String
    public let transports: [ChaosTransportCandidate]

    public init(
        version: Int = 1,
        timestampMs: Int64,
        ttlMs: Int64,
        deviceNickname: String,
        transports: [ChaosTransportCandidate]
    ) {
        self.version = version
        self.timestampMs = timestampMs
        self.ttlMs = ttlMs
        self.deviceNickname = deviceNickname
        self.transports = transports
    }

    public func isValid(nowMs: Int64) -> Bool {
        guard version == 1 else { return false }
        guard deviceNickname.count <= 128 else { return false }
        guard timestampMs > 0 && nowMs > 0 else { return false }
        guard ttlMs >= Self.minTTLMs && ttlMs <= Self.maxTTLMs else { return false }
        if nowMs >= timestampMs {
            guard nowMs - timestampMs <= ttlMs else { return false }
        } else {
            guard timestampMs - nowMs <= Self.maxFutureSkewMs else { return false }
        }
        guard !transports.isEmpty else { return false }
        return transports.allSatisfy(\.isSecureOrLoopback)
    }
}

public struct ChaosDeviceRosterEntry: Equatable, Sendable, Identifiable {
    public var id: String { deviceId }
    public let deviceId: String
    public let nickname: String
    public let platform: String
    public let transport: ChaosTransportKind
    public let spkiSha256: String
    public let online: Bool

    public init(
        deviceId: String,
        nickname: String,
        platform: String,
        transport: ChaosTransportKind,
        spkiSha256: String,
        online: Bool
    ) {
        self.deviceId = deviceId
        self.nickname = nickname
        self.platform = platform
        self.transport = transport
        self.spkiSha256 = spkiSha256
        self.online = online
    }
}

public struct ChaosLocalHostTerminalContract: Equatable, Sendable {
    public static let schema: String = "chaos-ios-local-terminal/v1"
    public static let preferredURI: String = "chaosterm://local"
    public static let preferredBundleId: String = "io.shafthq.chaosterm.ios"

    private static let rfc3986Unreserved = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    )

    public let preferredURI: String
    public let fallbackMode: String
    public let remoteConnectURI: String?
    public let sandboxCompliant: Bool
    public let maxApprovals: Int

    private static func matchesRegex(_ value: String, pattern: String) -> Bool {
        guard let re = try? NSRegularExpression(pattern: pattern) else { return false }
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        return re.firstMatch(in: value, options: [], range: range) != nil
    }

    public static func build(
        chaostermInstalled: Bool,
        peer: ChaosDeviceRosterEntry? = nil,
        generationEpoch: Int = 1
    ) throws -> ChaosLocalHostTerminalContract {
        let safeEpoch = max(1, generationEpoch)
        var remote: String?
        if let peer {
            let cleanDev = peer.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanNick = peer.nickname.trimmingCharacters(in: .whitespacesAndNewlines)
            let cleanSpki = peer.spkiSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard Self.matchesRegex(cleanDev, pattern: "^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$"),
                  Self.matchesRegex(cleanNick, pattern: "^[a-z0-9][a-z0-9_-]{1,23}$") else {
                throw ChaosCompanionBridgeError.invalidPeerIdentifier
            }
            guard ChaosCampaignLeaseSummary.isHex64(cleanSpki) else {
                throw ChaosCompanionBridgeError.invalidSpkiPin
            }
            guard let encDev = cleanDev.addingPercentEncoding(withAllowedCharacters: Self.rfc3986Unreserved),
                  let encNick = cleanNick.addingPercentEncoding(withAllowedCharacters: Self.rfc3986Unreserved) else {
                throw ChaosCompanionBridgeError.invalidPeerIdentifier
            }
            remote = "chaosterm://connect?device_id=\(encDev)&nick=\(encNick)&spki=\(cleanSpki)&epoch=\(safeEpoch)"
        }
        return ChaosLocalHostTerminalContract(
            preferredURI: Self.preferredURI,
            fallbackMode: chaostermInstalled ? "chaosterm_app_local" : "in_app_sandbox_shell_or_fleet_ssh",
            remoteConnectURI: remote,
            sandboxCompliant: true,
            maxApprovals: ChaosSingleApprovalLaw.maxApprovals
        )
    }
}

public final class ChaosMultiTransportFailover: @unchecked Sendable {
    private let lock = NSLock()
    private var candidates: [ChaosTransportCandidate]
    private var activeKind: ChaosTransportKind?
    private var banner: String = "Unpaired"

    public init(candidates: [ChaosTransportCandidate] = []) {
        let sorted = candidates.sorted {
            if $0.priority != $1.priority { return $0.priority < $1.priority }
            return $0.kind.defaultPriority < $1.kind.defaultPriority
        }
        self.candidates = sorted
        self.activeKind = sorted.first?.kind
        if let first = sorted.first?.kind {
            self.banner = Self.formatBanner(activeKind: first, connected: false)
        }
    }

    public static func scrubTransportDetail(_ raw: String) -> String {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let patterns = [
            "(?i)(?:wss?|https?|chaoscontrol)://[^\\s'\"<>]+",
            "CCB1\\.[A-Za-z0-9_-]+",
            "(?i)bearer\\s+[^\\s'\"<>]+",
            "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b",
            "\\[[0-9a-fA-F:%._-]+\\](?::\\d+)?",
            "(?i)(?<![0-9a-fA-F:])(?:"
                + "::(?:ffff(?::0{1,4})?:)?(?:\\d{1,3}\\.){3}\\d{1,3}"
                + "|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
                + "|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
                + "|:(?::[0-9a-fA-F]{1,4}){1,7}"
                + "|(?:[0-9a-fA-F]{1,4}:){1,7}:"
                + "|::"
                + ")(?:%[A-Za-z0-9_.-]+)?(?![0-9a-fA-F:])",
            "\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?\\b",
            "\\b[0-9a-fA-F]{16,}\\b",
            "\\?[^\\s'\"<>]+",
        ]
        for pattern in patterns {
            if let regex = try? NSRegularExpression(pattern: pattern) {
                let range = NSRange(text.startIndex..<text.endIndex, in: text)
                text = regex.stringByReplacingMatches(in: text, options: [], range: range, withTemplate: "[redacted]")
            }
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public static func formatBanner(
        activeKind: ChaosTransportKind? = nil,
        connected: Bool = false,
        failedKind: ChaosTransportKind? = nil,
        errorKind: String = "",
        nextKind: ChaosTransportKind? = nil
    ) -> String {
        if connected, let active = activeKind {
            return "Connected · \(active.displayLabel)"
        }
        let cleanErr = scrubTransportDetail(errorKind)
        let labelErr = cleanErr.isEmpty ? "network error" : String(cleanErr.prefix(64))
        if let failed = failedKind, let next = nextKind {
            return "\(failed.displayLabel) \(labelErr) · trying \(next.displayLabel)"
        }
        if let failed = failedKind {
            return "Offline · \(failed.displayLabel) \(labelErr)"
        }
        if let active = activeKind {
            return "Ready · \(active.displayLabel)"
        }
        return "Unpaired"
    }

    public func currentBanner() -> String {
        lock.lock()
        defer { lock.unlock() }
        return banner
    }

    public func currentCandidates() -> [ChaosTransportCandidate] {
        lock.lock()
        defer { lock.unlock() }
        return candidates
    }

    public func recordConnected(_ kind: ChaosTransportKind) -> String {
        lock.lock()
        defer { lock.unlock() }
        activeKind = kind
        banner = Self.formatBanner(activeKind: kind, connected: true)
        return banner
    }

    public func recordFailure(_ kind: ChaosTransportKind, errorKind: String) -> String {
        lock.lock()
        defer { lock.unlock() }
        let safeErr = Self.scrubTransportDetail(errorKind)
        let next = candidates.first(where: { $0.kind != kind })?.kind
        banner = Self.formatBanner(failedKind: kind, errorKind: safeErr, nextKind: next)
        return banner
    }

    @discardableResult
    public func applyBeacon(_ descriptor: ChaosCcb1BeaconDescriptor, nowMs: Int64) -> Bool {
        guard descriptor.isValid(nowMs: nowMs) else { return false }
        lock.lock()
        defer { lock.unlock() }
        candidates = descriptor.transports.sorted {
            if $0.priority != $1.priority { return $0.priority < $1.priority }
            return $0.kind.defaultPriority < $1.kind.defaultPriority
        }
        activeKind = candidates.first?.kind
        banner = Self.formatBanner(activeKind: activeKind, connected: false)
        return true
    }

    public func resetOnNetworkChange() {
        lock.lock()
        defer { lock.unlock() }
        activeKind = candidates.first?.kind
        banner = Self.formatBanner(activeKind: activeKind, connected: false)
    }
}

#if canImport(Security)
public enum ChaosKeychainReadResult: Equatable, Sendable {
    case found(Data)
    case notFound
    case transientUnavailable(OSStatus)
    case failed(OSStatus)
}

public final class ChaosKeychainVaultStore: @unchecked Sendable {
    public let service: String

    public init(service: String = "org.automatest.chaoscontrol.vault") {
        self.service = service
    }

    public func isTransientStatus(_ status: OSStatus) -> Bool {
        status == errSecInteractionNotAllowed
            || status == errSecNotAvailable
            || status == errSecAuthFailed
    }

    public func read(account: String) -> ChaosKeychainReadResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return .found(data)
        }
        if status == errSecItemNotFound {
            return .notFound
        }
        if isTransientStatus(status) {
            return .transientUnavailable(status)
        }
        return .failed(status)
    }

    @discardableResult
    public func save(account: String, data: Data) -> OSStatus {
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess || isTransientStatus(updateStatus) {
            return updateStatus
        }
        if updateStatus != errSecItemNotFound {
            return updateStatus
        }
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(addQuery as CFDictionary, nil)
    }

    @discardableResult
    public func explicitlyClearForUserUnpair(account: String) -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        return SecItemDelete(query as CFDictionary)
    }
}
#endif

#if os(iOS)
public final class ChaosNetworkReconnectCoordinator: @unchecked Sendable {
    public static let refreshTaskIdentifier: String = "com.automatest.chaoscontrol.transport-refresh"

    private var monitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "org.automatest.chaoscontrol.nwpath")
    private let lock = NSLock()
    private var lastPathSignature: String = ""
    private let onImmediateReconnect: @Sendable () -> Void
    private let failover: ChaosMultiTransportFailover

    public init(
        failover: ChaosMultiTransportFailover,
        onImmediateReconnect: @escaping @Sendable () -> Void
    ) {
        self.failover = failover
        self.onImmediateReconnect = onImmediateReconnect
    }

    public func startMonitoring() {
        lock.lock()
        monitor?.cancel()
        let freshMonitor = NWPathMonitor()
        monitor = freshMonitor
        lock.unlock()
        freshMonitor.pathUpdateHandler = { [weak self] path in
            self?.handlePathUpdate(path)
        }
        freshMonitor.start(queue: monitorQueue)
    }

    public func stopMonitoring() {
        lock.lock()
        let existing = monitor
        monitor = nil
        lock.unlock()
        existing?.cancel()
    }

    public func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase == .active {
            failover.resetOnNetworkChange()
            onImmediateReconnect()
        }
    }

    private func handlePathUpdate(_ path: NWPath) {
        guard path.status == .satisfied else { return }
        let sig = "\(path.status)-\(path.isExpensive)"
        lock.lock()
        let changed = sig != lastPathSignature
        lastPathSignature = sig
        lock.unlock()
        if changed {
            failover.resetOnNetworkChange()
            onImmediateReconnect()
        }
    }

    @discardableResult
    public func registerBackgroundRefreshTask() -> Bool {
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: Self.refreshTaskIdentifier,
            using: nil
        ) { [weak self] task in
            guard let appRefresh = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self?.onImmediateReconnect()
            appRefresh.setTaskCompleted(success: true)
        }
    }
}
#endif
