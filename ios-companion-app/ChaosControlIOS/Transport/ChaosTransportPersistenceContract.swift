// SPDX-License-Identifier: Apache-2.0
// Epic #358: iOS 17 Transport Persistence, NWPathMonitor Reconnect, and CCB1 Failover Contract.

import BackgroundTasks
import Foundation
import Network
import Security
import SwiftUI

public enum ChaosApprovalInvariants {
    public static let MAX_APPROVALS: Int = 1
    public static let MID_RUN_APPROVALS_ALLOWED: Int = 0
    public static let POST_RUN_APPROVALS_ALLOWED: Int = 0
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

public struct ChaosTransportCandidate: Equatable, Codable, Sendable {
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
        guard let url = URL(string: raw), let scheme = url.scheme?.lowercased(), let rawHost = url.host?.lowercased() else {
            return false
        }
        if let port = url.port, !(1...65535).contains(port) {
            return false
        }
        guard url.user == nil && url.password == nil && url.fragment == nil else {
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
        if spkiPinSHA256.isEmpty {
            return true
        }
        guard spkiPinSHA256.count == 64 else { return false }
        return spkiPinSHA256.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) || (scalar.value >= 97 && scalar.value <= 102)
        }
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
    public static let kdfSalt: String = "ChaosControl-CCB1-Beacon-v1"
    public static let keyInfoPrefix: String = "CCB1|key|"
    public static let aadPrefix: String = "CCB1|"
    public static let maxTokenLength: Int = 8192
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

public enum ChaosKeychainReadResult: Equatable, Sendable {
    case found(Data)
    case notFound
    case transientUnavailable(OSStatus)
    case failed(OSStatus)
}

public final class ChaosKeychainVaultStore: @unchecked Sendable {
    public let service: String
    public let accessibility: CFString = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

    public init(service: String = "com.automatest.chaoscontrol.vault") {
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
        // NEVER delete or wipe stored credentials on transient Keychain errors.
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
        if updateStatus == errSecSuccess {
            return errSecSuccess
        }
        if isTransientStatus(updateStatus) {
            // Preserve existing credentials intact while Keychain is locked or unavailable.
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

public final class ChaosMultiTransportFailover: @unchecked Sendable {
    private let lock = NSLock()
    private var candidates: [ChaosTransportCandidate]
    private var activeKind: ChaosTransportKind?
    private var banner: String = "Offline"
    private var lastError: String = ""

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
            "\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?\\b",
            "\\[[0-9a-fA-F:%]+\\](?::\\d+)?",
            "(?i)(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9_.-]+)?",
            "(?i)(?<![0-9a-fA-F:])(?:fe80::[0-9a-fA-F:%]+|::1)\\b",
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
            return "Connecting · \(active.displayLabel)"
        }
        return "Offline"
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
        lastError = ""
        banner = Self.formatBanner(activeKind: kind, connected: true)
        return banner
    }

    public func recordFailure(_ kind: ChaosTransportKind, errorKind: String) -> String {
        lock.lock()
        defer { lock.unlock() }
        let safeErr = Self.scrubTransportDetail(errorKind)
        lastError = "\(kind.displayLabel) \(safeErr.isEmpty ? "network error" : safeErr)"
        let next = candidates.first(where: { $0.kind != kind })?.kind
        banner = Self.formatBanner(failedKind: kind, errorKind: safeErr, nextKind: next)
        return banner
    }

    public func applyBeacon(_ descriptor: ChaosCcb1BeaconDescriptor, nowMs: Int64) -> Bool {
        guard descriptor.isValid(nowMs: nowMs) else { return false }
        lock.lock()
        defer { lock.unlock() }
        candidates = descriptor.transports.sorted {
            if $0.priority != $1.priority { return $0.priority < $1.priority }
            return $0.kind.defaultPriority < $1.kind.defaultPriority
        }
        if activeKind == nil {
            activeKind = candidates.first?.kind
        }
        return true
    }

    public func resetOnNetworkChange() {
        lock.lock()
        defer { lock.unlock() }
        activeKind = candidates.first?.kind
        lastError = ""
        banner = Self.formatBanner(activeKind: activeKind, connected: false)
    }
}

public final class ChaosNetworkReconnectCoordinator: @unchecked Sendable {
    public static let refreshTaskIdentifier: String = "com.automatest.chaoscontrol.transport-refresh"

    private var monitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "com.automatest.chaoscontrol.nwpath")
    private let lock = NSLock()
    private var pendingBackoffWorkItem: DispatchWorkItem?
    private var lastPathSignature: String = ""
    private let onImmediateReconnect: @Sendable () -> Void
    private let onBackgroundRefresh: (@Sendable (@escaping @Sendable (Bool) -> Void) -> Void)?
    private let failover: ChaosMultiTransportFailover

    public init(
        failover: ChaosMultiTransportFailover,
        onImmediateReconnect: @escaping @Sendable () -> Void,
        onBackgroundRefresh: (@Sendable (@escaping @Sendable (Bool) -> Void) -> Void)? = nil
    ) {
        self.failover = failover
        self.onImmediateReconnect = onImmediateReconnect
        self.onBackgroundRefresh = onBackgroundRefresh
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
        cancelBackoffAndReset()
        lock.lock()
        let existing = monitor
        monitor = nil
        lock.unlock()
        existing?.cancel()
    }

    public func scheduleBackoff(delay: TimeInterval, work: @escaping @Sendable () -> Void) {
        lock.lock()
        pendingBackoffWorkItem?.cancel()
        let item = DispatchWorkItem(block: work)
        pendingBackoffWorkItem = item
        lock.unlock()
        monitorQueue.asyncAfter(deadline: .now() + max(0.0, delay), execute: item)
    }

    public func cancelBackoffAndReset() {
        lock.lock()
        pendingBackoffWorkItem?.cancel()
        pendingBackoffWorkItem = nil
        lock.unlock()
    }

    public func handleScenePhaseChange(_ phase: ScenePhase) {
        if phase == .active {
            cancelBackoffAndReset()
            failover.resetOnNetworkChange()
            onImmediateReconnect()
        }
    }

    private func handlePathUpdate(_ path: NWPath) {
        if path.status != .satisfied {
            lock.lock()
            lastPathSignature = "unsatisfied-\(path.status)"
            lock.unlock()
            return
        }
        let iface: String
        if path.usesInterfaceType(.wifi) {
            iface = "wifi"
        } else if path.usesInterfaceType(.cellular) {
            iface = "cellular"
        } else if path.usesInterfaceType(.wiredEthernet) {
            iface = "ethernet"
        } else {
            iface = "other"
        }
        let signature = "\(path.status)-\(iface)-\(path.isExpensive)"
        lock.lock()
        let changed = (signature != lastPathSignature)
        lastPathSignature = signature
        lock.unlock()
        if changed {
            cancelBackoffAndReset()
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
            self?.handleBackgroundRefreshTask(appRefresh)
        }
    }

    public func scheduleBackgroundRefresh(earliestBeginDate: Date = Date(timeIntervalSinceNow: 15 * 60)) {
        let request = BGAppRefreshTaskRequest(identifier: Self.refreshTaskIdentifier)
        request.earliestBeginDate = earliestBeginDate
        try? BGTaskScheduler.shared.submit(request)
    }

    private final class CompletionGate: @unchecked Sendable {
        private let lock = NSLock()
        private var completed = false

        func claimOnce() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if completed { return false }
            completed = true
            return true
        }
    }

    private final class BackgroundTaskBox: @unchecked Sendable {
        let task: BGAppRefreshTask
        init(_ task: BGAppRefreshTask) {
            self.task = task
        }
    }

    private func handleBackgroundRefreshTask(_ task: BGAppRefreshTask) {
        let gate = CompletionGate()
        let taskBox = BackgroundTaskBox(task)
        let finishOnce: @Sendable (Bool) -> Void = { success in
            if gate.claimOnce() {
                taskBox.task.setTaskCompleted(success: success)
            }
        }
        task.expirationHandler = { [weak self] in
            self?.cancelBackoffAndReset()
            finishOnce(false)
        }
        cancelBackoffAndReset()
        scheduleBackgroundRefresh()
        if let asyncRefresh = onBackgroundRefresh {
            asyncRefresh(finishOnce)
        } else {
            onImmediateReconnect()
            finishOnce(true)
        }
    }
}
