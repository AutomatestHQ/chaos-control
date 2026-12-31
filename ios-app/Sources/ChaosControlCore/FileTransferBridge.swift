// SPDX-License-Identifier: Apache-2.0
// Cross-OS E2EE Bidirectional File Transfer protocol parity module for iOS / macOS (#410).

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

public enum FileTransferVerb: String, CaseIterable, Codable, Sendable {
    case list = "file.list"
    case uploadInit = "file.upload.init"
    case uploadChunk = "file.upload.chunk"
    case uploadCommit = "file.upload.commit"
    case downloadInit = "file.download.init"
    case downloadChunk = "file.download.chunk"
    case downloadVerify = "file.download.verify"
    case cancel = "file.cancel"
}

public enum FileTransferErrorCode: String, CaseIterable, Codable, Error, Sendable {
    case pathForbidden = "PATH_FORBIDDEN"
    case symlinkRefused = "SYMLINK_REFUSED"
    case secretPathBlocked = "SECRET_PATH_BLOCKED"
    case hashMismatch = "HASH_MISMATCH"
    case sizeLimitExceeded = "SIZE_LIMIT_EXCEEDED"
    case cancelled = "CANCELLED"
    case invalidChunk = "INVALID_CHUNK"
    case transferNotFound = "TRANSFER_NOT_FOUND"
    case rateLimited = "RATE_LIMITED"
    case e2eeRequired = "E2EE_REQUIRED"
    case notRegularFile = "NOT_REGULAR_FILE"
}

public struct FileTransferConstants: Sendable {
    public static let maxChunkRawBytes: Int = 256 * 1024
    public static let maxEncryptedFrameBytes: Int = 512 * 1024
    public static let defaultMaxFileSizeBytes: Int64 = 256 * 1024 * 1024
    public static let e2eeAlg: String = "AES-256-GCM"
}

public struct FileTransferEntry: Codable, Equatable, Sendable {
    public let name: String
    public let path: String
    public let isDir: Bool
    public let size: Int64
    public let mtimeMs: Int64

    public init(name: String, path: String, isDir: Bool, size: Int64, mtimeMs: Int64) {
        self.name = name
        self.path = path
        self.isDir = isDir
        self.size = size
        self.mtimeMs = mtimeMs
    }
}

public struct FileChunkEnvelope: Codable, Equatable, Sendable {
    public let transferId: String
    public let seq: Int
    public let e2eeAlg: String
    public let e2eeNonceB64: String
    public let e2eeCiphertextB64: String
    public let chunkSha256: String
    public let rawLen: Int

    public init(
        transferId: String,
        seq: Int,
        e2eeAlg: String = FileTransferConstants.e2eeAlg,
        e2eeNonceB64: String,
        e2eeCiphertextB64: String,
        chunkSha256: String,
        rawLen: Int
    ) {
        self.transferId = transferId
        self.seq = seq
        self.e2eeAlg = e2eeAlg
        self.e2eeNonceB64 = e2eeNonceB64
        self.e2eeCiphertextB64 = e2eeCiphertextB64
        self.chunkSha256 = chunkSha256
        self.rawLen = rawLen
    }

    public static func aadData(transferId: String, seq: Int) -> Data {
        Data("file.chunk|\(transferId)|\(seq)".utf8)
    }
}

public struct FileTransferProgress: Equatable, Sendable {
    public let transferId: String
    public let transferredBytes: Int64
    public let totalBytes: Int64
    public let sha256Verified: Bool

    public init(transferId: String, transferredBytes: Int64, totalBytes: Int64, sha256Verified: Bool = false) {
        self.transferId = transferId
        self.transferredBytes = max(0, transferredBytes)
        self.totalBytes = max(0, totalBytes)
        self.sha256Verified = sha256Verified
    }

    public var percent: Int {
        guard totalBytes > 0 else { return 100 }
        return Int(min(100, max(0, (transferredBytes * 100) / totalBytes)))
    }
}

public enum FileTransferPolicy: Sendable {
    private static let secretDirNames: Set<String> = [
        ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".chaos-control", "secrets", ".secrets"
    ]
    private static let secretFileNames: Set<String> = [
        ".env", "credentials", "credentials.json", "secrets.json", "vault.json",
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "known_hosts",
        ".netrc", ".npmrc", ".pypirc", "shadow", "passwd", "sam"
    ]
    private static let secretExtensions: [String] = [
        ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn", ".ppk"
    ]

    private static func stripTrailingDotsAndSpaces(_ s: String) -> String {
        var chars = Array(s)
        while let last = chars.last, last == "." || last == " " {
            chars.removeLast()
        }
        return String(chars)
    }

    public static func isSecretPath(_ rawPath: String) -> Bool {
        let normalized = rawPath.replacingOccurrences(of: "\\", with: "/")
        let segments = normalized.split(separator: "/").map {
            stripTrailingDotsAndSpaces($0.trimmingCharacters(in: .whitespaces)).lowercased()
        }.filter { !$0.isEmpty }
        guard !segments.isEmpty else { return false }
        for (idx, seg) in segments.enumerated() {
            if secretDirNames.contains(seg) {
                return true
            }
            if seg == "secrets" && idx > 0 && segments[idx - 1].contains("chaos") {
                return true
            }
            if idx == segments.count - 1 {
                if secretFileNames.contains(seg)
                    || seg.hasPrefix(".env.")
                    || seg.hasPrefix("id_rsa")
                    || seg.hasPrefix("id_dsa")
                    || seg.hasPrefix("id_ed25519")
                    || seg.hasPrefix("id_ecdsa")
                {
                    return true
                }
                if secretExtensions.contains(where: { seg.hasSuffix($0) }) {
                    return true
                }
            }
        }
        return false
    }

    public static func validatePath(_ rawPath: String) throws {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw FileTransferErrorCode.pathForbidden
        }
        for scalar in trimmed.unicodeScalars {
            if scalar.value < 32 || scalar.value == 127 {
                throw FileTransferErrorCode.pathForbidden
            }
        }
        let colonCheck: Substring
        if trimmed.count >= 2 {
            let idx1 = trimmed.index(after: trimmed.startIndex)
            if trimmed[trimmed.startIndex].isLetter && trimmed[idx1] == ":" {
                colonCheck = trimmed[trimmed.index(after: idx1)...]
            } else {
                colonCheck = trimmed[...]
            }
        } else {
            colonCheck = trimmed[...]
        }
        if colonCheck.contains(":") {
            throw FileTransferErrorCode.pathForbidden
        }
        let normalized = trimmed.replacingOccurrences(of: "\\", with: "/")
        if normalized.split(separator: "/").contains("..") {
            throw FileTransferErrorCode.pathForbidden
        }
        if isSecretPath(normalized) {
            throw FileTransferErrorCode.secretPathBlocked
        }
    }

    public static func validateChunkSize(_ byteCount: Int) throws {
        guard byteCount >= 0 && byteCount <= FileTransferConstants.maxChunkRawBytes else {
            throw FileTransferErrorCode.sizeLimitExceeded
        }
    }

    public static func sha256Hex(_ data: Data) -> String {
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
        #else
        return pureSwiftSHA256Hex(data)
        #endif
    }

    private static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[i] ^ b[i]
        }
        return diff == 0
    }

    public static func verifyDigest(_ data: Data, expectedSha256: String) throws {
        let clean = expectedSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard clean.count == 64, constantTimeEquals(sha256Hex(data), clean) else {
            throw FileTransferErrorCode.hashMismatch
        }
    }

    /// Pure-Swift FIPS 180-4 SHA-256 fallback for Linux SwiftPM environments without CryptoKit.
    static func pureSwiftSHA256Hex(_ data: Data) -> String {
        let k: [UInt32] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ]
        var h: [UInt32] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]
        var msg = [UInt8](data)
        let bitLen = UInt64(msg.count) * 8
        msg.append(0x80)
        while (msg.count % 64) != 56 { msg.append(0x00) }
        for shift in stride(from: 56, through: 0, by: -8) {
            msg.append(UInt8((bitLen >> UInt64(shift)) & 0xff))
        }
        func ror(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
        for chunkStart in stride(from: 0, to: msg.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 64)
            for i in 0..<16 {
                let j = chunkStart + i * 4
                w[i] = (UInt32(msg[j]) << 24) | (UInt32(msg[j + 1]) << 16) | (UInt32(msg[j + 2]) << 8) | UInt32(msg[j + 3])
            }
            for i in 16..<64 {
                let s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var (a, b, c, d, e, f, g, hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7])
            for i in 0..<64 {
                let s1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)
                let ch = (e & f) ^ ((~e) & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ t1
                d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
        }
        return h.map { String(format: "%08x", $0) }.joined()
    }
}
