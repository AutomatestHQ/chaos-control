// SPDX-License-Identifier: Apache-2.0
// SwiftPM unit tests for Cross-OS E2EE FileTransferBridge (#410).

import Foundation
import XCTest
@testable import ChaosControlCore

final class FileTransferBridgeTests: XCTestCase {
    func testVerbAndErrorParity() {
        XCTAssertEqual(FileTransferVerb.allCases.count, 8)
        XCTAssertEqual(FileTransferVerb.list.rawValue, "file.list")
        XCTAssertEqual(FileTransferVerb.uploadInit.rawValue, "file.upload.init")
        XCTAssertEqual(FileTransferVerb.uploadChunk.rawValue, "file.upload.chunk")
        XCTAssertEqual(FileTransferVerb.uploadCommit.rawValue, "file.upload.commit")
        XCTAssertEqual(FileTransferVerb.downloadInit.rawValue, "file.download.init")
        XCTAssertEqual(FileTransferVerb.downloadChunk.rawValue, "file.download.chunk")
        XCTAssertEqual(FileTransferVerb.downloadVerify.rawValue, "file.download.verify")
        XCTAssertEqual(FileTransferVerb.cancel.rawValue, "file.cancel")
        XCTAssertEqual(FileTransferErrorCode.notRegularFile.rawValue, "NOT_REGULAR_FILE")
        XCTAssertEqual(FileTransferConstants.maxChunkRawBytes, 256 * 1024)
    }

    func testPathConfinementAndSecretFirewall() {
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("../etc/passwd")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .pathForbidden)
        }
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("Downloads/report.txt:hidden_ads")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .pathForbidden)
        }
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("/Users/alice/.ssh/id_rsa")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .secretPathBlocked)
        }
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("/Users/alice/.ssh./id_dsa")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .secretPathBlocked)
        }
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("Downloads/.env.local")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .secretPathBlocked)
        }
        XCTAssertThrowsError(try FileTransferPolicy.validatePath("Documents/cert.pem.")) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .secretPathBlocked)
        }
        XCTAssertNoThrow(try FileTransferPolicy.validatePath("Downloads/ChaosControl/report.pdf"))
    }

    func testSha256AndProgressParity() throws {
        let emptySha = FileTransferPolicy.sha256Hex(Data())
        XCTAssertEqual(emptySha, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        let helloSha = FileTransferPolicy.sha256Hex(Data("hello".utf8))
        XCTAssertEqual(helloSha, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        XCTAssertNoThrow(try FileTransferPolicy.verifyDigest(Data("hello".utf8), expectedSha256: helloSha))
        XCTAssertThrowsError(try FileTransferPolicy.verifyDigest(Data("tampered".utf8), expectedSha256: helloSha)) { err in
            XCTAssertEqual(err as? FileTransferErrorCode, .hashMismatch)
        }
        let prog = FileTransferProgress(transferId: "up-12345678", transferredBytes: 512, totalBytes: 1024)
        XCTAssertEqual(prog.percent, 50)
    }
}
