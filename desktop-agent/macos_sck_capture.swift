import AppKit
import CoreGraphics
import CoreVideo
import Foundation
import ScreenCaptureKit

// Clean-room macOS 14+ ScreenCaptureKit live HUD-exclusion capture helper.
// Never substitutes mock frames; fails closed with HUD_EXCLUSION_INCOMPLETE on
// unmatched HUD window IDs or Screen Recording TCC denial.

enum SckError: Error, CustomStringConvertible {
    case usage(String)
    case incomplete(String)
    case captureFailed(String)

    var description: String {
        switch self {
        case .usage(let msg): return msg
        case .incomplete(let msg): return msg
        case .captureFailed(let msg): return msg
        }
    }
}

func emitJson(_ obj: [String: Any]) {
    if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

func isHudTitle(_ title: String) -> Bool {
    return title.contains("ChaosControl") || title.hasPrefix("hud-")
}

func parseArgs(_ args: [String]) -> (mode: String, excludeIds: Set<UInt32>, invalidIds: [String], outputPath: String?) {
    var mode = "capture"
    var excludeIds = Set<UInt32>()
    var invalidIds: [String] = []
    var outputPath: String? = nil
    var i = 1
    while i < args.count {
        switch args[i] {
        case "--list-hud":
            mode = "list-hud"
        case "--capture":
            mode = "capture"
        case "--exclude-ids":
            if i + 1 < args.count {
                i += 1
                for part in args[i].split(separator: ",") {
                    let token = part.trimmingCharacters(in: .whitespaces)
                    if let val = UInt32(token) {
                        excludeIds.insert(val)
                    } else if !token.isEmpty {
                        invalidIds.append(token)
                    }
                }
            }
        case "--output":
            if i + 1 < args.count {
                i += 1
                outputPath = args[i]
            }
        default:
            break
        }
        i += 1
    }
    return (mode, excludeIds, invalidIds, outputPath)
}

func packBGRA(_ image: CGImage) throws -> (bytes: Data, width: Int, height: Int) {
    let width = image.width
    let height = image.height
    let rowBytes = width * 4
    var out = Data(count: rowBytes * height)
    guard let cs = CGColorSpace(name: CGColorSpace.sRGB) else {
        throw SckError.captureFailed("CGColorSpace(sRGB) unavailable")
    }
    let bitmapInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
    let ok = out.withUnsafeMutableBytes { buf -> Bool in
        guard let base = buf.baseAddress,
              let ctx = CGContext(
                data: base,
                width: width,
                height: height,
                bitsPerComponent: 8,
                bytesPerRow: rowBytes,
                space: cs,
                bitmapInfo: bitmapInfo
              ) else {
            return false
        }
        ctx.draw(image, in: CGRect(x: 0, y: 0, width: width, height: height))
        return true
    }
    guard ok else {
        throw SckError.captureFailed("CGContext BGRA pack failed")
    }
    return (out, width, height)
}

@main
struct MacosSckCapture {
    static func main() async {
        let parsed = parseArgs(CommandLine.arguments)
        if !parsed.invalidIds.isEmpty {
            emitJson([
                "ok": false,
                "error_code": "HUD_EXCLUSION_INCOMPLETE",
                "reason": "invalid_hud_ids",
                "invalid_ids": parsed.invalidIds,
            ])
            Foundation.exit(3)
        }
        do {
            let content: SCShareableContent
            do {
                content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            } catch {
                let ns = error as NSError
                emitJson([
                    "ok": false,
                    "error_code": "HUD_EXCLUSION_INCOMPLETE",
                    "reason": "shareable_content_error",
                    "domain": ns.domain,
                    "code": ns.code,
                    "message": ns.localizedDescription,
                ])
                Foundation.exit(2)
            }

            if parsed.mode == "list-hud" {
                let hudWindows: [[String: Any]] = content.windows.compactMap { win in
                    let title = win.title ?? ""
                    guard isHudTitle(title) else { return nil }
                    return ["id": String(win.windowID), "title": title]
                }
                emitJson(["ok": true, "windows": hudWindows])
                return
            }

            let autoHud = content.windows.filter { isHudTitle($0.title ?? "") }
            var excluded: [SCWindow] = []
            var matchedIds = Set<UInt32>()
            for win in content.windows {
                if parsed.excludeIds.contains(win.windowID) || isHudTitle(win.title ?? "") {
                    excluded.append(win)
                    matchedIds.insert(win.windowID)
                }
            }

            let unmatched = parsed.excludeIds.subtracting(matchedIds)
            if !unmatched.isEmpty {
                emitJson([
                    "ok": false,
                    "error_code": "HUD_EXCLUSION_INCOMPLETE",
                    "reason": "unmatched_hud_ids",
                    "unmatched_ids": unmatched.sorted().map { String($0) },
                ])
                Foundation.exit(3)
            }

            guard let display = content.displays.first else {
                emitJson([
                    "ok": false,
                    "error_code": "CAPTURE_UNAVAILABLE",
                    "reason": "no_displays",
                ])
                Foundation.exit(4)
            }

            if #available(macOS 14.0, *) {
                let filter = SCContentFilter(display: display, excludingWindows: excluded)
                let cfg = SCStreamConfiguration()
                cfg.width = display.width
                cfg.height = display.height
                cfg.pixelFormat = kCVPixelFormatType_32BGRA
                cfg.showsCursor = false
                let cgImage: CGImage
                do {
                    cgImage = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)
                } catch {
                    let ns = error as NSError
                    emitJson([
                        "ok": false,
                        "error_code": "HUD_EXCLUSION_INCOMPLETE",
                        "reason": "screenshot_capture_error",
                        "domain": ns.domain,
                        "code": ns.code,
                        "message": ns.localizedDescription,
                    ])
                    Foundation.exit(5)
                }
                let packed = try packBGRA(cgImage)
                if let outPath = parsed.outputPath {
                    try packed.bytes.write(to: URL(fileURLWithPath: outPath), options: .atomic)
                }
                emitJson([
                    "ok": true,
                    "width": packed.width,
                    "height": packed.height,
                    "bytes": packed.bytes.count,
                    "excluded_ids": matchedIds.sorted().map { String($0) },
                    "auto_hud_count": autoHud.count,
                    "pixel_format": "BGRA32",
                ])
            } else {
                emitJson([
                    "ok": false,
                    "error_code": "CAPTURE_UNAVAILABLE",
                    "reason": "macos_lt_14",
                ])
                Foundation.exit(6)
            }
        } catch {
            emitJson([
                "ok": false,
                "error_code": "CAPTURE_UNAVAILABLE",
                "reason": "unexpected_error",
                "message": String(describing: error),
            ])
            Foundation.exit(7)
        }
    }
}
