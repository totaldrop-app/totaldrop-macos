// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import CoreGraphics
import CoreImage
import Darwin
import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import TotalDropMac

struct ReceiveQRDropTests {
    @Test("ReceiveView.firstSupportedQRImageURL skips non-images, remote URLs, directories, and symlinks")
    func receiveViewFiltersSupportedQRImageURLs() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("totaldrop-qr-select-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let dirDisguisedPath = tempDir.appendingPathComponent("folder.png", isDirectory: true).path
        try fm.createDirectory(atPath: dirDisguisedPath, withIntermediateDirectories: true)
        let dirWithoutSlash = URL(fileURLWithPath: dirDisguisedPath, isDirectory: false)

        let realCodePNG = tempDir.appendingPathComponent("code.png", isDirectory: false)
        try Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).write(to: realCodePNG)

        let symlinkPNG = tempDir.appendingPathComponent("link.png", isDirectory: false)
        try fm.createSymbolicLink(at: symlinkPNG, withDestinationURL: realCodePNG)

        let remotePNG = try #require(URL(string: "https://example.com/code.png"))
        let dirWithExt = URL(fileURLWithPath: "/tmp/folder.png", isDirectory: true)
        let textFile = URL(fileURLWithPath: "/tmp/notes.txt", isDirectory: false)
        let pdfFile = URL(fileURLWithPath: "/tmp/report.pdf", isDirectory: false)
        let noExtFile = URL(fileURLWithPath: "/tmp/image", isDirectory: false)
        let validPNG = URL(fileURLWithPath: "/tmp/code.PNG", isDirectory: false)
        let validHEIC = URL(fileURLWithPath: "/tmp/photo.heic", isDirectory: false)

        #expect(ReceiveView.firstSupportedQRImageURL(from: [remotePNG, dirWithExt, dirWithoutSlash, symlinkPNG, textFile, pdfFile, noExtFile]) == nil)
        #expect(ReceiveView.firstSupportedQRImageURL(from: [dirWithoutSlash, symlinkPNG, realCodePNG]) == realCodePNG)
        #expect(ReceiveView.firstSupportedQRImageURL(from: [remotePNG, textFile, validPNG, validHEIC]) == validPNG)
        #expect(ReceiveView.firstSupportedQRImageURL(from: [validHEIC]) == validHEIC)
    }

    @Test("ReceiveView.readBoundedQRImageData rejects symlinks, directories, empty files, and oversized files")
    func receiveViewReadBoundedQRImageDataEnforcesSafetyLimits() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("totaldrop-qr-read-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let validFile = tempDir.appendingPathComponent("valid.png", isDirectory: false)
        let payload = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        try payload.write(to: validFile)
        #expect(ReceiveView.readBoundedQRImageData(from: validFile, maxBytes: 16) == payload)

        let emptyFile = tempDir.appendingPathComponent("empty.png", isDirectory: false)
        try Data().write(to: emptyFile)
        #expect(ReceiveView.readBoundedQRImageData(from: emptyFile, maxBytes: 16) == nil)

        let oversizedFile = tempDir.appendingPathComponent("large.png", isDirectory: false)
        try Data(repeating: 0x42, count: 32).write(to: oversizedFile)
        #expect(ReceiveView.readBoundedQRImageData(from: oversizedFile, maxBytes: 16) == nil)

        let dirDisguised = tempDir.appendingPathComponent("dir.png", isDirectory: false)
        try fm.createDirectory(at: dirDisguised, withIntermediateDirectories: true)
        #expect(ReceiveView.readBoundedQRImageData(from: dirDisguised, maxBytes: 64) == nil)

        let symlink = tempDir.appendingPathComponent("link.png", isDirectory: false)
        try fm.createSymbolicLink(at: symlink, withDestinationURL: validFile)
        #expect(ReceiveView.readBoundedQRImageData(from: symlink, maxBytes: 64) == nil)
    }

    @Test("ReceiveView.readAllBytesBounded enforces in-loop byte cap on streaming descriptors")
    func receiveViewReadAllBytesBoundedEnforcesLoopCap() throws {
        var oversizedFds = [Int32](repeating: -1, count: 2)
        #expect(Darwin.pipe(&oversizedFds) == 0)
        var oversizedWriteClosed = false
        defer {
            _ = Darwin.close(oversizedFds[0])
            if !oversizedWriteClosed { _ = Darwin.close(oversizedFds[1]) }
        }
        let oversized = Data(repeating: 0x41, count: 32)
        let oversizedWritten = oversized.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.write(oversizedFds[1], base, raw.count)
        }
        #expect(oversizedWritten == oversized.count)
        _ = Darwin.close(oversizedFds[1])
        oversizedWriteClosed = true
        #expect(ReceiveView.readAllBytesBounded(fd: oversizedFds[0], maxBytes: 16) == nil)

        var okFds = [Int32](repeating: -1, count: 2)
        #expect(Darwin.pipe(&okFds) == 0)
        var okWriteClosed = false
        defer {
            _ = Darwin.close(okFds[0])
            if !okWriteClosed { _ = Darwin.close(okFds[1]) }
        }
        let valid = Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
        let validWritten = valid.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.write(okFds[1], base, raw.count)
        }
        #expect(validWritten == valid.count)
        _ = Darwin.close(okFds[1])
        okWriteClosed = true
        #expect(ReceiveView.readAllBytesBounded(fd: okFds[0], maxBytes: 16) == valid)
    }

    @Test("MacAppModel rejects superseded QR imports, cancels tasks, skips non-TotalDrop payloads, and handles phase bounces")
    @MainActor
    func qrImportRejectsSupersededDraftEditAndPhaseBounce() {
        let suite = "app.totaldrop.mac.tests.\(UUID().uuidString)"
        let store = MacSettingsStore(suiteName: suite)
        store.resetAll()
        defer { store.resetAll() }

        let model = MacAppModel(
            bridge: MockSessionBridge(),
            settingsStore: store,
            preferredLanguages: ["en-US"],
            numericLocale: "en_US"
        )

        // Overlapping imports: B wins, A's task is cancelled, stale A (success or failure) is ignored.
        let genA = model.beginQRImport()
        let taskA = Task<Void, Never> {
            try? await Task.sleep(for: .seconds(10))
        }
        model.registerQRImportTask(taskA, generation: genA)
        let genB = model.beginQRImport()
        #expect(taskA.isCancelled)
        #expect(model.completeQRImport(generation: genB, payloads: ["https://example.com", "totaldrop://r/9-harbor-rocket"]))
        #expect(model.receiveInputCode == "9-harbor-rocket")
        #expect(model.transientBanner == nil)

        #expect(!model.completeQRImport(generation: genA, payloads: ["7-harbor-rocket"]))
        #expect(model.receiveInputCode == "9-harbor-rocket")
        #expect(!model.completeQRImport(generation: genA, payloads: []))
        #expect(model.transientBanner == nil)

        // Registering a task for an already-stale generation cancels it immediately.
        let staleTask = Task<Void, Never> {
            try? await Task.sleep(for: .seconds(10))
        }
        model.registerQRImportTask(staleTask, generation: genA)
        #expect(staleTask.isCancelled)

        // Each token is single-use.
        #expect(!model.completeQRImport(generation: genB, payloads: ["7-harbor-rocket"]))
        #expect(model.receiveInputCode == "9-harbor-rocket")

        // Editing the draft invalidates and cancels an in-flight QR decode.
        let genC = model.beginQRImport()
        let taskC = Task<Void, Never> {
            try? await Task.sleep(for: .seconds(10))
        }
        model.registerQRImportTask(taskC, generation: genC)
        model.receiveInputCode = "7-harbor-rocket"
        #expect(taskC.isCancelled)
        #expect(!model.completeQRImport(generation: genC, payloads: ["9-harbor-rocket"]))
        #expect(model.receiveInputCode == "7-harbor-rocket")

        // Leaving and returning to idle invalidates an in-flight QR decode.
        let genD = model.beginQRImport()
        model.phase = .connecting(code: "7-harbor-rocket")
        model.phase = .idle
        #expect(!model.completeQRImport(generation: genD, payloads: ["9-harbor-rocket"]))
        #expect(model.receiveInputCode == "7-harbor-rocket")

        // Explicit invalidation (e.g., empty Paste or unsupported drop) preserves the banner.
        let genE = model.beginQRImport()
        model.invalidateQRImports()
        model.transientBanner = "empty"
        #expect(!model.completeQRImport(generation: genE, payloads: ["9-harbor-rocket"]))
        #expect(model.receiveInputCode == "7-harbor-rocket")
        #expect(model.transientBanner == "empty")

        // Starting a new QR import clears any prior banner so repeated failures re-announce in VoiceOver.
        let genF = model.beginQRImport()
        #expect(model.transientBanner == nil)
        model.invalidateQRImports()
        #expect(!model.completeQRImport(generation: genF, payloads: ["9-harbor-rocket"]))

        taskA.cancel()
        staleTask.cancel()
        taskC.cancel()
    }

    @Test("ReceiveView validates QR pixel bounds before Vision (accepts 24 MP / 6K, rejects bombs)")
    func receiveViewRejectsHugePixelDimensionsBeforeVision() throws {
        // Real compressed PNGs (including IDAT) so ImageIO actually parses header dimensions
        // instead of failing early on a truncated file.
        let bombPNG = try #require(Self.makeBlankGrayPNG(width: 12_000, height: 12_000))
        #expect(bombPNG.count < 1_000_000)
        let bombDims = try #require(Self.readImageDimensions(from: bombPNG))
        #expect(bombDims.width == 12_000 && bombDims.height == 12_000)
        #expect(!ReceiveView.validateQRImageDimensions(data: bombPNG))
        #expect(ReceiveView.decodeQRPayloads(from: bombPNG).isEmpty)

        // Exact boundary and overflow guard.
        let tallInvalid = try #require(Self.makeBlankGrayPNG(width: 1, height: 9_000))
        let tallDims = try #require(Self.readImageDimensions(from: tallInvalid))
        #expect(tallDims.width == 1 && tallDims.height == 9_000)
        #expect(!ReceiveView.validateQRImageDimensions(data: tallInvalid))

        let iphone24MP = try #require(Self.makeBlankGrayPNG(width: 5_712, height: 4_284))
        let iphoneDims = try #require(Self.readImageDimensions(from: iphone24MP))
        #expect(iphoneDims.width == 5_712 && iphoneDims.height == 4_284)
        #expect(ReceiveView.validateQRImageDimensions(data: iphone24MP))

        let screenshot6K = try #require(Self.makeBlankGrayPNG(width: 6_016, height: 3_384))
        let screenshotDims = try #require(Self.readImageDimensions(from: screenshot6K))
        #expect(screenshotDims.width == 6_016 && screenshotDims.height == 3_384)
        #expect(ReceiveView.validateQRImageDimensions(data: screenshot6K))

        try autoreleasepool {
            let photo48MP = try #require(Self.makeBlankWhitePNG(width: 8_064, height: 6_048))
            let photo48MPDims = try #require(Self.readImageDimensions(from: photo48MP))
            #expect(photo48MPDims.width == 8_064 && photo48MPDims.height == 6_048)
            #expect(ReceiveView.validateQRImageDimensions(data: photo48MP))
        }

        let overPixels = try #require(Self.makeBlankGrayPNG(width: 8_000, height: 8_000))
        let overDims = try #require(Self.readImageDimensions(from: overPixels))
        #expect(overDims.width == 8_000 && overDims.height == 8_000)
        #expect(!ReceiveView.validateQRImageDimensions(data: overPixels))

        let emptyData = Data()
        #expect(!ReceiveView.validateQRImageDimensions(data: emptyData))
    }

    @Test("ReceiveView decodes single QR, selects TotalDrop QR among multiple codes, and handles blank images")
    @MainActor
    func receiveViewDecodesRealCoreImageQRCodes() throws {
        let singleQR = try #require(Self.makeQRPNG(payload: "totaldrop://r/7-harbor-rocket"))
        #expect(ReceiveView.validateQRImageDimensions(data: singleQR))
        let singlePayloads = ReceiveView.decodeQRPayloads(from: singleQR)
        #expect(singlePayloads.contains("totaldrop://r/7-harbor-rocket"))

        let dualQR = try #require(
            Self.makeDualQRPNG(leftPayload: "https://example.com/not-totaldrop", rightPayload: "totaldrop://r/9-harbor-rocket")
        )
        let dualPayloads = ReceiveView.decodeQRPayloads(from: dualQR)
        #expect(dualPayloads.count >= 2)
        #expect(dualPayloads.contains("totaldrop://r/9-harbor-rocket"))

        let blankPNG = try #require(Self.makeBlankWhitePNG(width: 256, height: 256))
        #expect(ReceiveView.decodeQRPayloads(from: blankPNG).isEmpty)

        let suite = "app.totaldrop.mac.tests.\(UUID().uuidString)"
        let store = MacSettingsStore(suiteName: suite)
        store.resetAll()
        defer { store.resetAll() }
        let model = MacAppModel(
            bridge: MockSessionBridge(),
            settingsStore: store,
            preferredLanguages: ["en-US"],
            numericLocale: "en_US"
        )
        let genDual = model.beginQRImport()
        #expect(model.completeQRImport(generation: genDual, payloads: dualPayloads))
        #expect(model.receiveInputCode == "9-harbor-rocket")
        #expect(model.transientBanner == nil)

        let genBlank = model.beginQRImport()
        #expect(!model.completeQRImport(generation: genBlank, payloads: []))
        #expect(model.transientBanner == model.t("receiveQrNotFound", fallback: "There is no TotalDrop code in that image."))
    }

    @Test("MacAppModel re-announces identical repeated banners for VoiceOver without announcing clears")
    @MainActor
    func repeatedTransientBannerReannouncesInVoiceOver() {
        let suite = "app.totaldrop.mac.tests.\(UUID().uuidString)"
        let store = MacSettingsStore(suiteName: suite)
        store.resetAll()
        defer { store.resetAll() }

        var announcements: [String] = []
        let model = MacAppModel(
            bridge: MockSessionBridge(),
            settingsStore: store,
            preferredLanguages: ["en-US"],
            numericLocale: "en_US",
            announceBanner: { announcements.append($0) }
        )

        let qrNotFound = model.t("receiveQrNotFound", fallback: "There is no TotalDrop code in that image.")
        model.transientBanner = qrNotFound
        model.transientBanner = qrNotFound
        #expect(announcements == [qrNotFound, qrNotFound])

        let emptyClipboard = model.t("sendClipboardEmpty", fallback: "The clipboard holds no text.")
        model.transientBanner = emptyClipboard
        model.transientBanner = emptyClipboard
        #expect(announcements == [qrNotFound, qrNotFound, emptyClipboard, emptyClipboard])

        model.transientBanner = nil
        model.transientBanner = ""
        #expect(announcements.count == 4)

        let gen = model.beginQRImport()
        #expect(model.transientBanner == nil)
        #expect(announcements.count == 4)
        #expect(!model.completeQRImport(generation: gen, payloads: []))
        #expect(announcements.count == 5)
        #expect(announcements.last == qrNotFound)
    }

    @Test("ReceiveView scales QR pixel budget down for 16-bit and 32-bit float images")
    func receiveViewEnforcesBitDepthPixelBudget() throws {
        // 16-bit grayscale PNG: bytesPerSample = 2 -> effective cap = maxPixels / 2.
        let small16 = try #require(Self.makeBlankGrayPNG(width: 256, height: 256, bitsPerComponent: 16))
        let small16Meta = try #require(Self.readImageMetadata(from: small16))
        #expect(small16Meta.depth == 16)
        #expect(ReceiveView.validateQRImageDimensions(data: small16))

        let exact16 = try #require(Self.makeBlankGrayPNG(width: 500, height: 500, bitsPerComponent: 16))
        let exact16Meta = try #require(Self.readImageMetadata(from: exact16))
        #expect(exact16Meta.width == 500 && exact16Meta.height == 500 && exact16Meta.depth == 16)
        #expect(ReceiveView.validateQRImageDimensions(data: exact16, maxPixels: 500_000))

        let over16 = try #require(Self.makeBlankGrayPNG(width: 501, height: 500, bitsPerComponent: 16))
        let over16Meta = try #require(Self.readImageMetadata(from: over16))
        #expect(over16Meta.width == 501 && over16Meta.height == 500 && over16Meta.depth == 16)
        #expect(!ReceiveView.validateQRImageDimensions(data: over16, maxPixels: 500_000))

        try autoreleasepool {
            let highRes16 = try #require(Self.makeBlankGrayPNG(width: 8_192, height: 6_103, bitsPerComponent: 16))
            let highRes16Meta = try #require(Self.readImageMetadata(from: highRes16))
            #expect(highRes16Meta.width == 8_192 && highRes16Meta.height == 6_103 && highRes16Meta.depth == 16)
            #expect(!ReceiveView.validateQRImageDimensions(data: highRes16))
            #expect(ReceiveView.decodeQRPayloads(from: highRes16).isEmpty)
        }

        // 32-bit float grayscale TIFF: bytesPerSample = 4 -> effective cap = maxPixels / 4.
        let smallFloat32 = try #require(Self.makeBlankGrayFloat32TIFF(width: 256, height: 256))
        let smallFloat32Meta = try #require(Self.readImageMetadata(from: smallFloat32))
        #expect(smallFloat32Meta.depth == 32)
        #expect(ReceiveView.validateQRImageDimensions(data: smallFloat32))

        let overFloat32 = try #require(Self.makeBlankGrayFloat32TIFF(width: 400, height: 400))
        let overFloat32Meta = try #require(Self.readImageMetadata(from: overFloat32))
        #expect(overFloat32Meta.width == 400 && overFloat32Meta.height == 400 && overFloat32Meta.depth == 32)
        #expect(!ReceiveView.validateQRImageDimensions(data: overFloat32, maxPixels: 500_000))
    }

    private static func readImageDimensions(from data: Data) -> (width: Int, height: Int)? {
        guard let meta = readImageMetadata(from: data) else { return nil }
        return (width: meta.width, height: meta.height)
    }

    private static func readImageMetadata(from data: Data) -> (width: Int, height: Int, depth: Int?)? {
        let sourceOptions: [CFString: Any] = [
            kCGImageSourceShouldCache: false,
            kCGImageSourceShouldCacheImmediately: false,
        ]
        guard let source = CGImageSourceCreateWithData(data as CFData, sourceOptions as CFDictionary),
              CGImageSourceGetCount(source) > 0,
              let properties = CGImageSourceCopyPropertiesAtIndex(
                  source,
                  0,
                  sourceOptions as CFDictionary
              ) as? [CFString: Any],
              let width = (properties[kCGImagePropertyPixelWidth] as? NSNumber)?.intValue,
              let height = (properties[kCGImagePropertyPixelHeight] as? NSNumber)?.intValue
        else {
            return nil
        }
        let depth = (properties[kCGImagePropertyDepth] as? NSNumber)?.intValue
        return (width: width, height: height, depth: depth)
    }

    private static func makeBlankGrayPNG(width: Int, height: Int, bitsPerComponent: Int = 8) -> Data? {
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: bitsPerComponent,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceGray(),
            bitmapInfo: CGImageAlphaInfo.none.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(gray: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        return ctx.makeImage().flatMap { encodeCGImage($0, as: UTType.png.identifier as CFString) }
    }

    private static func makeBlankGrayFloat32TIFF(width: Int, height: Int) -> Data? {
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 32,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceGray(),
            bitmapInfo: CGBitmapInfo.floatComponents.rawValue | CGImageAlphaInfo.none.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(gray: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        return ctx.makeImage().flatMap { encodeCGImage($0, as: UTType.tiff.identifier as CFString) }
    }

    private static func encodeCGImageAsPNG(_ image: CGImage) -> Data? {
        encodeCGImage(image, as: UTType.png.identifier as CFString)
    }

    private static func encodeCGImage(_ image: CGImage, as typeIdentifier: CFString) -> Data? {
        let data = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(
            data,
            typeIdentifier,
            1,
            nil
        ) else {
            return nil
        }
        CGImageDestinationAddImage(dest, image, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return data as Data
    }

    private static func makeQRImage(payload: String) -> CGImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(payload.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let raw = filter.outputImage else { return nil }
        return CIContext().createCGImage(raw, from: raw.extent)
    }

    private static func makeQRPNG(payload: String) -> Data? {
        guard let qr = makeQRImage(payload: payload) else { return nil }
        let scale = 8
        let margin = 32
        let qrWidth = qr.width * scale
        let qrHeight = qr.height * scale
        let width = qrWidth + margin * 2
        let height = qrHeight + margin * 2
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        ctx.interpolationQuality = .none
        ctx.draw(qr, in: CGRect(x: margin, y: margin, width: qrWidth, height: qrHeight))
        return ctx.makeImage().flatMap(encodeCGImageAsPNG)
    }

    private static func makeDualQRPNG(leftPayload: String, rightPayload: String) -> Data? {
        guard let left = makeQRImage(payload: leftPayload),
              let right = makeQRImage(payload: rightPayload)
        else {
            return nil
        }
        let scale = 8
        let margin = 36
        let gap = 72
        let leftWidth = left.width * scale
        let leftHeight = left.height * scale
        let rightWidth = right.width * scale
        let rightHeight = right.height * scale
        let width = margin + leftWidth + gap + rightWidth + margin
        let height = max(leftHeight, rightHeight) + margin * 2
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        ctx.interpolationQuality = .none
        ctx.draw(left, in: CGRect(x: margin, y: margin, width: leftWidth, height: leftHeight))
        ctx.draw(right, in: CGRect(x: margin + leftWidth + gap, y: margin, width: rightWidth, height: rightHeight))
        return ctx.makeImage().flatMap(encodeCGImageAsPNG)
    }

    @Test("ReceiveView rejects SVG/PDF/ICNS/ICO, multi-frame images, RGBA byte-budget bombs, and oversized QR payloads (M-06)")
    func receiveViewRejectsVectorsMultiFrameRGBABombsAndHugePayloads() throws {
        // Explicit raster allowlist rejects .svg, .pdf, .icns, .ico.
        let svgURL = URL(fileURLWithPath: "/tmp/code.svg", isDirectory: false)
        let icnsURL = URL(fileURLWithPath: "/tmp/icon.icns", isDirectory: false)
        let icoURL = URL(fileURLWithPath: "/tmp/favicon.ico", isDirectory: false)
        let pdfURL = URL(fileURLWithPath: "/tmp/doc.pdf", isDirectory: false)
        let webpURL = URL(fileURLWithPath: "/tmp/code.webp", isDirectory: false)
        #expect(ReceiveView.firstSupportedQRImageURL(from: [svgURL, icnsURL, icoURL, pdfURL]) == nil)
        #expect(ReceiveView.firstSupportedQRImageURL(from: [svgURL, webpURL]) == webpURL)

        // Multi-frame animated GIF and multi-page TIFF are rejected (CGImageSourceGetCount != 1).
        let multiFrameGIF = try #require(Self.makeTwoFrameImage(as: UTType.gif.identifier as CFString))
        #expect(!ReceiveView.validateQRImageDimensions(data: multiFrameGIF))
        #expect(ReceiveView.decodeQRPayloads(from: multiFrameGIF).isEmpty)

        let multiPageTIFF = try #require(Self.makeTwoFrameImage(as: UTType.tiff.identifier as CFString))
        #expect(!ReceiveView.validateQRImageDimensions(data: multiPageTIFF))

        // Channel-aware byte budget rejects 16-bit RGBA PNG exceeding maxDecodedBytes even when pixelCount * bytesPerSample <= maxPixels.
        let rgba16 = try #require(Self.makeBlankRGBA16PNG(width: 200, height: 200))
        // 200 * 200 = 40,000 px; bytesPerSample = 2 -> weightedPixels = 80,000; 4 channels -> 320,000 bytes.
        #expect(ReceiveView.validateQRImageDimensions(data: rgba16, maxPixels: 100_000, maxDecodedBytes: 320_000))
        #expect(!ReceiveView.validateQRImageDimensions(data: rgba16, maxPixels: 100_000, maxDecodedBytes: 319_999))

        // Oversized QR payloads (> 4 KiB) are filtered out.
        let okPayload = "totaldrop://r/7-harbor-rocket"
        let hugePayload = String(repeating: "A", count: ReceiveView.maxQRPayloadBytes + 1)
        #expect(ReceiveView.filterQRPayloads([okPayload, hugePayload, ""]) == [okPayload])
    }

    private static func makeTwoFrameImage(as typeIdentifier: CFString) -> Data? {
        guard let ctx = CGContext(
            data: nil,
            width: 32,
            height: 32,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ),
        let frame = ctx.makeImage()
        else {
            return nil
        }
        let data = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(data, typeIdentifier, 2, nil) else {
            return nil
        }
        CGImageDestinationAddImage(dest, frame, nil)
        CGImageDestinationAddImage(dest, frame, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return data as Data
    }

    private static func makeBlankRGBA16PNG(width: Int, height: Int) -> Data? {
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 16,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 0.5)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        return ctx.makeImage().flatMap(encodeCGImageAsPNG)
    }

    private static func makeBlankWhitePNG(width: Int, height: Int) -> Data? {
        guard let ctx = CGContext(
            data: nil,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }
        ctx.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        return ctx.makeImage().flatMap(encodeCGImageAsPNG)
    }
}
