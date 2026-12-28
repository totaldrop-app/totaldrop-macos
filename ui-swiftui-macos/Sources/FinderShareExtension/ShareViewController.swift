// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import AppKit
import CTotalDropMacFFI
import Darwin
import FinderShareHandoff
import Foundation
import Observation
import SwiftUI
import UniformTypeIdentifiers

private struct ShareExtensionBundlePayload: Decodable, Sendable {
    let locale: String
    let isRtl: Bool
    let strings: [String: String]
    let textTooLongMessage: String?

    enum CodingKeys: String, CodingKey {
        case locale
        case isRtl
        case strings
        case textTooLongMessage
    }
}

private struct ShareExtensionEncodedHandoff: Decodable, Sendable {
    let ok: Bool
    let envelopeJson: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case envelopeJson = "envelope_json"
    }
}

/// Minimal Rust FFI loader used inside `FinderShareExtension.appex` so 35-language
/// localization and bounded handoff encoding stay strictly in Rust.
private enum ShareExtensionRustBridge {
    static func loadL10nBundle() -> ShareExtensionBundlePayload {
        let langs = Locale.preferredLanguages.isEmpty ? ["en"] : Locale.preferredLanguages
        let langsJSON = (try? JSONEncoder().encode(langs)).flatMap { String(data: $0, encoding: .utf8) }
            ?? "[\"en\"]"
        let numericLocale = Locale.current.identifier
        let raw = langsJSON.withCString { langsPtr in
            numericLocale.withCString { numPtr in
                takeRustString(totaldrop_mac_ui_bundle_json(langsPtr, numPtr))
            }
        }
        if let raw,
           let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(ShareExtensionBundlePayload.self, from: data)
        {
            return decoded
        }
        return ShareExtensionBundlePayload(locale: "en", isRtl: false, strings: [:], textTooLongMessage: nil)
    }

    static func encodeHandoff(
        kind: String,
        items: [String],
        text: String?,
        nowUnixSecs: UInt64
    ) -> String? {
        let itemsJSON = items.isEmpty
            ? nil
            : (try? JSONEncoder().encode(items)).flatMap { String(data: $0, encoding: .utf8) }
        let textBytes = text.map { Array($0.utf8) } ?? []
        let raw = kind.withCString { kindPtr in
            withOptionalCString(itemsJSON) { itemsPtr in
                textBytes.withUnsafeBufferPointer { textBuf in
                    if let base = textBuf.baseAddress, !textBuf.isEmpty {
                        return base.withMemoryRebound(to: CChar.self, capacity: textBuf.count) { textPtr in
                            takeRustString(
                                totaldrop_mac_encode_handoff_json(
                                    kindPtr,
                                    itemsPtr,
                                    textPtr,
                                    UInt64(textBuf.count),
                                    nil,
                                    nowUnixSecs
                                )
                            )
                        }
                    }
                    return takeRustString(
                        totaldrop_mac_encode_handoff_json(
                            kindPtr,
                            itemsPtr,
                            nil,
                            0,
                            nil,
                            nowUnixSecs
                        )
                    )
                }
            }
        }
        guard let raw,
              let data = raw.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(ShareExtensionEncodedHandoff.self, from: data),
              decoded.ok
        else {
            return nil
        }
        return decoded.envelopeJson
    }

    private static func takeRustString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
        guard let ptr else { return nil }
        defer { totaldrop_mac_string_free(ptr) }
        return String(cString: ptr)
    }

    private static func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        guard let value else { return body(nil) }
        return value.withCString(body)
    }
}

@Observable
@MainActor
private final class FinderShareSheetState {
    var fileURLs: [URL] = []
    var sharedText: String?
    var isLoading: Bool = true
    var errorMessage: String?

    var canHandOff: Bool {
        !isLoading && (!fileURLs.isEmpty || (sharedText?.isEmpty == false))
    }
}

/// Native macOS Finder Share Extension & Quick Action view controller (`NSExtensionPrincipalClass`).
///
/// Collects `public.file-url` or `public.plain-text` attachments selected in Finder
/// or any macOS app, delegates bounded envelope encoding strictly to Rust
/// (`totaldrop_mac_encode_handoff_json`), writes atomically (`0600`) to the
/// per-user handoff file (plus App Group fallback), and launches `TotalDrop.app`.
@objc(TotalDropShareViewController)
@MainActor
public final class ShareViewController: NSViewController {
    private static let maxAttachments = 10_000
    private static let maxTextBytes = 1_048_576

    private let l10n = ShareExtensionRustBridge.loadL10nBundle()
    private let sheetState = FinderShareSheetState()
    private var extractionTask: Task<Void, Never>?

    override public var nibName: NSNib.Name? {
        nil
    }

    override public func loadView() {
        let container = NSHostingView(
            rootView: FinderShareSheetView(
                state: sheetState,
                l10n: l10n,
                onSend: { [weak self] in self?.confirmAndHandOff() },
                onCancel: { [weak self] in self?.cancelExtension() }
            )
            .environment(\.layoutDirection, l10n.isRtl ? .rightToLeft : .leftToRight)
        )
        container.frame = NSRect(x: 0, y: 0, width: 440, height: 240)
        self.view = container
    }

    override public func viewDidLoad() {
        super.viewDidLoad()
        extractionTask?.cancel()
        extractionTask = Task { @MainActor [weak self] in
            await self?.extractSharedItems()
        }
    }

    override public func viewWillDisappear() {
        super.viewWillDisappear()
        extractionTask?.cancel()
        extractionTask = nil
    }

    private func extractSharedItems() async {
        defer { sheetState.isLoading = false }
        guard let items = extensionContext?.inputItems as? [NSExtensionItem] else { return }

        var collectedURLs: [URL] = []
        var collectedTexts: [String] = []
        var totalTextBytes = 0
        var textExceededLimit = false
        var tooManyAttachments = false
        var processedAttachments = 0

        for item in items {
            if Task.isCancelled { return }
            for provider in item.attachments ?? [] {
                if Task.isCancelled { return }
                if processedAttachments >= Self.maxAttachments {
                    tooManyAttachments = true
                    break
                }
                processedAttachments += 1
                if provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) {
                    if let url = await Self.loadFileURL(from: provider) {
                        collectedURLs.append(url)
                    }
                } else if collectedURLs.isEmpty,
                          !textExceededLimit,
                          provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier)
                {
                    let remaining = Self.maxTextBytes - totalTextBytes
                    switch await Self.loadBoundedPlainText(from: provider, maxBytes: remaining) {
                    case .text(let text):
                        if !text.isEmpty {
                            let sep = collectedTexts.isEmpty ? 0 : 1
                            if totalTextBytes + sep + text.utf8.count > Self.maxTextBytes {
                                textExceededLimit = true
                            } else {
                                totalTextBytes += sep + text.utf8.count
                                collectedTexts.append(text)
                            }
                        }
                    case .tooLong:
                        textExceededLimit = true
                    case .none:
                        break
                    }
                }
            }
            if tooManyAttachments {
                break
            }
        }

        if Task.isCancelled { return }
        if tooManyAttachments {
            sheetState.fileURLs = []
            sheetState.sharedText = nil
            sheetState.errorMessage = l10n.strings["sendAddFailed"]
                ?? "The files could not be added."
            return
        }
        sheetState.fileURLs = collectedURLs
        if collectedURLs.isEmpty {
            if textExceededLimit {
                sheetState.sharedText = nil
                sheetState.errorMessage = l10n.textTooLongMessage
                    ?? l10n.strings["sendAddFailed"]
                    ?? "The files could not be added."
            } else if !collectedTexts.isEmpty {
                sheetState.sharedText = collectedTexts.joined(separator: "\n")
            }
        }
    }

    private enum BoundedTextLoad: Sendable {
        case text(String)
        case tooLong
        case none
    }

    private static func loadFileURL(from provider: NSItemProvider) async -> URL? {
        await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { @Sendable item, _ in
                if let url = item as? URL, url.isFileURL {
                    continuation.resume(returning: url)
                } else if let data = item as? Data,
                          data.count <= 8_192,
                          let url = URL(dataRepresentation: data, relativeTo: nil),
                          url.isFileURL
                {
                    continuation.resume(returning: url)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private static func loadBoundedPlainText(
        from provider: NSItemProvider,
        maxBytes: Int
    ) async -> BoundedTextLoad {
        return await withCheckedContinuation { continuation in
            provider.loadItem(forTypeIdentifier: UTType.plainText.identifier, options: nil) { @Sendable item, _ in
                if let text = item as? String {
                    if text.isEmpty {
                        continuation.resume(returning: .none)
                    } else if maxBytes <= 0 || text.utf8.count > maxBytes {
                        continuation.resume(returning: .tooLong)
                    } else {
                        continuation.resume(returning: .text(text))
                    }
                } else if let data = item as? Data {
                    if data.isEmpty {
                        continuation.resume(returning: .none)
                    } else if maxBytes <= 0 || data.count > maxBytes {
                        continuation.resume(returning: .tooLong)
                    } else if let text = String(data: data, encoding: .utf8) {
                        continuation.resume(returning: .text(text))
                    } else {
                        continuation.resume(returning: .none)
                    }
                } else {
                    continuation.resume(returning: .none)
                }
            }
        }
    }

    private func confirmAndHandOff() {
        sheetState.errorMessage = nil
        let now = UInt64(max(0, Date().timeIntervalSince1970))
        let envelope: String?
        if !sheetState.fileURLs.isEmpty {
            envelope = ShareExtensionRustBridge.encodeHandoff(
                kind: "files",
                items: sheetState.fileURLs.map(\.absoluteString),
                text: nil,
                nowUnixSecs: now
            )
        } else if let text = sheetState.sharedText, !text.isEmpty {
            envelope = ShareExtensionRustBridge.encodeHandoff(
                kind: "text",
                items: [],
                text: text,
                nowUnixSecs: now
            )
        } else {
            envelope = nil
        }

        let failureMessage = l10n.strings["sendAddFailed"] ?? "The files could not be added."
        guard let envelope,
              let writtenURL = FinderShareHandoffWriter.writeHandoffEnvelopeReturningURL(envelope)
        else {
            sheetState.errorMessage = failureMessage
            return
        }
        guard let launchURL = URL(string: "totaldrop://share-handoff"),
              NSWorkspace.shared.open(launchURL)
        else {
            FinderShareHandoffWriter.unlinkHandoffFileSafely(at: writtenURL)
            sheetState.errorMessage = failureMessage
            return
        }
        extensionContext?.completeRequest(returningItems: [], completionHandler: nil)
    }

    private func cancelExtension() {
        extractionTask?.cancel()
        extractionTask = nil
        let cancelError = NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError)
        extensionContext?.cancelRequest(withError: cancelError)
    }
}

private struct FinderShareSheetView: View {
    let state: FinderShareSheetState
    let l10n: ShareExtensionBundlePayload
    let onSend: @MainActor () -> Void
    let onCancel: @MainActor () -> Void

    private func t(_ key: String, fallback: String) -> String {
        l10n.strings[key] ?? fallback
    }

    private var headerTitle: String {
        if state.fileURLs.isEmpty && (state.sharedText?.isEmpty == false) {
            return t("sendText", fallback: "Send text")
        }
        return t("sendTitle", fallback: "Send files")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "arrow.up.arrow.down.circle.fill")
                    .font(.system(size: 32))
                    .foregroundStyle(.tint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(headerTitle)
                        .font(.headline)
                        .accessibilityAddTraits(.isHeader)
                    Text(t("appTagline", fallback: "Any file, to anyone, anywhere."))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if state.isLoading {
                HStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text(t("sendPreparing", fallback: "Preparing your files…"))
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } else {
                Text(t("homeFooter", fallback: "End-to-end encrypted. No account, no email, no phone number."))
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let errorMessage = state.errorMessage, !errorMessage.isEmpty {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 8)

            HStack {
                Button(t("cancel", fallback: "Cancel"), action: onCancel)
                    .keyboardShortcut(.cancelAction)
                    .accessibilityLabel(t("cancel", fallback: "Cancel"))
                Spacer()
                Button(t("homeSendTitle", fallback: "Send"), action: onSend)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!state.canHandOff)
                    .accessibilityLabel(headerTitle)
            }
        }
        .padding(20)
        .frame(minWidth: 380, idealWidth: 440, minHeight: 200)
        .background(.regularMaterial)
    }
}
