// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import AppKit
import Darwin
import FinderShareHandoff
import Foundation
import UserNotifications

/// Structured outcome when consuming a single-use Finder Share handoff file.
public enum MacHandoffConsumeResult: Equatable, Sendable {
    case envelope(String)
    case empty
    case permissionDenied(path: String)
}

/// Atomic `0600` file-based handoff channel between `FinderShareExtension.appex`,
/// macOS Services, and `TotalDropMac`.
///
/// Prefers the shared App Group container (`group.app.totaldrop.mac`) only when authorized
/// by an embedded `com.apple.security.application-groups` entitlement (avoiding macOS 14+
/// App Data prompts), and falls back to per-user Application Support plus the extension
/// container path with explicit `EPERM`/`EACCES` error reporting if macOS App Data consent
/// is denied.
public final class MacHandoffStore: @unchecked Sendable {
    public static let appGroupSuiteName = "group.app.totaldrop.mac"
    public static let envelopeKey = "pendingFinderHandoffEnvelope"
    public static let legacyURLsKey = "pendingFinderShareURLs"
    public static let legacySkippedKey = "pendingFinderSkippedCount"
    /// Hard upper bound matching Rust `MAX_HANDOFF_BYTES` (`2 MiB`).
    public static let maxEnvelopeBytes: Int = 2_097_152

    private let fileURL: URL
    private let candidateReadURLs: [URL]
    private let appGroupSuite: String?
    private let lock = NSLock()

    public init(
        fileURL: URL = MacHandoffStore.defaultHandoffFileURL(),
        appGroupSuite: String? = nil,
        fallbackURLs: [URL]? = nil
    ) {
        self.fileURL = fileURL
        if let fallbackURLs {
            self.candidateReadURLs = [fileURL] + fallbackURLs
        } else if fileURL == Self.defaultHandoffFileURL() {
            var urls: [URL] = []
            if let appGroupURL = Self.appGroupHandoffFileURL(suiteName: appGroupSuite ?? Self.appGroupSuiteName) {
                urls.append(appGroupURL)
            }
            urls.append(fileURL)
            urls.append(Self.shareExtensionHandoffFileURL())
            self.candidateReadURLs = urls
        } else {
            self.candidateReadURLs = [fileURL]
        }
        self.appGroupSuite = appGroupSuite
    }

    /// App Group shared container handoff path (`group.app.totaldrop.mac/TotalDrop/handoff.json`)
    /// only when the current process carries a matching App Group entitlement (`L-19`).
    public static func appGroupHandoffFileURL(suiteName: String = MacHandoffStore.appGroupSuiteName) -> URL? {
        guard let groupRoot = FinderShareHandoffWriter.validatedAppGroupContainerURL(suiteName: suiteName) else {
            return nil
        }
        return groupRoot
            .appendingPathComponent("TotalDrop", isDirectory: true)
            .appendingPathComponent("handoff.json", isDirectory: false)
    }

    /// Canonical per-user handoff file path (`~/Library/Application Support/TotalDrop/handoff.json`).
    public static func defaultHandoffFileURL() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("TotalDrop", isDirectory: true)
            .appendingPathComponent("handoff.json", isDirectory: false)
    }

    /// Sandboxed `FinderShareExtension.appex` container handoff path read by the unsandboxed host app
    /// when no App Group provisioning profile is embedded.
    public static func shareExtensionHandoffFileURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(
                "Library/Containers/app.totaldrop.mac.FinderShareExtension/Data/Library/Application Support/TotalDrop/handoff.json",
                isDirectory: false
            )
    }

    /// Writes a Rust-encoded handoff envelope atomically with `0700` directory and
    /// owner-only `0600` file permissions using pinned `*at` (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`)
    /// + `st_uid` checks + POSIX `renameat(2)`.
    @discardableResult
    public func writeEnvelope(_ envelopeJSON: String) -> Bool {
        lock.withLock {
            FinderShareHandoffWriter.writeHandoffEnvelopeToFile(envelopeJSON, fileURL: fileURL)
        }
    }

    /// Consumes and deletes the pending handoff envelope atomically (single-use anti-replay),
    /// returning `.permissionDenied` if macOS App Data protection refuses access.
    public func consumeEnvelopeDetailed() -> MacHandoffConsumeResult {
        consumeEnvelopeDetailed(afterClaimForTesting: {})
    }

    /// Internal testing hook invoked immediately after atomically claiming the pending
    /// handoff file and before opening/unlinking it. Runs while `lock` is held, so
    /// callers must not re-enter the same `MacHandoffStore` instance from the hook.
    internal func consumeEnvelopeDetailed(
        afterClaimForTesting: () -> Void
    ) -> MacHandoffConsumeResult {
        lock.withLock {
            var deniedPath: String?
            for candidate in candidateReadURLs {
                switch Self.consumeFileBounded(at: candidate, afterClaimForTesting: afterClaimForTesting) {
                case .envelope(let text):
                    return .envelope(text)
                case .permissionDenied(let path):
                    if deniedPath == nil {
                        deniedPath = path
                    }
                case .empty:
                    continue
                }
            }
            if let deniedPath {
                return .permissionDenied(path: deniedPath)
            }
            return .empty
        }
    }

    /// Consumes and deletes the pending handoff envelope atomically (single-use anti-replay)
    /// using atomic `renameat` claim, `O_NOFOLLOW | O_CLOEXEC`, `fstat` regular-file + owner + `2 MiB` cap,
    /// and bounded reads.
    public func consumeEnvelope() -> String? {
        if case .envelope(let text) = consumeEnvelopeDetailed() {
            return text
        }
        return nil
    }

    private static func consumeFileBounded(
        at url: URL,
        afterClaimForTesting: () -> Void
    ) -> MacHandoffConsumeResult {
        let path = url.path
        let fileName = url.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
            return .empty
        }
        let dirURL = url.deletingLastPathComponent()
        let dirFd = Darwin.open(dirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if dirFd < 0 {
            let err = Darwin.errno
            if err == EPERM || err == EACCES {
                return .permissionDenied(path: path)
            }
            return .empty
        }
        defer { _ = Darwin.close(dirFd) }

        let uid = Darwin.getuid()
        var dirStat = stat()
        guard Darwin.fstat(dirFd, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == uid
        else {
            return .empty
        }

        // Sweep orphaned `.handoff-*.tmp` / `.handoff-claimed-*.tmp` files older than the TTL (`L-13`).
        _ = FinderShareHandoffWriter.sweepExpiredTempFiles(dirFd: dirFd)

        let claimedName = ".handoff-claimed-\(UUID().uuidString).tmp"

        // Single-use anti-replay + cross-process race safety: atomically claim the
        // pending handoff file strictly within the pinned `dirFd` before opening it so a newer
        // envelope published by FinderShareExtension at `fileName` is never unlinked or overwritten.
        if Darwin.renameat(dirFd, fileName, dirFd, claimedName) != 0 {
            let err = Darwin.errno
            if err == EPERM || err == EACCES {
                return .permissionDenied(path: path)
            }
            return .empty
        }

        afterClaimForTesting()

        let fd = Darwin.openat(dirFd, claimedName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0 {
            let err = Darwin.errno
            if err == ELOOP {
                // Remove symlink placed at the handoff path without following it.
                _ = Darwin.unlinkat(dirFd, claimedName, 0)
                return .empty
            }
            if err == EPERM || err == EACCES {
                // Atomically restore the unreadable entry only if no newer envelope
                // has been published at `fileName` in the meantime.
                if Darwin.renameatx_np(dirFd, claimedName, dirFd, fileName, UInt32(RENAME_EXCL)) != 0,
                   Darwin.errno == EEXIST
                {
                    if Darwin.unlinkat(dirFd, claimedName, 0) != 0,
                       Darwin.errno == EPERM || Darwin.errno == EISDIR
                    {
                        _ = Darwin.unlinkat(dirFd, claimedName, AT_REMOVEDIR)
                    }
                }
                return .permissionDenied(path: path)
            }
            _ = Darwin.unlinkat(dirFd, claimedName, 0)
            return .empty
        }
        defer {
            _ = Darwin.close(fd)
        }

        var st = stat()
        let fstatOK = Darwin.fstat(fd, &st) == 0
        guard fstatOK,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_uid == uid
        else {
            if fstatOK && (st.st_mode & S_IFMT) == S_IFDIR {
                if Darwin.unlinkat(dirFd, claimedName, AT_REMOVEDIR) != 0 {
                    _ = Darwin.renameatx_np(dirFd, claimedName, dirFd, fileName, UInt32(RENAME_EXCL))
                }
            } else {
                _ = Darwin.unlinkat(dirFd, claimedName, 0)
            }
            return .empty
        }

        if Darwin.unlinkat(dirFd, claimedName, 0) != 0 {
            let err = Darwin.errno
            if err == EPERM || err == EACCES {
                return .permissionDenied(path: path)
            }
            return .empty
        }

        guard st.st_size > 0,
              st.st_size <= Int64(maxEnvelopeBytes)
        else {
            return .empty
        }

        var data = Data()
        data.reserveCapacity(min(Int(st.st_size), maxEnvelopeBytes))
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n: Int = chunk.withUnsafeMutableBytes { buf in
                guard let basePtr = buf.baseAddress else { return -1 }
                return Darwin.read(fd, basePtr, buf.count)
            }
            if n > 0 {
                if data.count + n > maxEnvelopeBytes {
                    return .empty
                }
                data.append(contentsOf: chunk[0..<n])
            } else if n == 0 {
                break
            } else if Darwin.errno == EINTR {
                continue
            } else {
                return .empty
            }
        }

        guard !data.isEmpty,
              let text = String(data: data, encoding: .utf8),
              !text.isEmpty
        else {
            return .empty
        }
        return .envelope(text)
    }

    /// Consumes any legacy M1 `pendingFinderShareURLs` entries when an explicit App Group suite is configured.
    public func consumeLegacyURLs() -> [URL] {
        lock.withLock {
            guard let suite = appGroupSuite,
                  let defaults = UserDefaults(suiteName: suite),
                  let rawStrings = defaults.stringArray(forKey: Self.legacyURLsKey),
                  !rawStrings.isEmpty
            else {
                return []
            }
            defaults.removeObject(forKey: Self.legacyURLsKey)
            defaults.removeObject(forKey: Self.legacySkippedKey)
            return rawStrings.compactMap(URL.init(string:))
        }
    }
}

/// Privacy-hardened macOS `UNUserNotificationCenter` notification coordinator.
///
/// Always consults Rust (`totaldrop_mac_plan_notification_json`) before scheduling,
/// suppresses foreground and progress spam, never exposes received plaintext or
/// English technical error details, queues notifications arriving while the first
/// permission prompt is in flight (`L-18`), and skips `UNUserNotificationCenter.current()`
/// when running inside headless `swift test` bundles without an `.app` proxy.
@MainActor
public final class MacNotificationService {
    private enum AuthorizationState {
        case notRequested
        case requesting
        case resolved(granted: Bool)
    }

    private static let maxPendingNotifications = 8

    private let bridge: any MacBridgeProtocol
    private let isAppBundleRuntime: Bool
    private let onPlanEvaluated: (@MainActor (RustNotificationPlan) -> Void)?
    private let requestAuthorizationHandler: (@MainActor (@escaping @Sendable (Bool) -> Void) -> Void)?
    private let deliverHandler: (@MainActor (RustNotificationPlan) -> Void)?
    private var authorizationState: AuthorizationState = .notRequested
    private var pendingPlans: [RustNotificationPlan] = []

    public init(
        bridge: any MacBridgeProtocol,
        isAppBundleRuntime: Bool = Bundle.main.bundleURL.pathExtension.lowercased() == "app",
        onPlanEvaluated: (@MainActor (RustNotificationPlan) -> Void)? = nil
    ) {
        self.bridge = bridge
        self.isAppBundleRuntime = isAppBundleRuntime
        self.onPlanEvaluated = onPlanEvaluated
        self.requestAuthorizationHandler = nil
        self.deliverHandler = nil
    }

    internal init(
        bridge: any MacBridgeProtocol,
        requestAuthorization: @escaping @MainActor (@escaping @Sendable (Bool) -> Void) -> Void,
        deliver: @escaping @MainActor (RustNotificationPlan) -> Void,
        onPlanEvaluated: (@MainActor (RustNotificationPlan) -> Void)? = nil
    ) {
        self.bridge = bridge
        self.isAppBundleRuntime = true
        self.onPlanEvaluated = onPlanEvaluated
        self.requestAuthorizationHandler = requestAuthorization
        self.deliverHandler = deliver
    }

    /// Evaluates a transfer event through Rust and schedules a macOS notification if permitted.
    @discardableResult
    public func notifyIfAppropriate(
        eventKind: String,
        isSender: Bool,
        isText: Bool,
        filesFailed: UInt64 = 0,
        headline: String? = nil,
        summary: String? = nil,
        appIsActive: Bool,
        preferredLanguages: [String],
        numericLocale: String?
    ) -> RustNotificationPlan? {
        guard let plan = bridge.planNotification(
            eventKind: eventKind,
            isSender: isSender,
            isText: isText,
            filesFailed: filesFailed,
            headline: headline,
            summary: summary,
            appIsActive: appIsActive,
            preferredLanguages: preferredLanguages,
            numericLocale: numericLocale
        ) else {
            return nil
        }

        onPlanEvaluated?(plan)
        guard plan.shouldDeliver, isAppBundleRuntime else {
            return plan
        }

        switch authorizationState {
        case .notRequested:
            authorizationState = .requesting
            enqueuePendingPlan(plan)
            if let requestAuthorizationHandler {
                requestAuthorizationHandler { [weak self] granted in
                    Task { @MainActor [weak self] in
                        self?.finishAuthorization(granted: granted)
                    }
                }
            } else {
                UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] granted, _ in
                    Task { @MainActor [weak self] in
                        self?.finishAuthorization(granted: granted)
                    }
                }
            }
        case .requesting:
            enqueuePendingPlan(plan)
        case .resolved:
            deliverPlanWhenAuthorized(plan)
        }
        return plan
    }

    private func enqueuePendingPlan(_ plan: RustNotificationPlan) {
        if pendingPlans.count >= Self.maxPendingNotifications {
            pendingPlans.removeFirst()
        }
        pendingPlans.append(plan)
    }

    private func finishAuthorization(granted: Bool) {
        authorizationState = .resolved(granted: granted)
        let queued = pendingPlans
        pendingPlans.removeAll()
        guard granted else { return }
        for plan in queued {
            deliverPlan(plan)
        }
    }

    private func deliverPlanWhenAuthorized(_ plan: RustNotificationPlan) {
        if let deliverHandler {
            if case .resolved(granted: true) = authorizationState {
                deliverHandler(plan)
            }
            return
        }
        let identifier = plan.identifier
        let title = plan.title
        let body = plan.body
        UNUserNotificationCenter.current().getNotificationSettings { @Sendable settings in
            switch settings.authorizationStatus {
            case .authorized, .provisional, .ephemeral:
                Self.postLiveNotification(identifier: identifier, title: title, body: body)
            default:
                break
            }
        }
    }

    private func deliverPlan(_ plan: RustNotificationPlan) {
        if let deliverHandler {
            deliverHandler(plan)
            return
        }
        Self.postLiveNotification(identifier: plan.identifier, title: plan.title, body: plan.body)
    }

    private nonisolated static func postLiveNotification(
        identifier: String,
        title: String,
        body: String
    ) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: identifier,
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}

/// macOS Services provider (`NSServices` in `Info.plist`) enabling right-click
/// "Send with TotalDrop" in Finder and selected text in any macOS app.
@MainActor
public final class TotalDropServicesProvider: NSObject {
    private enum PendingItem {
        case files([URL])
        case text(String)
        case oversizedText
    }

    private weak var model: MacAppModel?
    private var pendingItems: [PendingItem] = []
    private var onShowMainWindow: (@MainActor () -> Void)?
    private let activateApp: @MainActor () -> Void

    public init(
        model: MacAppModel?,
        activateApp: @escaping @MainActor () -> Void = { NSApplication.shared.activate() }
    ) {
        self.model = model
        self.activateApp = activateApp
        super.init()
    }

    public func setShowMainWindowHandler(_ handler: (@MainActor () -> Void)?) {
        onShowMainWindow = handler
    }

    public func attach(model: MacAppModel, drainPending: Bool = true) {
        self.model = model
        guard drainPending, !pendingItems.isEmpty else { return }
        let queued = pendingItems
        pendingItems.removeAll()
        for item in queued {
            switch item {
            case .files(let urls):
                model.handleExternalFileURLs(urls, verifyOnDisk: true)
            case .text(let rawText):
                model.handleExternalSharedText(rawText)
            case .oversizedText:
                model.reportOversizedExternalText()
            }
        }
        presentMainWindow()
    }

    private func presentMainWindow() {
        onShowMainWindow?()
        activateApp()
    }

    /// Handles Finder / file-selection Services (`public.file-url`).
    @objc
    public func sendFilesFromService(
        _ pboard: NSPasteboard,
        userData: String?,
        error: AutoreleasingUnsafeMutablePointer<NSString?>
    ) {
        _ = userData
        _ = error
        let options: [NSPasteboard.ReadingOptionKey: Any] = [.urlReadingFileURLsOnly: true]
        guard let urls = pboard.readObjects(forClasses: [NSURL.self], options: options) as? [URL],
              !urls.isEmpty
        else {
            return
        }
        if let model {
            model.handleExternalFileURLs(urls, verifyOnDisk: true)
            presentMainWindow()
        } else {
            pendingItems.append(.files(urls))
        }
    }

    /// Handles selected-text Services (`public.utf8-plain-text`), enforcing `MAX_TEXT`
    /// before queuing or forwarding to Rust FFI (`L-14`).
    @objc
    public func sendTextFromService(
        _ pboard: NSPasteboard,
        userData: String?,
        error: AutoreleasingUnsafeMutablePointer<NSString?>
    ) {
        _ = userData
        _ = error
        guard let rawText = pboard.string(forType: .string), !rawText.isEmpty else {
            return
        }
        if rawText.utf8.count > MacAppModel.maxTextBytes {
            if let model {
                model.reportOversizedExternalText()
                presentMainWindow()
            } else {
                pendingItems.append(.oversizedText)
            }
            return
        }
        if let model {
            model.handleExternalSharedText(rawText)
            presentMainWindow()
        } else {
            pendingItems.append(.text(rawText))
        }
    }
}

/// Native macOS `NSApplicationDelegate` coordinating Dock drops, Finder Services,
/// handoff consumption, and Rust-enforced graceful quit confirmation.
@MainActor
public final class TotalDropAppDelegate: NSObject, NSApplicationDelegate {
    private var servicesProvider: TotalDropServicesProvider?
    private weak var model: MacAppModel?
    private var pendingLaunchURLs: [URL] = []
    private var openWindowHandler: (@MainActor () -> Void)?
    private var activateAppHandler: @MainActor () -> Void = { NSApplication.shared.activate() }

    public func setMainWindowOpener(_ handler: (@MainActor () -> Void)?) {
        openWindowHandler = handler
        ensureServicesProvider().setShowMainWindowHandler { [weak self] in
            self?.showMainWindow()
        }
    }

    public func setActivateAppHandlerForTesting(_ handler: @escaping @MainActor () -> Void) {
        activateAppHandler = handler
        ensureServicesProvider().setShowMainWindowHandler { [weak self] in
            self?.showMainWindow()
        }
    }

    public func showMainWindow() {
        if let openWindowHandler {
            openWindowHandler()
        } else if let existing = NSApplication.shared.windows.first(where: { $0.canBecomeMain && !$0.isMiniaturized }) {
            existing.makeKeyAndOrderFront(nil)
        } else if let minimized = NSApplication.shared.windows.first(where: { $0.canBecomeMain }) {
            minimized.deminiaturize(nil)
            minimized.makeKeyAndOrderFront(nil)
        }
        activateAppHandler()
    }

    private func ensureServicesProvider() -> TotalDropServicesProvider {
        if let existing = servicesProvider {
            return existing
        }
        let created = TotalDropServicesProvider(
            model: model,
            activateApp: { [weak self] in
                self?.activateAppHandler()
            }
        )
        created.setShowMainWindowHandler { [weak self] in
            self?.showMainWindow()
        }
        servicesProvider = created
        return created
    }

    public func attach(model: MacAppModel) {
        self.model = model
        if !pendingLaunchURLs.isEmpty {
            let queued = pendingLaunchURLs
            pendingLaunchURLs.removeAll()
            routeOpenedURLs(queued)
        }
        ensureServicesProvider().attach(model: model, drainPending: true)
        model.ingestPendingFinderShareHandoff()
    }

    public func attachWithoutIngest(model: MacAppModel) {
        self.model = model
        ensureServicesProvider().attach(model: model, drainPending: false)
    }

    public func applicationDidFinishLaunching(_ notification: Notification) {
        _ = notification
        NSApplication.shared.servicesProvider = ensureServicesProvider()
        NSUpdateDynamicServices()
        model?.ingestPendingFinderShareHandoff()
    }

    public func application(_ application: NSApplication, open urls: [URL]) {
        _ = application
        guard !urls.isEmpty else { return }
        if model == nil {
            pendingLaunchURLs.append(contentsOf: urls)
            return
        }
        routeOpenedURLs(urls)
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model else { return .terminateNow }
        let policy = model.evaluateLifecyclePolicy()
        guard policy.confirmOnQuit else {
            model.stopActiveTransfer()
            if model.hasPendingTeardowns {
                Task { @MainActor in
                    await model.awaitPendingTeardowns()
                    sender.reply(toApplicationShouldTerminate: true)
                }
                return .terminateLater
            }
            return .terminateNow
        }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = policy.quitTitle ?? model.t("cancelTransferTitle", fallback: "Stop this transfer?")
        alert.informativeText = policy.quitBody
            ?? model.t("cancelTransferBody", fallback: "The other side will be told the transfer stopped.")
        alert.addButton(withTitle: policy.keepGoingLabel ?? model.t("keepGoing", fallback: "Keep going"))
        alert.addButton(withTitle: policy.stopLabel ?? model.t("stop", fallback: "Stop"))

        let response = alert.runModal()
        if response == .alertSecondButtonReturn {
            model.stopActiveTransfer()
            Task { @MainActor in
                await model.awaitPendingTeardowns()
                NSApplication.shared.reply(toApplicationShouldTerminate: true)
            }
            return .terminateLater
        }
        return .terminateCancel
    }

    private func routeOpenedURLs(_ urls: [URL]) {
        guard let model else { return }
        let fileURLs = urls.filter(\.isFileURL)
        let otherURLs = urls.filter { !$0.isFileURL }

        if !fileURLs.isEmpty {
            model.handleExternalFileURLs(fileURLs, verifyOnDisk: true)
            showMainWindow()
        }
        for url in otherURLs {
            model.handleIncomingURL(url)
            showMainWindow()
        }
    }
}
