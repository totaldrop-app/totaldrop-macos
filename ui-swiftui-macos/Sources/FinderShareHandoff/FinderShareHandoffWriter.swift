// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

import Darwin
import Foundation
import Security

/// Atomic `0600` handoff envelope writer shared by `FinderShareExtension`, `TotalDropMac`, and unit tests.
///
/// Prefers the App Group container only when the process carries a matching
/// `com.apple.security.application-groups` entitlement and the container exists as a
/// real user-owned directory (not a symlink); otherwise falls back to Application Support.
/// Both candidate base directories are opened with `O_NOFOLLOW` so a symlink at the final
/// path component is rejected (ancestor components are not checked).
public enum FinderShareHandoffWriter {
    /// Security application group identifier shared with the host macOS app.
    public static let appGroupIdentifier = "group.app.totaldrop.mac"

    /// Hard upper bound matching Rust `MAX_HANDOFF_BYTES` (`2 MiB`).
    public static let maxEnvelopeBytes: Int = 2_097_152

    /// Maximum age in seconds before stale `.handoff-*.tmp` / `.handoff-claimed-*.tmp` files are swept.
    public static let staleTempFileMaxAgeSeconds: TimeInterval = 300

    private static let handoffDirectoryName = "TotalDrop"
    private static let handoffFileName = "handoff.json"

    /// Returns the shared App Group container URL only when the running process holds an
    /// explicit `com.apple.security.application-groups` entitlement containing `suiteName`.
    /// Avoiding `containerURL(forSecurityApplicationGroupIdentifier:)` in unsandboxed
    /// direct-distribution builds prevents spurious macOS TCC container warnings (`L-19`).
    public static func validatedAppGroupContainerURL(
        suiteName: String = appGroupIdentifier
    ) -> URL? {
        guard hasApplicationGroupEntitlement(suiteName) else {
            return nil
        }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: suiteName)
    }

    private static func hasApplicationGroupEntitlement(_ suiteName: String) -> Bool {
        guard let task = SecTaskCreateFromSelf(nil) else {
            return false
        }
        guard let value = SecTaskCopyValueForEntitlement(
            task,
            "com.apple.security.application-groups" as CFString,
            nil
        ) else {
            return false
        }
        guard let groups = value as? [String] else {
            return false
        }
        return groups.contains(suiteName)
    }

    /// Injectable POSIX operations so `@testable` unit tests can verify cleanup
    /// on `openat`, `fchmod`, `write` (including `EINTR`), `close`, and `renameat` failures.
    struct Syscalls: Sendable {
        let openBaseDir: @Sendable (String) -> Int32
        let openDirAt: @Sendable (Int32, String) -> Int32
        let isDirectoryAt: @Sendable (Int32, String) -> Bool
        let mkdirAt: @Sendable (Int32, String, mode_t) -> Int32
        let fchmodDirAt: @Sendable (Int32, String, mode_t) -> Int32
        let fchmod: @Sendable (Int32, mode_t) -> Int32
        let openTempAt: @Sendable (Int32, String, mode_t) -> Int32
        let writeBytes: @Sendable (Int32, UnsafeRawPointer, Int) -> Int
        let lastErrno: @Sendable () -> Int32
        let closeFd: @Sendable (Int32) -> Int32
        let renameAt: @Sendable (Int32, String, String) -> Int32
        let unlinkAt: @Sendable (Int32, String) -> Int32

        static let live = Syscalls(
            openBaseDir: { path in
                let fd = Darwin.open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard fd >= 0 else { return -1 }
                var st = stat()
                guard Darwin.fstat(fd, &st) == 0,
                      (st.st_mode & S_IFMT) == S_IFDIR,
                      st.st_uid == Darwin.getuid()
                else {
                    _ = Darwin.close(fd)
                    Darwin.errno = EACCES
                    return -1
                }
                return fd
            },
            openDirAt: { parentFd, name in
                let fd = Darwin.openat(parentFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard fd >= 0 else { return -1 }
                var st = stat()
                guard Darwin.fstat(fd, &st) == 0,
                      (st.st_mode & S_IFMT) == S_IFDIR,
                      st.st_uid == Darwin.getuid()
                else {
                    _ = Darwin.close(fd)
                    Darwin.errno = EACCES
                    return -1
                }
                return fd
            },
            isDirectoryAt: { parentFd, name in
                var st = stat()
                return Darwin.fstatat(parentFd, name, &st, AT_SYMLINK_NOFOLLOW) == 0
                    && (st.st_mode & S_IFMT) == S_IFDIR
                    && st.st_uid == Darwin.getuid()
            },
            mkdirAt: { parentFd, name, mode in
                Darwin.mkdirat(parentFd, name, mode)
            },
            fchmodDirAt: { parentFd, name, mode in
                Darwin.fchmodat(parentFd, name, mode, AT_SYMLINK_NOFOLLOW)
            },
            fchmod: { fd, mode in
                Darwin.fchmod(fd, mode)
            },
            openTempAt: { dirFd, name, mode in
                Darwin.openat(dirFd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode)
            },
            writeBytes: { fd, ptr, count in
                Darwin.write(fd, ptr, count)
            },
            lastErrno: {
                Darwin.errno
            },
            closeFd: { fd in
                Darwin.close(fd)
            },
            renameAt: { dirFd, srcName, dstName in
                Darwin.renameat(dirFd, srcName, dirFd, dstName)
            },
            unlinkAt: { dirFd, name in
                Darwin.unlinkat(dirFd, name, 0)
            }
        )
    }

    /// Writes `envelopeJSON` atomically to the shared App Group container when entitled and
    /// present as a writable non-symlink directory, otherwise falls back to Application Support.
    /// Both candidate base directories are opened with `O_NOFOLLOW`, so a symlink at the
    /// final path component of either base is rejected; ancestor components are not checked
    /// (returning `false` if no valid non-symlink candidate remains).
    public static func writeHandoffEnvelope(
        _ envelopeJSON: String,
        groupContainerURL: URL? = FinderShareHandoffWriter.validatedAppGroupContainerURL(),
        appSupportURL: URL? = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
    ) -> Bool {
        writeHandoffEnvelopeReturningURL(
            envelopeJSON,
            groupContainerURL: groupContainerURL,
            appSupportURL: appSupportURL,
            syscalls: .live
        ) != nil
    }

    /// Writes `envelopeJSON` atomically and returns the destination `handoff.json` URL on success.
    /// Both candidate base directories are opened with `O_NOFOLLOW`, rejecting a symlink at the
    /// final path component; ancestor components are not checked (returning `nil` if no valid
    /// non-symlink candidate remains).
    public static func writeHandoffEnvelopeReturningURL(
        _ envelopeJSON: String,
        groupContainerURL: URL? = FinderShareHandoffWriter.validatedAppGroupContainerURL(),
        appSupportURL: URL? = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
    ) -> URL? {
        writeHandoffEnvelopeReturningURL(
            envelopeJSON,
            groupContainerURL: groupContainerURL,
            appSupportURL: appSupportURL,
            syscalls: .live
        )
    }

    /// Writes `envelopeJSON` atomically into an explicit target directory and leaf filename using
    /// `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `st_uid == getuid()`, `0700`/`0600`, and `renameat`.
    public static func writeHandoffEnvelopeToFile(
        _ envelopeJSON: String,
        fileURL: URL
    ) -> Bool {
        let data = Data(envelopeJSON.utf8)
        guard !data.isEmpty, data.count <= maxEnvelopeBytes else { return false }
        let fileName = fileURL.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
            return false
        }
        let dirURL = fileURL.deletingLastPathComponent()
        let fm = FileManager.default
        let syscalls = Syscalls.live
        var dirFd = syscalls.openBaseDir(dirURL.path)
        if dirFd < 0 {
            guard syscalls.lastErrno() == ENOENT else { return false }
            do {
                try fm.createDirectory(
                    at: dirURL,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                return false
            }
            dirFd = syscalls.openBaseDir(dirURL.path)
            guard dirFd >= 0 else { return false }
        }
        defer { _ = syscalls.closeFd(dirFd) }
        guard syscalls.fchmod(dirFd, mode_t(0o700)) == 0 else { return false }
        return writeTempAndRename(data: data, dirFd: dirFd, targetName: fileName, syscalls: syscalls)
    }

    /// Unlinks a handoff file strictly relative to a pinned user-owned parent directory descriptor
    /// without following symlinks (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` + `unlinkat`).
    public static func unlinkHandoffFileSafely(at fileURL: URL) {
        let fileName = fileURL.lastPathComponent
        guard !fileName.isEmpty, fileName != ".", fileName != "..", !fileName.contains("/") else {
            return
        }
        let dirURL = fileURL.deletingLastPathComponent()
        let dirFd = Darwin.open(dirURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFd >= 0 else { return }
        defer { _ = Darwin.close(dirFd) }

        var dirStat = stat()
        guard Darwin.fstat(dirFd, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == Darwin.getuid()
        else {
            return
        }
        _ = Darwin.unlinkat(dirFd, fileName, 0)
    }

    /// Sweeps expired `.handoff-*.tmp` and `.handoff-claimed-*.tmp` files inside `directoryURL`
    /// using `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, `fstatat(AT_SYMLINK_NOFOLLOW)`, owner checks,
    /// and `unlinkat`.
    @discardableResult
    public static func sweepExpiredTempFiles(
        in directoryURL: URL,
        maxAgeSeconds: TimeInterval = staleTempFileMaxAgeSeconds,
        now: TimeInterval = Date().timeIntervalSince1970
    ) -> Int {
        let dirFd = Darwin.open(directoryURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFd >= 0 else { return 0 }
        defer { _ = Darwin.close(dirFd) }
        return sweepExpiredTempFiles(dirFd: dirFd, maxAgeSeconds: maxAgeSeconds, now: now)
    }

    /// Directory-descriptor sweep helper for callers that already hold a pinned `dirFd`.
    @discardableResult
    public static func sweepExpiredTempFiles(
        dirFd: Int32,
        maxAgeSeconds: TimeInterval = staleTempFileMaxAgeSeconds,
        now: TimeInterval = Date().timeIntervalSince1970
    ) -> Int {
        let uid = Darwin.getuid()
        var dirStat = stat()
        guard Darwin.fstat(dirFd, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == uid
        else {
            return 0
        }
        let dupFd = Darwin.openat(dirFd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dupFd >= 0 else { return 0 }
        var dupStat = stat()
        guard Darwin.fstat(dupFd, &dupStat) == 0,
              dupStat.st_dev == dirStat.st_dev,
              dupStat.st_ino == dirStat.st_ino
        else {
            _ = Darwin.close(dupFd)
            return 0
        }
        guard let dirStream = Darwin.fdopendir(dupFd) else {
            _ = Darwin.close(dupFd)
            return 0
        }
        defer { _ = Darwin.closedir(dirStream) }

        var removed = 0
        while let entryPtr = Darwin.readdir(dirStream) {
            let nameLen = Int(entryPtr.pointee.d_namlen)
            let name = withUnsafeBytes(of: &entryPtr.pointee.d_name) { raw -> String in
                let bounded = min(nameLen, raw.count)
                return String(decoding: raw.prefix(bounded), as: UTF8.self)
            }
            guard (name.hasPrefix(".handoff-") || name.hasPrefix(".handoff-claimed-")),
                  name.hasSuffix(".tmp")
            else {
                continue
            }
            var st = stat()
            guard Darwin.fstatat(dirFd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 else {
                continue
            }
            let fileType = st.st_mode & S_IFMT
            guard (fileType == S_IFREG || fileType == S_IFLNK), st.st_uid == uid else {
                continue
            }
            let mtime = TimeInterval(st.st_mtimespec.tv_sec)
                + TimeInterval(st.st_mtimespec.tv_nsec) / 1_000_000_000.0
            if now - mtime >= maxAgeSeconds {
                if Darwin.unlinkat(dirFd, name, 0) == 0 {
                    removed += 1
                }
            }
        }
        return removed
    }

    static func writeHandoffEnvelopeReturningURL(
        _ envelopeJSON: String,
        groupContainerURL: URL?,
        appSupportURL: URL?,
        syscalls: Syscalls
    ) -> URL? {
        let data = Data(envelopeJSON.utf8)
        guard !data.isEmpty, data.count <= maxEnvelopeBytes else { return nil }

        let fm = FileManager.default
        let fallbackBase = appSupportURL
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)

        var candidates: [(url: URL, allowCreateBase: Bool)] = []
        if let groupContainerURL {
            var groupStat = stat()
            if Darwin.lstat(groupContainerURL.path, &groupStat) == 0,
               (groupStat.st_mode & S_IFMT) == S_IFDIR,
               groupStat.st_uid == Darwin.getuid(),
               Darwin.access(groupContainerURL.path, W_OK | X_OK) == 0
            {
                candidates.append((groupContainerURL, false))
            }
        }
        candidates.append((fallbackBase, true))

        for candidate in candidates {
            if let target = writeEnvelopeData(
                data,
                under: candidate.url,
                allowCreateBase: candidate.allowCreateBase,
                fileManager: fm,
                syscalls: syscalls
            ) {
                return target
            }
        }
        return nil
    }

    private static func writeEnvelopeData(
        _ data: Data,
        under base: URL,
        allowCreateBase: Bool,
        fileManager fm: FileManager,
        syscalls: Syscalls
    ) -> URL? {
        // Pin the base directory inode before creating or repairing `TotalDrop` relative to it.
        var baseFd = syscalls.openBaseDir(base.path)
        if baseFd < 0 {
            guard allowCreateBase, syscalls.lastErrno() == ENOENT else { return nil }
            do {
                try fm.createDirectory(
                    at: base,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                return nil
            }
            baseFd = syscalls.openBaseDir(base.path)
            guard baseFd >= 0 else { return nil }
        }
        defer { _ = syscalls.closeFd(baseFd) }

        // Open, create, or repair `TotalDrop` strictly relative to `baseFd` without following symlinks.
        var dirFd = syscalls.openDirAt(baseFd, handoffDirectoryName)
        if dirFd < 0 {
            let err = syscalls.lastErrno()
            if err == ENOENT {
                let created = syscalls.mkdirAt(baseFd, handoffDirectoryName, mode_t(0o700))
                if created != 0 && syscalls.lastErrno() != EEXIST {
                    return nil
                }
            } else if err == EACCES {
                // Repair user-owned non-readable directories (e.g., mode 0300) without following symlinks.
                guard syscalls.isDirectoryAt(baseFd, handoffDirectoryName),
                      syscalls.fchmodDirAt(baseFd, handoffDirectoryName, mode_t(0o700)) == 0
                else {
                    return nil
                }
            } else {
                return nil
            }
            dirFd = syscalls.openDirAt(baseFd, handoffDirectoryName)
            guard dirFd >= 0 else { return nil }
        }
        defer { _ = syscalls.closeFd(dirFd) }
        guard syscalls.fchmod(dirFd, mode_t(0o700)) == 0 else { return nil }

        guard writeTempAndRename(data: data, dirFd: dirFd, targetName: handoffFileName, syscalls: syscalls) else {
            return nil
        }

        return base
            .appendingPathComponent(handoffDirectoryName, isDirectory: true)
            .appendingPathComponent(handoffFileName, isDirectory: false)
    }

    private static func writeTempAndRename(
        data: Data,
        dirFd: Int32,
        targetName: String,
        syscalls: Syscalls
    ) -> Bool {
        // Perform temp creation, rename, and cleanup strictly via leaf names relative to `dirFd`.
        let tempName = ".handoff-\(UUID().uuidString).tmp"
        let fd = syscalls.openTempAt(dirFd, tempName, mode_t(0o600))
        guard fd >= 0 else { return false }

        guard syscalls.fchmod(fd, mode_t(0o600)) == 0 else {
            _ = syscalls.closeFd(fd)
            _ = syscalls.unlinkAt(dirFd, tempName)
            return false
        }

        var written = 0
        let writeOK = data.withUnsafeBytes { rawBuf -> Bool in
            guard let basePtr = rawBuf.baseAddress else { return false }
            while written < rawBuf.count {
                let n = syscalls.writeBytes(fd, basePtr.advanced(by: written), rawBuf.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && syscalls.lastErrno() == EINTR {
                    continue
                } else {
                    return false
                }
            }
            return true
        }
        let closeOK = syscalls.closeFd(fd) == 0
        guard writeOK && closeOK else {
            _ = syscalls.unlinkAt(dirFd, tempName)
            return false
        }
        if syscalls.renameAt(dirFd, tempName, targetName) != 0 {
            _ = syscalls.unlinkAt(dirFd, tempName)
            return false
        }
        return true
    }
}
