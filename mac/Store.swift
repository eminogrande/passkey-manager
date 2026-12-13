import Darwin
import LocalAuthentication
import Foundation
import Security

// Call load/save only after device-owner verification. Authenticate the
// ciphertext with the shared Go engine before using its contents.
enum Store {
    private enum Failure: Error { case invalid, changed, unavailable }
    private struct State: Codable {
        let slot: UUID
        let blob: String
    }

    private static func check(_ blob: String) throws {
        guard blob.utf8.count <= 1_398_102, let bytes = decode(blob),
              (48...1_048_576).contains(bytes.count), bytes.starts(with: "PMV1".utf8)
        else { throw Failure.invalid }
    }

    private static func decode(_ text: String) -> Data? {
        let padded = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            + String(repeating: "=", count: (4 - text.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: padded), encode(data) == text else { return nil }
        return data
    }

    private static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    #if SIGNED_EXCHANGE
    // Use the actual signed team, never a group supplied by a caller or by a file.
    private static func group() throws -> String {
        guard let task = SecTaskCreateFromSelf(nil),
              let team = SecTaskCopyValueForEntitlement(task, "com.apple.developer.team-identifier" as CFString, nil) as? String,
              team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil
        else { throw Failure.unavailable }
        return team + ".app.eminogrande.passkeymanager.mac.vault"
    }
    #endif

    private static func item(_ slot: UUID, _ context: LAContext) throws -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "app.eminogrande.passkeymanager.mac.root.v1",
            kSecAttrAccount as String: slot.uuidString
        ]
        #if SIGNED_EXCHANGE
        context.interactionNotAllowed = true
        query[kSecUseDataProtectionKeychain as String] = true
        query[kSecAttrAccessGroup as String] = try group()
        query[kSecAttrSynchronizable as String] = false
        query[kSecUseAuthenticationContext as String] = context
        #else
        // Keep the ad-hoc DMG on its existing private login keychain and path.
        query[kSecUseDataProtectionKeychain as String] = false
        #endif
        return query
    }

    private static func key(_ slot: UUID, _ context: LAContext) throws -> Data {
        var query = try item(slot, context)
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let bytes = result as? Data, bytes.count == 32 else { throw Failure.unavailable }
        return bytes
    }

    private static func read(_ url: URL) throws -> State? {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        if fd < 0 && errno == ENOENT { return nil }
        guard fd >= 0 else { throw Failure.unavailable }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var s = stat()
        guard fstat(fd, &s) == 0, s.st_uid == getuid(), s.st_nlink == 1,
              s.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG), s.st_mode & 0o077 == 0,
              s.st_size > 0, s.st_size <= 2 << 20,
              let bytes = try file.read(upToCount: Int(s.st_size)), bytes.count == s.st_size
        else { throw Failure.invalid }
        let state = try JSONDecoder().decode(State.self, from: bytes)
        try check(state.blob)
        return state
    }

    private static func locked<T>(_ body: (URL, State?) throws -> T) throws -> T {
        let fm = FileManager.default
        #if SIGNED_EXCHANGE
        guard let base = fm.containerURL(forSecurityApplicationGroupIdentifier: try group()) else {
            throw Failure.unavailable
        }
        let dir = base.appendingPathComponent("PasskeyManager", isDirectory: true)
        #else
        let dir = try fm.url(for: .applicationSupportDirectory, in: .userDomainMask,
                             appropriateFor: nil, create: true).appendingPathComponent("PasskeyManager")
        #endif
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        var s = stat()
        guard lstat(dir.path, &s) == 0, s.st_uid == getuid(), s.st_mode & 0o077 == 0,
              s.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else { throw Failure.unavailable }
        // Stable lock inode, independent of atomic replacement of the state file.
        let fd = Darwin.open(dir.appendingPathComponent("writer.lock").path,
                             O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
        guard fd >= 0 else { throw Failure.unavailable }
        defer { _ = Darwin.close(fd) }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw Failure.changed }
        let url = dir.appendingPathComponent("state-v1.json")
        return try body(url, read(url))
    }

    static var exists: Bool {
        // Inaccessible, busy or damaged state must never look like a fresh install.
        (try? locked { _, state in state != nil }) ?? true
    }

    static func load(context: LAContext) throws -> (root: String, blob: String) {
        try locked { _, state in
            guard let state else { throw Failure.unavailable }
            return (try encode(key(state.slot, context)), state.blob)
        }
    }

    static func save(root: String, blob: String, previous: String?, context: LAContext) throws {
        guard root.utf8.count == 43, let bytes = decode(root), bytes.count == 32 else { throw Failure.invalid }
        try check(blob)
        try locked { url, old in
            guard old?.blob == previous else { throw Failure.changed }
            let state = State(slot: old?.slot ?? UUID(), blob: blob)
            // First install adds a new slot before publishing the pointer. An
            // interruption can orphan a key, but never overwrites an existing one.
            if old == nil {
                var query = try item(state.slot, context)
                #if SIGNED_EXCHANGE
                guard let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                               .userPresence, nil) else { throw Failure.unavailable }
                query[kSecAttrAccessControl as String] = acl
                #endif
                query[kSecValueData as String] = bytes
                guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw Failure.unavailable }
            }
            guard try key(state.slot, context) == bytes else { throw Failure.changed }
            let tmp = url.deletingLastPathComponent().appendingPathComponent(UUID().uuidString).path
            let fd = Darwin.open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode_t(0o600))
            guard fd >= 0 else { throw Failure.unavailable }
            let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { _ = unlink(tmp) }
            try file.write(contentsOf: JSONEncoder().encode(state))
            try file.synchronize()
            try file.close()
            guard rename(tmp, url.path) == 0 else { throw Failure.unavailable }
        }
    }
}
