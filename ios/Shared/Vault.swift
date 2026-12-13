import Darwin
import Foundation
import LocalAuthentication
import Security

/// Shared by the app and credential provider. Call off the main thread, after
/// evaluating .deviceOwnerAuthentication. The caller owns the context lifetime.
enum Vault {
    struct Failure: LocalizedError {
        let errorDescription: String?
        fileprivate init(_ message: String) { errorDescription = message }
    }

    private static let changed = Failure("The vault changed. Please unlock it again.")
    private static let damaged = Failure("The vault is damaged. Restore your backup on a fresh installation.")
    private static let unavailable = Failure("Unlock the device and try again.")
    private static let entitlement = Failure(
        "Check that the app and provider are signed for the same App Group and that PMAppGroup matches it."
    )
    private static let maxSize = 1 << 20

    static let defaultRelays = [
        "wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net", "wss://nostr.mom"
    ]

    static func validRelays(_ relays: [String]) -> Bool {
        if relays == defaultRelays { return true }
        guard relays.count == 1, let relay = relays.first, relay.utf8.count <= 2048,
              relay.utf8.allSatisfy({ (33...126).contains($0) }),
              let url = URLComponents(string: relay), url.scheme == "wss",
              let host = url.host, host.contains("."), host.last?.isLetter == true,
              url.user == nil, url.password == nil, url.query == nil,
              url.fragment == nil else { return false }
        return true
    }

    // Only a random Keychain item identifier and authenticated ciphertext are
    // written to the shared container. A reinstall may retain old Keychain items.
    private enum State: Codable, Equatable {
        case demo
        case vault(slot: UUID, blob: Data)
    }

    private enum Secret: Codable, Equatable {
        case local(String)       // The private, app-only root passkey
        case recovery(String)    // A restored 32-byte root PRF result
    }

    private struct Storage {
        let group: String
        let directory: URL
        var file: URL { directory.appendingPathComponent("state-v1.json") }

        init() throws {
            guard let id = Bundle.main.object(forInfoDictionaryKey: "PMAppGroup") as? String,
                  id.hasPrefix("group."),
                  let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id)
            else { throw entitlement }
            group = id
            directory = base.appendingPathComponent("PasskeyManager", isDirectory: true)
        }

        func read() throws -> State? {
            let data: Data
            do {
                data = try Data(contentsOf: file)
            } catch CocoaError.fileReadNoSuchFile {
                return nil
            } catch {
                throw unavailable
            }
            guard data.count <= 2 * maxSize,
                  let state = try? JSONDecoder().decode(State.self, from: data) else { throw damaged }
            if case .vault(_, let blob) = state { try validateBlob(blob) }
            return state
        }

        // The lock has a stable inode independent of atomic file replacement.
        // Never wait for a suspended process or hold it across network or UI work.
        func replace(_ previous: State?, with next: State?, prepare: () throws -> Void = {}) throws {
            let fm = FileManager.default
            var folder = directory
            try fm.createDirectory(at: folder, withIntermediateDirectories: true,
                                   attributes: [.protectionKey: FileProtectionType.complete])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try folder.setResourceValues(values)

            let path = directory.appendingPathComponent("writer.lock").path
            let fd = Darwin.open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, mode_t(0o600))
            guard fd >= 0 else { throw unavailable }
            defer { _ = Darwin.close(fd) }
            guard flock(fd, LOCK_EX | LOCK_NB) == 0, try read() == previous else { throw changed }
            if let next = next {
                let bytes = try JSONEncoder().encode(next)
                try prepare()
                try bytes.write(to: file, options: [.atomic, .completeFileProtection])
            } else if previous != nil {
                try fm.removeItem(at: file)
            }
            guard try read() == next else { throw Failure("The vault write could not be verified.") }
        }

        // On iOS the App Group itself is a Keychain access group. Both targets
        // must have the exact same group.* entitlement, without a team prefix.
        private func item(_ slot: UUID, context: LAContext) -> [String: Any] {
            [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "passkey-manager.root.v1",
                kSecAttrAccount as String: slot.uuidString,
                kSecAttrAccessGroup as String: group,
                kSecAttrSynchronizable as String: false,
                kSecUseAuthenticationContext as String: context
            ]
        }

        private func check(_ status: OSStatus) throws {
            switch status {
            case errSecSuccess: return
            case errSecMissingEntitlement: throw entitlement
            case errSecItemNotFound:
                throw Failure("The device key is missing. Restore your backup on a fresh installation.")
            case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled: throw unavailable
            default: throw Failure("Keychain access failed. Check the device passcode and App Group signing.")
            }
        }

        func unlock(_ slot: UUID, context: LAContext) throws -> Secret {
            var query = item(slot, context: context)
            query[kSecReturnData as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            try check(SecItemCopyMatching(query as CFDictionary, &result))
            guard let bytes = result as? Data,
                  let secret = try? JSONDecoder().decode(Secret.self, from: bytes) else { throw damaged }
            return secret
        }

        func install(_ secret: Secret, blob: Data, context: LAContext) throws {
            let slot = UUID()
            guard let acl = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, nil
            ) else { throw Failure("Set a device passcode to protect the vault.") }
            var query = item(slot, context: context)
            query[kSecAttrAccessControl as String] = acl
            query[kSecValueData as String] = try JSONEncoder().encode(secret)

            // Always add a new slot. An interrupted install cannot destroy a
            // previous root or make a partial record look like a usable vault.
            try replace(nil, with: .vault(slot: slot, blob: blob)) {
                try check(SecItemAdd(query as CFDictionary, nil))
                guard try unlock(slot, context: context) == secret else { throw damaged }
            }
        }
    }

    static var isDemo: Bool {
        if case .demo? = try? Storage().read() { return true }
        return false
    }

    static var exists: Bool {
        do {
            if case .vault? = try Storage().read() { return true }
            return false
        } catch {
            // An unreadable file must never be mistaken for a fresh installation.
            return true
        }
    }

    // Allow users of the previous preview to leave its public demo.
    static func exitDemo() throws {
        try Storage().replace(.demo, with: nil)
    }

    private static func encode(_ bytes: Data) -> String {
        bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func decode(_ value: String) -> Data? {
        let padding = String(repeating: "=", count: (4 - value.utf8.count % 4) % 4)
        let s = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let bytes = Data(base64Encoded: s + padding), encode(bytes) == value else { return nil }
        return bytes
    }

    private static func validateBlob(_ blob: Data) throws {
        guard blob.count <= maxSize else { throw Failure("The vault exceeds the 1 MiB backup limit.") }
        guard blob.count >= 48, blob.starts(with: "PMV1".utf8) else { throw damaged }
    }

    private static func ciphertext(_ result: [String: Any]) throws -> Data {
        guard let value = result["blob"] as? String, let blob = decode(value) else { throw damaged }
        try validateBlob(blob)
        return blob
    }

    private static func demoKey() throws -> String {
        guard let url = Bundle.main.url(forResource: "key", withExtension: "txt"),
              let data = try? Data(contentsOf: url) else { throw Failure("Missing public demo key.") }
        let key = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard decode(key)?.count == 32 else { throw Failure("Invalid public demo key.") }
        return key
    }

    private static func requirePRF(_ response: [String: Any], options: [String: Any]) throws {
        let extensions = options["extensions"] as? [String: Any]
        let prf = extensions?["prf"] as? [String: Any]
        let entries = prf?["evalByCredential"] as? [String: Any]
        let id = response["id"] as? String ?? ""
        let eval = (entries?[id] ?? prf?["eval"]) as? [String: Any]
        guard let eval else { return }
        let results = response["clientExtensionResults"] as? [String: Any]
        let output = results?["prf"] as? [String: Any]
        let values = output?["results"] as? [String: Any]
        guard eval["first"] is String,
              let first = values?["first"] as? String, decode(first)?.count == 32 else {
            throw Failure("This passkey cannot provide the requested encryption key.")
        }
        if eval["second"] != nil {
            guard let second = values?["second"] as? String, decode(second)?.count == 32 else {
                throw Failure("The second PRF result is missing.")
            }
        }
    }

    static func call(_ req: [String: Any], context: LAContext) throws -> [String: Any] {
        let storage = try Storage()
        let before = try storage.read()
        guard let op = req["op"] as? String else { throw Failure("Missing vault operation.") }

        // Only the caller's explicit device-owner prompt may show UI. An expired
        // context must fail closed, including during a Keychain read after setup.
        let wasBlocked = context.interactionNotAllowed
        context.interactionNotAllowed = true
        defer { context.interactionNotAllowed = wasBlocked }

        // Whitelist caller fields. The Go JSON decoder also accepts case variants,
        // so never pass through arbitrary top-level root/local/blob overrides.
        var request: [String: Any] = ["op": op]
        let options = req["options"] as? [String: Any] ?? [:]
        if op == "create" || op == "get" {
            request["options"] = options
            for key in ["origin", "id", "hash"] { request[key] = req[key] }
        } else if op == "import" {
            if let cxf = req["cxf"] as? String {
                guard cxf.utf8.count <= 1_398_102 else { throw Failure("Choose a CXF file of at most 1 MiB.") }
                request["cxf"] = cxf
            } else {
                request["exchange"] = req["exchange"]
            }
        } else if op == "backup" || op == "restore" || op == "pull" {
            guard let relays = req["relays"] as? [String], validRelays(relays) else {
                throw Failure("Enter a secure wss:// relay address or leave the field empty.")
            }
            request["relays"] = relays
        }

        var restored = false
        switch before {
        case nil:
            let secret: Secret
            let initial: [String: Any]
            switch op {
            case "init":
                initial = try Engine.call(request)
                guard let local = initial["local"] as? String, !local.isEmpty else { throw damaged }
                secret = .local(local)
            case "restore":
                guard let key = req["root"] as? String, key.utf8.count == 43, decode(key)?.count == 32
                else { throw Failure("Check the 43-character recovery key.") }
                guard key != (try demoKey()) else { throw Failure("A public demo key cannot secure a vault.") }
                request["root"] = key
                initial = try Engine.call(request)
                secret = .recovery(key)
            default:
                throw Failure("Set up a vault in Passkey Manager first.")
            }
            try storage.install(secret, blob: ciphertext(initial), context: context)
            return [:]

        case .demo?:
            throw Failure("Exit public demo in Passkey Manager.")

        case .vault(let slot, let blob)?:
            guard ["list", "get", "create", "recovery", "identity", "import", "backup", "pull"].contains(op)
            else { throw Failure("This installation already has a vault.") }
            switch try storage.unlock(slot, context: context) {
            case .local(let local):
                guard op != "pull" else { throw Failure("Only restored devices can fetch updates.") }
                request["local"] = local
            case .recovery(let root):
                guard op != "backup" else { throw Failure("Publish backups from the original device.") }
                restored = true
                request["root"] = root
            }
            request["blob"] = encode(blob)
        }

        var result = try Engine.call(request)
        if op == "create" || op == "get" {
            guard let response = result["response"] as? [String: Any] else { throw damaged }
            try requirePRF(response, options: options)
        }
        if op == "list" || op == "import" { result["restored"] = restored }
        if op == "create" || op == "import" || op == "pull" {
            guard case .vault(let slot, _)? = before else { throw changed }
            let updated = try ciphertext(result)
            try storage.replace(before, with: .vault(slot: slot, blob: updated))
            result.removeValue(forKey: "blob")
        } else if try storage.read() != before {
            throw changed
        }
        return result
    }
}
