import AuthenticationServices
import AVFoundation
import CryptoKit
import Foundation
import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers
import VisionKit

@main
struct PasskeyManagerApp: App {
    var body: some Scene {
        WindowGroup {
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--pm-smoke") {
                ProgressView("Checking public sample…").task {
                    do { try await Task.detached { try runSmoke() }.value }
                    catch { assertionFailure("Public demo smoke test failed") }
                }
            } else {
                ManagerScreen()
            }
            #else
            ManagerScreen()
            #endif
        }
    }
}

private enum Page: Hashable {
    case loading, start, demo, locked, vault, backup, restore, pull, identity, recovery, keys
}

// Only the sealed master key and public PRF parameters enter Files.
private struct KeyFile: FileDocument {
    static let readableContentTypes: [UTType] = [.json]
    let key: UnlockKey
    var name: String { ApplePasskey.label(key.salt) }
    init(_ key: UnlockKey) { self.key = key }
    init(configuration: ReadConfiguration) throws {
        guard let bytes = configuration.file.regularFileContents, bytes.count <= 4096
        else { throw AppFailure.invalidFile }
        key = try JSONDecoder().decode(UnlockKey.self, from: bytes)
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: try JSONEncoder().encode(key))
    }
}

private func readKey(_ url: URL, domain: String) throws -> UnlockKey {
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
    else { throw AppFailure.invalidFile }
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    guard let data = try file.read(upToCount: 4097), data.count <= 4096 else { throw AppFailure.invalidFile }
    let key = try JSONDecoder().decode(UnlockKey.self, from: data)
    guard key.domain == domain else { throw AppFailure.invalidFile }
    return key
}

private struct Account: Identifiable, Sendable {
    let id: String
    let rp: String
    let name: String
    let prf: Bool

    init(_ item: [String: Any]) throws {
        guard let identifier = item["id"] as? String,
              let domain = item["rp"] as? String,
              let label = item["name"] as? String,
              let supportsPRF = item["prf"] as? Bool else { throw AppFailure.invalidResult }
        id = identifier
        rp = domain
        name = String(String.UnicodeScalarView(label.unicodeScalars.prefix(100).filter {
            !CharacterSet.controlCharacters.contains($0)
        }))
        prf = supportsPRF
    }
}

private enum AppFailure: Error { case invalidResult, sampleMismatch, invalidFile }

private enum ResultScreen: Sendable {
    case start, demo, locked(String), vault([Account], Bool, String), identity(String), recovery(String)
}

private func web64(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "=", with: "")
}

private func masterBytes(_ key: String) throws -> Data {
    let base64 = key.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    guard key.utf8.count == 43, let data = Data(base64Encoded: base64 + "="), data.count == 32,
          web64(data).utf8.elementsEqual(key.utf8) else { throw AppFailure.invalidResult }
    return data
}

// A recovery QR carries only the key. Relay selection stays with the user.
private func recoveryQR(_ payload: String) -> String? {
    guard payload.utf8.count == 47, payload.hasPrefix("PM1:") else { return nil }
    let key = String(payload.dropFirst(4))
    guard (try? masterBytes(key)) != nil else { return nil }
    return key
}

#if DEBUG
// A dedicated launch mode for CI. No App Group, user vault, Keychain or public relay.
private func runSmoke() throws {
    try UnlockKey.selfTest()
    let directory = try FileManager.default.url(for: .documentDirectory, in: .userDomainMask,
                                                appropriateFor: nil, create: true)
    let marker = directory.appendingPathComponent("pm-smoke-ok")
    if FileManager.default.fileExists(atPath: marker.path) {
        try FileManager.default.removeItem(at: marker)
    }
    func asset(_ name: String, _ ext: String) throws -> Data {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext)
        else { throw AppFailure.sampleMismatch }
        return try Data(contentsOf: url)
    }
    let original = String(decoding: try asset("key", "txt"), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    let prf = Data(repeating: 0x51, count: 32)
    let wrap = try UnlockKey(master: masterBytes(original), domain: "vault.example.org",
                             id: Data([1]), salt: Data(repeating: 0x72, count: 32), prf: prf)
    let url = directory.appendingPathComponent("pm-test.json")
    defer { try? FileManager.default.removeItem(at: url) }
    try JSONEncoder().encode(wrap).write(to: url, options: .atomic)
    guard (try? readKey(url, domain: "different.example.org")) == nil else { throw AppFailure.sampleMismatch }
    let root = web64(try readKey(url, domain: wrap.domain).open(prf: prf))
    guard root == original, recoveryQR("PM1:" + root) == root, recoveryQR(root) == nil,
          recoveryQR("PM1:" + root + "?relay=other") == nil else { throw AppFailure.sampleMismatch }
    var blob = web64(try asset("demo", "pkv"))
    #if targetEnvironment(simulator)
    // CI may supply only a port on loopback. The signed fixture came from
    // the published Android APK's engine, using only the public demo data.
    let args = ProcessInfo.processInfo.arguments
    if let index = args.firstIndex(of: "--pm-port") {
        guard index + 1 < args.count, let port = UInt16(args[index + 1]), port > 0 else {
            throw AppFailure.sampleMismatch
        }
        let restored = try Engine.call(["op": "restore", "root": root,
            "relays": ["wss://127.0.0.1:\(port)/demo"]])
        guard let snapshot = restored["blob"] as? String, snapshot == blob else {
            throw AppFailure.sampleMismatch
        }
        blob = snapshot
    }
    #endif
    let file = try asset("demo.txt", "filekey")
    let digest = SHA256.hash(data: file).map { String(format: "%02x", $0) }.joined()
    guard digest == "1866a8ded45283f15b4b3f869ff11c74e7e4b450a96557ba9dc332e67614a4ba"
    else { throw AppFailure.sampleMismatch }
    let result = try Engine.call(["op": "list", "root": root, "blob": blob])
    guard let entries = result["entries"] as? [[String: Any]], entries.count == 1,
          entries[0]["rp"] as? String == "filekey.app", entries[0]["prf"] as? Bool == true,
          let id = entries[0]["id"] as? String, !id.isEmpty else { throw AppFailure.sampleMismatch }
    try checkSample { request in
        var req = request
        req["root"] = root
        req["blob"] = blob
        req["id"] = id
        return try Engine.call(req)
    }
    try Data("OK".utf8).write(to: marker, options: .atomic)
}

private func checkSample(using call: ([String: Any]) throws -> [String: Any]) throws {
    let first = web64(Data(SHA256.hash(data: Data("FILEKEY-v1/prf-input/identity".utf8))))
    let options: [String: Any] = [
        "rpId": "filekey.app", "userVerification": "required",
        "challenge": web64(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }),
        "extensions": ["prf": ["eval": ["first": first]]]
    ]
    let result = try call(["op": "get",
                           "origin": "https://filekey.app", "options": options])
    guard let credential = result["response"] as? [String: Any],
          let extensions = credential["clientExtensionResults"] as? [String: Any],
          let prf = extensions["prf"] as? [String: Any],
          let results = prf["results"] as? [String: Any],
          let encoded = results["first"] as? String,
          let raw = Data(base64Encoded: encoded.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + "="), raw.count == 32,
          SHA256.hash(data: raw).map({ String(format: "%02x", $0) }).joined() ==
            "5121e8499e90bec9ffcb804d67de2d383dee80dd9132913ebe07586a059b78d5"
    else { throw AppFailure.sampleMismatch }
}

#endif

// Keep JSON and private material on the worker. Only explicit display values leave it.
private enum Command: Sendable {
    case status, exitDemo, create, list, identity, recovery
    case backup([String]), restore([String], String), pull([String]), importFile(URL)

    var reason: String? {
        switch self {
        case .status, .exitDemo: return nil
        case .create: return "Create a test vault on this device."
        case .list: return "View your test passkeys."
        case .identity: return "Show your Nostr public key."
        case .recovery: return "Reveal the recovery key for this vault."
        case .backup: return "Publish this encrypted vault to Nostr."
        case .restore: return "Restore this vault from Nostr."
        case .pull: return "Fetch passkeys from the original device’s Nostr backup."
        case .importFile: return "Import test passkeys into this vault."
        }
    }

    func perform(_ context: LAContext) throws -> ResultScreen {
        func call(_ op: String, _ fields: [String: Any] = [:]) throws -> [String: Any] {
            var request = fields
            request["op"] = op
            return try Vault.call(request, context: context)
        }
        func vault(_ result: [String: Any], message: String = "") throws -> ResultScreen {
            guard let entries = result["entries"] as? [[String: Any]],
                  let restored = result["restored"] as? Bool else { throw AppFailure.invalidResult }
            return .vault(try entries.map(Account.init), restored, message)
        }
        switch self {
        case .status:
            if Vault.isDemo { return .demo }
            return Vault.exists ? .locked("") : .start
        case .exitDemo:
            try Vault.exitDemo()
            return .start
        case .create:
            _ = try call("init")
            return .locked("Vault created. Unlock it and write down the recovery key before your first backup.")
        case .list:
            return try vault(call("list"))
        case .identity:
            guard let value = try call("identity")["pubkey"] as? String, value.count == 64
            else { throw AppFailure.invalidResult }
            return .identity(value)
        case .recovery:
            guard let value = try call("recovery")["root"] as? String, value.utf8.count == 43
            else { throw AppFailure.invalidResult }
            return .recovery(value)
        case .backup(let addresses):
            let response = try call("backup", ["relays": addresses])
            guard let count = response["accepted"] as? Int, count > 0, count <= addresses.count
            else { throw AppFailure.invalidResult }
            let status = addresses.count == 1 ? "The relay accepted your backup."
                : "Backup accepted by \(count) of \(addresses.count) Nostr relays."
            return .locked(status + " Check it on your other device.")
        case .restore(let addresses, let key):
            _ = try call("restore", ["relays": addresses, "root": key])
            return .locked("Vault restored. Unlock and check that the latest passkeys are present.")
        case .pull(let addresses):
            _ = try call("pull", ["relays": addresses])
            return .locked("Checked for updates. Unlock to review your passkeys.")
        case .importFile(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
            else { throw AppFailure.invalidFile }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            let limit = 1 << 20
            guard var data = try file.read(upToCount: limit + 1), !data.isEmpty, data.count <= limit
            else { throw AppFailure.invalidFile }
            defer { data.resetBytes(in: 0..<data.count) }
            return try vault(call("import", ["cxf": web64(data)]),
                             message: "Imported. Check PRF support before relying on an old encrypted file.")
        }
    }
}

@MainActor
private struct RecoveryCamera: UIViewControllerRepresentable {
    let receive: (String?) -> Void

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var callback: ((String?) -> Void)?

        func finish(_ scanner: DataScannerViewController, _ key: String?) {
            guard let receive = callback else { return }
            callback = nil
            scanner.stopScanning()
            receive(key)
        }

        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            guard case .barcode(let code)? = items.first else { return }
            finish(scanner, code.payloadStringValue.flatMap(recoveryQR))
        }

        func dataScanner(_ scanner: DataScannerViewController,
                         becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            finish(scanner, nil)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                                recognizesMultipleItems: false)
        let handler = context.coordinator
        handler.callback = receive
        scanner.delegate = handler
        Task { @MainActor in
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            guard handler.callback != nil else { return }
            guard granted, DataScannerViewController.isAvailable else { handler.finish(scanner, nil); return }
            do { try scanner.startScanning() } catch { handler.finish(scanner, nil) }
        }
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        coordinator.callback = nil
        scanner.stopScanning()
    }
}

@MainActor
private struct ManagerScreen: View {
    @Environment(\.scenePhase) private var phase
    @Environment(\.colorScheme) private var scheme
    @State private var page = Page.loading
    @State private var accounts: [Account] = []
    @State private var value = ""
    @State private var relay = ""
    @State private var recovery = ""
    @State private var scanning = false
    @State private var scanned = false
    @State private var message = ""
    @State private var failure = ""
    @State private var restored = false
    @State private var context: LAContext?
    @State private var session = UUID()
    @State private var choosing = false
    @State private var confirmImport = false
    @State private var keyFile: KeyFile?
    @State private var keyTask: Task<Void, Never>?
    @State private var exporting = false
    private let domain = Bundle.main.object(forInfoDictionaryKey: "PMUnlockDomain") as? String ?? ""

    private let pine = Color(red: 0.03, green: 0.34, blue: 0.28)
    private var accent: Color { scheme == .dark ? .mint : pine }
    private var background: Color { scheme == .dark ? Color(uiColor: .systemGroupedBackground) : Color(red: 0.95, green: 0.97, blue: 0.96) }

    var body: some View {
        ZStack {
            background.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 12) {
                        Text("🔐").font(.largeTitle).accessibilityHidden(true)
                        Text("PASSKEY MANAGER").font(.caption.bold()).tracking(1.3).foregroundStyle(accent)
                        Spacer()
                        if context != nil { ProgressView() }
                    }
                    if !message.isEmpty { note(message, icon: "checkmark.circle.fill") }
                    if !failure.isEmpty { note(failure, icon: "exclamationmark.circle.fill", warning: true) }
                    content
                }
                .padding(24).frame(maxWidth: 580, alignment: .leading).frame(maxWidth: .infinity)
                .disabled(context != nil).id(page)
            }
            .scrollDismissesKeyboard(.interactively)
            .privacySensitive()
            if phase != .active {
                background.ignoresSafeArea()
                Text("🔐").font(.largeTitle)
            }
        }
        .tint(accent)
        .task { if page == .loading && phase == .active { run(.status) } }
        .onChange(of: phase) { _, next in
            if next == .background { clear(); page = .loading }
            if next == .active && page == .loading { run(.status) }
        }
        .task(id: session) {
            let current = session
            do { try await Task.sleep(for: .seconds(60)) } catch { return }
            guard current == session, context == nil else { return }
            if [.vault, .backup, .pull, .identity, .recovery, .keys].contains(page) { lock() }
            if page == .restore { clearRecovery() }
        }
        .sheet(isPresented: $scanning) {
            VStack {
                Text("Scan the recovery QR on your own device.").font(.headline).padding()
                RecoveryCamera { key in
                    guard scanning, page == .restore, phase != .background else { return }
                    scanning = false
                    guard let key else {
                        failure = "Could not scan a recovery QR. Try again or type the key."
                        return
                    }
                    scanned = true
                    recovery = key
                    session = UUID()
                }
                Button("Cancel") { clearRecovery() }.padding()
            }
            .privacySensitive()
            .overlay { if phase != .active { background.ignoresSafeArea() } }
        }
        .confirmationDialog("Import a disposable CXF file?", isPresented: $confirmImport, titleVisibility: .visible) {
            Button("Choose file") { choosing = true }
        } message: {
            Text("The JSON file contains private keys in plain text. Sign-in-only entries cannot unlock previously encrypted files. Use test data only.")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { selection in
            guard case let .success(url) = selection else { return }
            if page == .vault { run(.importFile(url)) }
            else if page == .keys || page == .restore { useKey(url) }
        }
        .fileExporter(isPresented: $exporting, document: keyFile, contentType: .json,
                      defaultFilename: keyFile?.name) { result in
            guard page == .keys, keyFile != nil else { return }
            keyFile = nil
            if case .success = result { message = "File saved. Check it with the matching passkey now." }
            else { failure = "File was not saved. The new passkey alone cannot restore the vault. Keep your original key." }
        }
    }

    @ViewBuilder private var content: some View {
        switch page {
        case .loading: ProgressView("Checking vault…")
        case .start:
            heading("Your passkeys", "Create a vault here, or restore one you backed up on another device.")
            primary("Create test vault", "plus.circle") { run(.create) }
            action("Restore from Nostr", "arrow.down.circle") { navigate(.restore) }
            testWarning
        case .demo:
            heading("Public demo", "Exit the old demo to create or restore your own test vault.")
            primary("Exit demo", "arrow.right.circle") { run(.exitDemo) }
        case .locked:
            heading("Vault locked", "Verify with this device to view passkeys and manage your backup.")
            primary("Unlock vault", "lock.open") { run(.list) }
            enableProvider
            testWarning
        case .vault:
            heading("Passkeys", restored
                    ? "Fetch updates here after you back up on the original device. Passkeys created or imported here stay on this device."
                    : "Enable Passkey Manager in Settings. Back up here after each change, then fetch updates on your other device.")
            if !accounts.isEmpty {
                LazyVStack(spacing: 10) {
                    ForEach(accounts) { account in
                        group {
                            HStack {
                                Text(account.rp).font(.headline)
                                Spacer()
                                Text(account.prf ? "PRF" : "Sign-in only").font(.caption.bold())
                                    .foregroundStyle(account.prf ? accent : Color.secondary)
                            }
                            Text(account.name).lineLimit(2).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            enableProvider
            if restored {
                primary("Fetch updates", "arrow.down.circle") { navigate(.pull) }
            } else {
                primary("Back up to Nostr", "arrow.up.circle") { navigate(.backup) }
            }
            group {
                action("Nostr public key", "person.crop.circle") { run(.identity) }
                Divider()
                if !domain.isEmpty {
                    action("Recovery passkeys", "person.badge.key") { navigate(.keys) }
                    Divider()
                }
                action("Show recovery key", "key") { run(.recovery) }
                Divider()
                action("Import test CXF file", "square.and.arrow.down") { confirmImport = true }
            }
            Button("Lock vault") { lock() }.frame(maxWidth: .infinity, minHeight: 44)
        case .keys:
            heading("Recovery passkeys", "Choose Apple Passwords for \(domain). Save the encrypted file in Files. Each new passkey needs its own file.")
            note("Recovery needs the matching passkey, file and a Nostr backup. Keep your original recovery key offline.", icon: "key")
            primary("Add recovery passkey", "plus.circle") { useKey(nil) }
            action("Check a saved file", "checkmark.shield") { choosing = true }
            Button("Done and lock") { lock() }
        case .identity, .recovery:
            let secret = page == .recovery
            heading(secret ? "Recovery key" : "Nostr public key",
                    secret ? "Write down all 43 characters in order. Keep this key offline." : "This identity comes from your vault passkey. No relay was contacted.")
            if secret {
                note("Anyone with this key can read your backups and sign as you. Do not share it.", icon: "eye.slash", warning: true)
            }
            group {
                Text(verbatim: value).font(.body.monospaced()).lineSpacing(6).fixedSize(horizontal: false, vertical: true)
            }
            Text("This screen locks after one minute.").font(.footnote).foregroundStyle(.secondary)
            primary("Done and lock", "lock") { lock() }
        case .backup, .restore, .pull: relayForm
        }
    }

    private var relayForm: some View {
        let publish = page == .backup
        let restore = page == .restore
        let address = relay.trimmingCharacters(in: .whitespacesAndNewlines)
        let addresses = address.isEmpty ? Vault.defaultRelays : [address]
        let buttonTitle = publish ? "Publish encrypted backup" : (restore ? "Restore vault" : "Fetch updates")
        return VStack(alignment: .leading, spacing: 18) {
            if publish {
                heading("Encrypted backup", "Write down your recovery key first. Publishing replaces your previous snapshot on the selected relays.")
            } else if restore {
                heading("Restore vault", "Scan the original device’s recovery QR or type its 43-character key. Only use a code from your own device.")
            } else {
                heading("Fetch updates", "Add passkeys from the original device’s backup. Passkeys created here stay local.")
            }
            if restore {
                group {
                    if scanned {
                        Label("Recovery key ready", systemImage: "checkmark.circle")
                        Button("Clear key") { clearRecovery() }
                    } else {
                        if DataScannerViewController.isSupported {
                            Button {
                                recovery = ""
                                failure = ""
                                session = UUID()
                                scanning = true
                            } label: {
                                row("Scan recovery QR", "qrcode.viewfinder")
                            }
                            Divider()
                        }
                        if !domain.isEmpty {
                            action("Use recovery file and passkey", "person.badge.key") { choosing = true }
                            Divider()
                        }
                        SecureField("Recovery key", text: $recovery)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().frame(minHeight: 44)
                            .onChange(of: recovery) { _, key in
                                if context == nil && !key.isEmpty { session = UUID() }
                            }
                    }
                }
            }
            group {
                Text("Nostr relays").font(.subheadline.bold())
                TextField("Optional custom wss:// relay", text: $relay)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .frame(minHeight: 44)
                Text("Leave this empty for the four defaults. Use the same selection on both devices.")
                    .font(.footnote).foregroundStyle(.secondary)
                Divider()
                Text(verbatim: addresses.joined(separator: "\n"))
                    .font(.footnote.monospaced()).fixedSize(horizontal: false, vertical: true)
            }
            note(publish
                 ? "Relays see your IP address, public key, backup size and time. The encrypted vault may remain public indefinitely or disappear."
                 : "Relays see your IP address and public key. They can withhold updates or return older backups.",
                 icon: "network", warning: true)
            primary(buttonTitle, publish ? "arrow.up.circle" : "arrow.down.circle") {
                guard Vault.validRelays(addresses) else {
                    failure = "Enter a secure wss:// relay address or leave the field empty."
                    return
                }
                if restore {
                    let key = recovery.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard key.utf8.count == 43 else { failure = "Check all 43 characters in the recovery key."; return }
                    clearRecovery()
                    run(.restore(addresses, key))
                } else if publish {
                    run(.backup(addresses))
                } else {
                    run(.pull(addresses))
                }
            }
            Button("Cancel") { lock() }.frame(maxWidth: .infinity, minHeight: 44)
        }
    }

    private var testWarning: some View {
        note("Test data only. Never use this build to protect funds. A device passcode is required.", icon: "flask", warning: true)
    }

    private var enableProvider: some View {
        action("Open AutoFill settings", "gearshape") {
            ASSettingsHelper.openCredentialProviderAppSettings(completionHandler: nil)
        }
    }

    private func heading(_ title: String, _ subtitle: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.largeTitle.bold()).tracking(-0.9)
            Text(subtitle).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func group<Content: View>(@ViewBuilder _ items: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 8, content: items)
            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 18))
    }

    private func note(_ text: String, icon: String, warning: Bool = false) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).foregroundStyle(warning ? Color.orange : accent)
            Text(text).font(.subheadline).fixedSize(horizontal: false, vertical: true)
        }
        .padding(15).frame(maxWidth: .infinity, alignment: .leading)
        .background((warning ? Color.orange : accent).opacity(0.12), in: RoundedRectangle(cornerRadius: 16))
    }

    private func primary(_ title: String, _ icon: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: icon).font(.headline)
                .padding(.horizontal, 12).padding(.vertical, 8)
                .frame(maxWidth: .infinity, minHeight: 54)
                .foregroundStyle(.white).background(pine, in: RoundedRectangle(cornerRadius: 17))
        }
    }

    private func row(_ text: String, _ icon: String) -> some View {
        HStack {
            Label(text, systemImage: icon).multilineTextAlignment(.leading)
            Spacer()
            Image(systemName: "chevron.right").font(.caption.bold()).accessibilityHidden(true)
        }
        .font(.body.weight(.medium)).foregroundStyle(accent)
        .frame(minHeight: 44).contentShape(Rectangle())
    }

    private func action(_ title: String, _ icon: String, _ handler: @escaping () -> Void) -> some View {
        Button(action: handler) { row(title, icon) }
    }

    private func clearRecovery() {
        scanning = false
        scanned = false
        recovery = ""
    }

    private func clear() {
        session = UUID()
        context?.invalidate()
        context = nil
        accounts.removeAll()
        value = ""
        relay = ""
        clearRecovery()
        message = ""
        failure = ""
        restored = false
        confirmImport = false
        keyTask?.cancel()
        keyTask = nil
        keyFile = nil
        exporting = false
        choosing = false
    }

    private func navigate(_ next: Page) { clear(); page = next }

    private func lock() {
        navigate(.loading)
        run(.status)
    }

    // A fresh restore never needs a local Keychain root. For add/check,
    // require device authentication before accessing the current master.
    private func useKey(_ url: URL?) {
        guard context == nil, !domain.isEmpty, phase != .background,
              page == .keys || (page == .restore && url != nil) else { return }
        let restore = page == .restore
        let auth = LAContext()
        let token = UUID()
        context = auth
        session = token
        failure = ""
        message = ""
        clearRecovery()
        keyTask = Task { @MainActor in
            defer {
                auth.invalidate()
                if session == token { context = nil; keyTask = nil; session = UUID() }
            }
            do {
                let apple = ApplePasskey(domain: domain)
                if let url {
                    let rp = domain
                    let key = try await Task.detached { try readKey(url, domain: rp) }.value
                    guard session == token else { return }
                    let prf = try await apple.read(id: key.id, salt: key.salt)
                    guard session == token, phase != .background else { return }
                    let recovered = try key.open(prf: prf)
                    if restore {
                        recovery = web64(recovered)
                        scanned = true
                        return
                    }
                    guard try await currentMaster(auth, token) == recovered, session == token else {
                        throw AppFailure.invalidResult
                    }
                    message = "This passkey and file recover your current master key."
                } else {
                    let salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
                    let result = try await apple.create(salt: salt)
                    guard session == token, phase != .background else { return }
                    let master = try await currentMaster(auth, token)
                    guard session == token, phase != .background else { return }
                    let key = try UnlockKey(master: master, domain: domain, id: result.id, salt: salt, prf: result.prf)
                    guard try key.open(prf: result.prf) == master else { throw AppFailure.invalidResult }
                    keyFile = KeyFile(key)
                    exporting = true
                }
            } catch {
                guard session == token else { return }
                failure = "Could not verify recovery. Choose Apple Passwords and the matching file. Keep your original key."
            }
        }
    }

    private func currentMaster(_ auth: LAContext, _ token: UUID) async throws -> Data {
        guard try await auth.evaluatePolicy(.deviceOwnerAuthentication,
                     localizedReason: "Use your vault key for passkey recovery."),
              session == token, phase != .background else { throw AppFailure.invalidResult }
        return try await Task.detached {
            guard case let .recovery(key) = try Command.recovery.perform(auth) else { throw AppFailure.invalidResult }
            return try masterBytes(key)
        }.value
    }

    private func run(_ command: Command) {
        guard context == nil, phase != .background else { return }
        let authentication = LAContext()
        let token = UUID()
        session = token
        context = authentication
        failure = ""
        message = ""
        Task { @MainActor in
            defer {
                authentication.invalidate()
                if session == token { context = nil; session = UUID() }
            }
            do {
                if let reason = command.reason {
                    let allowed = try await authentication.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
                    guard allowed else { return }
                }
                guard session == token, phase != .background else { return }
                let result = try await Task.detached(priority: .userInitiated) {
                    try command.perform(authentication)
                }.value
                guard session == token, phase != .background else { return }
                clear()
                switch result {
                case .start: page = .start
                case .demo: page = .demo
                case .locked(let text): page = .locked; message = text
                case .vault(let entries, let receiver, let text):
                    page = .vault
                    accounts = entries
                    restored = receiver
                    message = text
                case .identity(let key): page = .identity; value = key
                case .recovery(let key): page = .recovery; value = key
                }
            } catch {
                guard session == token else { return }
                if let e = error as? LAError {
                    if ![LAError.Code.userCancel, .systemCancel, .appCancel].contains(e.code) {
                        failure = "Device verification failed. Check that a passcode is set."
                    }
                } else if let e = error as? Vault.Failure {
                    failure = e.localizedDescription
                } else if [.backup, .pull, .restore].contains(page) {
                    failure = "Could not confirm the operation. Check your connection, relay selection and recovery key."
                } else if case Command.importFile = command {
                    failure = "Choose a valid, disposable CXF JSON file up to 1 MiB."
                } else {
                    failure = "Unable to finish. Check the vault and try again."
                }
            }
        }
    }
}
