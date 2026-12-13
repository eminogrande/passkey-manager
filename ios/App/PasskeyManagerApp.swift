import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers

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
    case loading, start, demo, locked, vault, backup, restore, identity, recovery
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
    case start, demo, verified, locked(String), vault([Account], String), identity(String), recovery(String)
}

private func web64(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "=", with: "")
}

#if DEBUG
// A dedicated launch mode for CI. No App Group, user vault, Keychain or public relay.
private func runSmoke() throws {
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
    let root = String(decoding: try asset("key", "txt"), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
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
            "relay": "wss://127.0.0.1:\(port)/demo"])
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
#endif

private func checkSample(using call: ([String: Any]) throws -> [String: Any]) throws {
    let first = web64(Data(SHA256.hash(data: Data("FILEKEY-v1/prf-input/identity".utf8))))
    let options: [String: Any] = [
        "rpId": "filekey.app", "userVerification": "required",
        "challenge": web64(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }),
        "extensions": ["prf": ["eval": ["first": first]]]
    ]
    let result = try call(["op": "get", "expectedDemo": true,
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

// Keep JSON and private material on the worker. Only explicit display values leave it.
private enum Command: Sendable {
    case status, setDemo(Bool), check, create, list, identity, recovery
    case backup(String), restore(String, String), importFile(URL)

    var reason: String? {
        switch self {
        case .status, .setDemo: return nil
        case .check: return "Check the public FileKey sample."
        case .create: return "Create a test vault on this device."
        case .list: return "View your test passkeys."
        case .identity: return "Show your Nostr public key."
        case .recovery: return "Reveal the recovery key for this vault."
        case .backup: return "Publish the encrypted vault to your chosen relay."
        case .restore: return "Restore this vault from your chosen relay."
        case .importFile: return "Import test passkeys into this vault."
        }
    }

    func perform(_ context: LAContext) throws -> ResultScreen {
        func call(_ op: String, _ fields: [String: Any] = [:]) throws -> [String: Any] {
            var request = fields
            request["op"] = op
            request["expectedDemo"] = false
            return try Vault.call(request, context: context)
        }
        func accounts(_ result: [String: Any]) throws -> [Account] {
            guard let entries = result["entries"] as? [[String: Any]] else { throw AppFailure.invalidResult }
            return try entries.map(Account.init)
        }
        switch self {
        case .status:
            if Vault.isDemo { return .demo }
            return Vault.exists ? .locked("") : .start
        case .setDemo(let enabled):
            try Vault.setDemo(enabled)
            return enabled ? .demo : .start
        case .check:
            try checkSample { try Vault.call($0, context: context) }
            return .verified
        case .create:
            _ = try call("init")
            return .locked("Vault created. Unlock it and write down the recovery key before your first backup.")
        case .list:
            return .vault(try accounts(call("list")), "")
        case .identity:
            guard let value = try call("identity")["pubkey"] as? String, value.count == 64
            else { throw AppFailure.invalidResult }
            return .identity(value)
        case .recovery:
            guard let value = try call("recovery")["root"] as? String, value.utf8.count == 43
            else { throw AppFailure.invalidResult }
            return .recovery(value)
        case .backup(let address):
            _ = try call("backup", ["relay": address])
            return .locked("The relay accepted the encrypted snapshot. Keep its address with your recovery instructions.")
        case .restore(let address, let key):
            _ = try call("restore", ["relay": address, "root": key])
            return .locked("Vault restored. Unlock and check that the latest passkeys are present.")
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
            let entries = try accounts(call("import", ["cxf": web64(data)]))
            return .vault(entries, "Imported. Check PRF support before relying on an old encrypted file.")
        }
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
    @State private var message = ""
    @State private var failure = ""
    @State private var verified = false
    @State private var context: LAContext?
    @State private var session = UUID()
    @State private var choosing = false
    @State private var confirmImport = false

    private let pine = Color(red: 0.03, green: 0.34, blue: 0.28)
    private var accent: Color { scheme == .dark ? .mint : pine }
    private var background: Color { scheme == .dark ? Color(uiColor: .systemGroupedBackground) : Color(red: 0.95, green: 0.97, blue: 0.96) }

    var body: some View {
        ZStack {
            background.ignoresSafeArea()
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 12) {
                        Image(systemName: "key.fill").font(.title3).frame(width: 42, height: 42)
                            .foregroundStyle(.white).background(pine, in: RoundedRectangle(cornerRadius: 14))
                            .accessibilityHidden(true)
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
                Image(systemName: "lock.fill").font(.largeTitle).foregroundStyle(accent)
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
            if [.vault, .backup, .identity, .recovery].contains(page) { lock() }
            if page == .restore { recovery = "" }
        }
        .confirmationDialog("Import a disposable CXF file?", isPresented: $confirmImport, titleVisibility: .visible) {
            Button("Choose file") { choosing = true }
        } message: {
            Text("The JSON file contains private keys in plain text. Sign-in-only entries cannot unlock previously encrypted files. Use test data only.")
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { selection in
            if case let .success(url) = selection, page == .vault { run(.importFile(url)) }
        }
    }

    @ViewBuilder private var content: some View {
        switch page {
        case .loading: ProgressView("Checking vault…")
        case .start:
            heading("Your passkeys", "Open the shared FileKey sample or create a test vault with its own local passkey.")
            primary("Try the FileKey demo", "play.fill") { run(.setDemo(true)) }
            group {
                action("Create test vault", "plus.circle") { run(.create) }
                Divider()
                action("Restore from Nostr", "arrow.down.circle") { navigate(.restore) }
            }
            testWarning
        case .demo:
            heading("FileKey demo", "Check the public test passkey, then try the encrypted sample in Safari.")
            note("Anyone can use this key. Only open the supplied demo file.", icon: "person.2.fill", warning: true)
            primary(verified ? "Check again" : "Check demo passkey", "checkmark.shield") { run(.check) }
            group {
                if let file = Bundle.main.url(forResource: "demo.txt", withExtension: "filekey") {
                    ShareLink(item: file) { row("Save encrypted sample", "square.and.arrow.up") }
                } else { Text("Sample missing from app bundle.").foregroundStyle(.secondary) }
                Divider()
                enableProvider
                Divider()
                openFileKey
            }
            Text("Choose Save to Files. In Settings, turn on Passkey Manager under General → AutoFill & Passwords. In FileKey, open demo.txt.filekey and select the public demo passkey.")
                .font(.footnote).foregroundStyle(.secondary)
            Button("Exit demo") { run(.setDemo(false)) }.frame(maxWidth: .infinity, minHeight: 44)
        case .locked:
            heading("Vault locked", "Verify with this device to view passkeys and manage your backup.")
            primary("Unlock vault", "lock.open") { run(.list) }
            browserSites
            testWarning
        case .vault:
            heading("Passkeys", accounts.isEmpty ? "Enable Passkey Manager in Settings, then create a disposable passkey in your browser." : "Back up after each change. This test vault locks after one minute.")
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
            browserSites
            primary("Back up to Nostr", "arrow.up.circle") { navigate(.backup) }
            group {
                action("Nostr public key", "person.crop.circle") { run(.identity) }
                Divider()
                action("Show recovery key", "key") { run(.recovery) }
                Divider()
                action("Import test CXF file", "square.and.arrow.down") { confirmImport = true }
            }
            Button("Lock vault") { lock() }.frame(maxWidth: .infinity, minHeight: 44)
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
        case .backup, .restore: relayForm
        }
    }

    private var relayForm: some View {
        let restore = page == .restore
        let address = relay.trimmingCharacters(in: .whitespacesAndNewlines)
        return VStack(alignment: .leading, spacing: 18) {
            heading(restore ? "Restore vault" : "Encrypted backup",
                    restore ? "Enter your original relay address and 43-character recovery key." :
                    "Save your recovery key first. Publishing replaces the current snapshot. Back up from one device only.")
            group {
                Text("Nostr relay").font(.subheadline.bold())
                TextField("wss://relay.example", text: $relay)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .frame(minHeight: 44)
                if restore {
                    Divider()
                    SecureField("Recovery key", text: $recovery)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().frame(minHeight: 44)
                }
            }
            note(restore ? "The relay can see your IP and public identity. It can also return an older backup." :
                    "The relay sees your IP, public identity, size and time. The encrypted snapshot may remain public indefinitely or disappear.",
                 icon: "network", warning: true)
            primary(restore ? "Restore vault" : "Publish encrypted backup",
                    restore ? "arrow.down.circle" : "arrow.up.circle") {
                guard let parts = URLComponents(string: address), parts.scheme == "wss",
                      parts.host?.isEmpty == false, parts.user == nil, parts.password == nil,
                      parts.fragment == nil else {
                    failure = "Enter a secure relay address beginning with wss://."
                    return
                }
                if restore {
                    let key = recovery.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard key.utf8.count == 43, key.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
                    else { failure = "Check all 43 characters in the recovery key."; return }
                    recovery = ""
                    run(.restore(address, key))
                } else { run(.backup(address)) }
            }
            Button("Cancel") { lock() }.frame(maxWidth: .infinity, minHeight: 44)
        }
    }

    private var testWarning: some View {
        note("Experimental build. Use disposable test data only. A device passcode is required.", icon: "flask", warning: true)
    }

    private var enableProvider: some View {
        action("Open AutoFill settings", "gearshape") {
            ASSettingsHelper.openCredentialProviderAppSettings(completionHandler: nil)
        }
    }

    private var browserSites: some View {
        group {
            enableProvider
            Divider()
            openFileKey
            Divider()
            Link(destination: URL(string: "https://app.nuri.com/")!) {
                row("Open Nuri · Empty test wallet only", "safari")
            }
        }
    }

    private var openFileKey: some View {
        Link(destination: URL(string: "https://filekey.app/web/")!) {
            row("Open FileKey", "safari")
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

    private func clear() {
        session = UUID()
        context?.invalidate()
        context = nil
        accounts.removeAll()
        value = ""
        relay = ""
        recovery = ""
        message = ""
        failure = ""
        verified = false
        confirmImport = false
        choosing = false
    }

    private func navigate(_ next: Page) { clear(); page = next }

    private func lock() {
        navigate(.loading)
        run(.status)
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
                case .verified:
                    page = .demo
                    verified = true
                    message = "Passkey verified. Its PRF matches the encrypted sample."
                case .locked(let text): page = .locked; message = text
                case .vault(let entries, let text): page = .vault; accounts = entries; message = text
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
                } else if let issue = error as? AppFailure, case .sampleMismatch = issue {
                    failure = "The demo key did not match. Check that the correct sample is bundled."
                } else if case Command.importFile = command {
                    failure = "Choose a valid, disposable CXF JSON file up to 1 MiB."
                } else {
                    failure = "Unable to finish. Check the vault and try again."
                }
            }
        }
    }
}
