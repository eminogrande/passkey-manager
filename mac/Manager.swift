import AppKit
import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers

@main
struct PasskeyManager: App {
    init() {
        if CommandLine.arguments.dropFirst().first == "--self-test" {
            do { try macSmoke(); exit(0) }
            catch { print("Mac fixture failed", error); exit(1) }
        }
    }

    var body: some Scene {
        Window("Passkey Manager", id: "vault") {
            VaultWindow().frame(width: 504, height: 550)
        }
        .windowResizability(.contentSize)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}

private struct Account: Identifiable, Decodable {
    let id: String
    let rp: String
    let name: String
    let prf: Bool
}

private enum Operation {
    case restore(String, URL?), unlock, fetch, importCXF(URL), export(URL)

    static let relays = ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net", "wss://nostr.mom"]
    static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static func decode(_ text: String) throws -> Data {
        let base = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: base + String(repeating: "=", count: (4 - base.count % 4) % 4)),
              encode(data) == text else { throw Engine.Failure.invalid }
        return data
    }
    static func validated(_ input: String) throws -> String {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = text.hasPrefix("PM1:") ? String(text.dropFirst(4)) : text
        guard key.utf8.count == 43, try decode(key).count == 32,
              let url = Bundle.main.url(forResource: "key", withExtension: "txt"),
              try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines) != key
        else { throw Engine.Failure.invalid }
        return key
    }
    private func read(_ url: URL) throws -> Data {
        guard url.isFileURL, try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        else { throw Engine.Failure.invalid }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        let max = 1 << 20
        guard let data = try file.read(upToCount: max + 1), (1...max).contains(data.count)
        else { throw Engine.Failure.invalid }
        return data
    }

    // Only account metadata goes to the window. Never export raw credentials.
    func perform() throws -> ([Account], String, String) {
        let root: String
        var previous: String?
        var blob: String
        var note = ""
        func response(_ request: [String: Any]) throws -> String {
            guard let next = try Engine.call(request)["blob"] as? String else { throw Engine.Failure.invalid }
            return next
        }
        if case .restore(let text, let url) = self {
            root = try Self.validated(text)
            if let url { blob = Self.encode(try read(url)) }
            else { blob = try response(["op": "restore", "root": root, "relays": Self.relays]) }
            note = "Restored. Check your accounts and public key."
        } else {
            let current = try Store.load()
            root = try Self.validated(current.root)
            previous = current.blob
            blob = current.blob
            switch self {
            case .fetch:
                blob = try response(["op": "pull", "root": root, "blob": blob, "relays": Self.relays])
                note = previous == blob ? "No new passkeys found." : "New passkeys added."
            case .importCXF(let url):
                var data = try read(url)
                defer { data.resetBytes(in: 0..<data.count) }
                blob = try response(["op": "import", "root": root, "blob": blob, "cxf": Self.encode(data)])
                note = "Imported on this Mac only. Check PRF availability."
            default: break
            }
        }
        let fields: [String: Any] = ["op": "list", "root": root, "blob": blob]
        guard let entries = try Engine.call(fields)["entries"] as? [[String: Any]],
              let pub = try Engine.call(["op": "identity", "root": root, "blob": blob])["pubkey"] as? String,
              pub.count == 64 else { throw Engine.Failure.invalid }
        let accounts = try JSONDecoder().decode([Account].self, from: JSONSerialization.data(withJSONObject: entries))
        if previous != blob { try Store.save(root: root, blob: blob, previous: previous) }
        if case .export(let url) = self {
            let data = try Self.decode(blob)
            try data.write(to: url, options: .withoutOverwriting)
            note = "Encrypted file saved. Keep your Android recovery key separate."
        }
        return (accounts, pub, note)
    }
}

@MainActor
private struct VaultWindow: View {
    @State private var exists = Store.exists
    @State private var key = ""
    @State private var scanning = false
    @State private var accounts: [Account] = []
    @State private var pub = ""
    @State private var notice = ""
    @State private var error = false
    @State private var auth: LAContext?
    @State private var token = UUID()
    @State private var confirmImport = false
    private var busy: Bool { auth != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text("🔐").font(.system(size: 34))
                VStack(alignment: .leading, spacing: 3) {
                    Text("Passkey Manager").font(.title2.bold())
                    Text("MAC PREVIEW   /   TEST DATA ONLY").font(.caption.bold()).foregroundStyle(.secondary)
                }
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                else if !pub.isEmpty { Button("Lock", systemImage: "lock") { lock() } }
            }
            Divider()
            if !pub.isEmpty { vault }
            else if exists {
                Spacer()
                Text("Vault locked").font(.title.bold())
                Text("Use Touch ID or your Mac password to view your passkeys.").foregroundStyle(.secondary)
                Button("Unlock vault") { run(.unlock) }.buttonStyle(.borderedProminent).controlSize(.large)
                Spacer()
            } else { pairing }
            if !notice.isEmpty {
                Text(verbatim: notice).font(.callout).foregroundStyle(error ? Color.orange : Color.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(28).disabled(busy).privacySensitive()
        .sheet(isPresented: $scanning) {
            Scanner { raw in
                scanning = false
                guard let raw else { return }
                if raw.hasPrefix("PM1:"), let valid = try? Operation.validated(raw) {
                    key = valid
                    notice = "Key scanned. Confirm restore below."
                    error = false
                    token = UUID()
                } else { fail("Scan the recovery QR from your Android app.") }
            }
        }
        .alert("Import a test CXF file?", isPresented: $confirmImport) {
            Button("Cancel", role: .cancel) {}
            Button("Choose file") { if let url = choose() { run(.importCXF(url)) } }
        } message: {
            Text("CXF contains unencrypted private keys. Use disposable data only. A CSV password export cannot carry passkeys.")
        }
        .task(id: token) {
            do { try await Task.sleep(for: .seconds(60)) } catch { return }
            if !busy { lock() }
        }
        .onDisappear { lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in lock() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in lock() }
    }

    @ViewBuilder private var pairing: some View {
        Text("Restore from Android").font(.title.bold())
        Text("Enable Auto backup on Android and wait for a relay to accept it. Then choose Show recovery key.").foregroundStyle(.secondary)
        Button("Scan recovery QR", systemImage: "qrcode.viewfinder") {
            key = ""; scanning = true; token = UUID()
        }.controlSize(.large)
        SecureField("Or enter your 43-character recovery key", text: $key)
            .controlSize(.large).onChange(of: key) { _, value in if !value.isEmpty { token = UUID() } }
        Text("Restore contacts four public Nostr relays. They see your IP and public key. Only scan your own device.")
            .font(.callout).foregroundStyle(.secondary)
        HStack {
            Button("Restore from Nostr") { restore(nil) }.buttonStyle(.borderedProminent)
            Button("Open encrypted PKV…") { if let url = choose() { restore(url) } }
        }.controlSize(.large).disabled(key.isEmpty)
        Spacer(minLength: 0)
    }

    @ViewBuilder private var vault: some View {
        HStack {
            Text("Passkeys · \(accounts.count)").font(.title2.bold())
            Spacer()
            Button("Fetch updates", systemImage: "arrow.clockwise") { run(.fetch) }
        }
        List(accounts) { item in
            HStack {
                VStack(alignment: .leading) {
                    Text(verbatim: item.rp).font(.headline)
                    Text(verbatim: item.name).foregroundStyle(.secondary)
                }.lineLimit(1)
                Spacer()
                Text(item.prf ? "PRF" : "Sign-in only").font(.caption.bold())
            }.padding(.vertical, 4)
        }.listStyle(.inset).overlay { if accounts.isEmpty { Text("No passkeys yet").foregroundStyle(.secondary) } }
        VStack(alignment: .leading, spacing: 4) {
            Text("Nostr public key").font(.caption.bold())
            Text(verbatim: pub).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
        }
        HStack {
            Button("Export encrypted PKV…") {
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "PasskeyManager.pkv"
                if panel.runModal() == .OK, let url = panel.url { run(.export(url)) }
            }
            Button("Import test CXF…") { confirmImport = true }
        }
        Text("Android publishes updates. Changes here stay on this Mac.").font(.caption).foregroundStyle(.secondary)
    }

    private func choose() -> URL? {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        return panel.runModal() == .OK ? panel.url : nil
    }

    private func restore(_ url: URL?) {
        guard let valid = try? Operation.validated(key) else {
            fail("Check the recovery key. Public test keys are disabled.")
            return
        }
        key = ""
        run(.restore(valid, url))
    }

    private func fail(_ text: String) { notice = text; error = true }

    private func lock() {
        token = UUID()
        auth?.invalidate()
        auth = nil
        pub = ""; key = ""; notice = ""; accounts = []
        scanning = false; confirmImport = false
        exists = Store.exists
    }

    private func run(_ op: Operation) {
        guard !busy else { return }
        let id = UUID()
        let context = LAContext()
        auth = context
        token = id
        notice = ""
        Task {
            defer {
                context.invalidate()
                if id == token { auth = nil; token = UUID(); exists = Store.exists }
            }
            do {
                guard try await context.evaluatePolicy(.deviceOwnerAuthentication,
                      localizedReason: "Access your test passkey vault."), id == token else { return }
                let result = try await Task.detached(priority: .userInitiated) { try op.perform() }.value
                guard id == token else { return }
                (accounts, pub, notice) = result
                error = false
            } catch {
                guard id == token else { return }
                switch op {
                case .restore, .fetch: fail("Check the recovery key, backup, device verification and relay connection.")
                case .importCXF: fail("Check device verification and use a supported test CXF file up to 1 MiB.")
                case .export: fail("Verify access and choose a new file name.")
                case .unlock: fail("Check your Mac password, Keychain access and encrypted vault.")
                }
            }
        }
    }
}
