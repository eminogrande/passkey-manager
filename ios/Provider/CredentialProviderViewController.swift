import AuthenticationServices
import CryptoKit
import LocalAuthentication
import UIKit

private typealias Object = [String: Any]
private typealias Input = ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues

private func encoded(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
}

private enum Invalid: Error { case response }

private func decoded(_ field: Any?) throws -> Data {
    guard let text = field as? String, !text.isEmpty else { throw Invalid.response }
    let value = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    let padding = String(repeating: "=", count: (4 - value.utf8.count % 4) % 4)
    guard let data = Data(base64Encoded: value + padding), encoded(data) == text else { throw Invalid.response }
    return data
}

// These are WebAuthn eval inputs. Only Go applies the WebAuthn PRF domain separator.
private func salts(_ values: Input) -> [String: String] {
    var result = ["first": encoded(values.saltInput1)]
    if let second = values.saltInput2 { result["second"] = encoded(second) }
    return result
}

private func keys(_ prf: Object, input: Input) throws -> (SymmetricKey, SymmetricKey?) {
    guard let result = prf["results"] as? Object else { throw Invalid.response }
    let first = try decoded(result["first"])
    guard first.count == 32 else { throw Invalid.response }
    var second: SymmetricKey?
    if input.saltInput2 != nil {
        let bytes = try decoded(result["second"])
        guard bytes.count == 32 else { throw Invalid.response }
        second = SymmetricKey(data: bytes)
    }
    return (SymmetricKey(data: first), second)
}

private func descriptor(_ id: Data) -> [String: String] {
    ["type": "public-key", "id": encoded(id)]
}

private func labelText(_ value: String) -> String {
    String(String.UnicodeScalarView(value.prefix(96).unicodeScalars.filter {
        !CharacterSet.controlCharacters.contains($0) && !CharacterSet.newlines.contains($0)
    }))
}

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let stack = UIStackView()
    private var context: LAContext?
    private var finished = false
    private var verifiedAt: TimeInterval = 0
    private var demo = false

    override func viewDidLoad() {
        super.viewDidLoad()
        NotificationCenter.default.addObserver(self, selector: #selector(hostBackgrounded),
            name: .NSExtensionHostDidEnterBackground, object: nil)
        view.backgroundColor = .systemGroupedBackground
        let scroll = UIScrollView()
        scroll.translatesAutoresizingMaskIntoConstraints = false
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.axis = .vertical
        stack.spacing = 16
        view.addSubview(scroll)
        scroll.addSubview(stack)
        let safe = view.safeAreaLayoutGuide
        let frame = scroll.frameLayoutGuide
        let content = scroll.contentLayoutGuide
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
            scroll.topAnchor.constraint(equalTo: safe.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            stack.widthAnchor.constraint(equalTo: frame.widthAnchor, constant: -48),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 32),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -24)
        ])
    }

    private func text(_ value: String, _ style: UIFont.TextStyle, _ color: UIColor = .label) {
        let label = UILabel()
        label.font = .preferredFont(forTextStyle: style)
        label.adjustsFontForContentSizeCategory = true
        label.textColor = color
        label.text = value
        label.numberOfLines = 0
        stack.addArrangedSubview(label)
    }

    private func page(_ title: String) {
        loadViewIfNeeded()
        for subview in stack.arrangedSubviews { subview.removeFromSuperview() }
        text("PASSKEY MANAGER", .caption1, .secondaryLabel)
        text(title, .title1)
        if demo { text("Public demo • Anyone can use this key. Open only the sample file.", .headline, .systemRed) }
    }

    private func button(_ title: String, primary: Bool = true, tap: @escaping () -> Void) {
        var cfg: UIButton.Configuration = primary ? .filled() : .plain()
        cfg.title = title
        cfg.buttonSize = .large
        cfg.baseBackgroundColor = .systemTeal
        cfg.baseForegroundColor = primary ? .black : .label
        let control = UIButton(configuration: cfg, primaryAction: UIAction { _ in tap() })
        stack.addArrangedSubview(control)
    }

    private func cancelButton() {
        button("Cancel", primary: false) { [weak self] in self?.cancel(.userCanceled) }
    }

    @objc private func hostBackgrounded() {
        cancel(.userCanceled)
    }

    private func close() {
        for subview in stack.arrangedSubviews { subview.removeFromSuperview() }
        finished = true
        context?.invalidate()
        context = nil
    }

    private func cancel(_ code: ASExtensionError.Code) {
        guard !finished else { return }
        close()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func problem(_ message: String, _ code: ASExtensionError.Code = .failed) {
        context?.invalidate()
        context = nil
        page("Passkey unavailable")
        text(message, .body)
        button("Close") { [weak self] in self?.cancel(code) }
    }

    // No silent access, including when iOS already knows the selected credential.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
            code: ASExtensionError.Code.userInteractionRequired.rawValue))
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        problem("This extension handles passkeys only.")
    }

    override func prepareInterface(forPasskeyRegistration request: any ASCredentialRequest) {
        guard let req = request as? ASPasskeyCredentialRequest,
              let identity = req.credentialIdentity as? ASPasskeyCredentialIdentity,
              req.supportedAlgorithms.contains(.ES256) else {
            problem("This test provider needs an ES256 passkey request.")
            return
        }
        var prf: ASAuthorizationPublicKeyCredentialPRFRegistrationInput?
        switch req.extensionInput {
        case .registration(let input): prf = input.prf
        case .none: break
        default: cancel(.failed); return
        }
        let rp = identity.relyingPartyIdentifier
        let hash = req.clientDataHash
        let exclusions = (req.excludedCredentials ?? []).map { descriptor($0.credentialID) }
        let account = identity.userName
        let handle = encoded(identity.userHandle)
        begin(rp, hash, registering: account, prf: prf != nil) { [weak self] in
            guard let self = self else { return }
            var options: Object = [
                "user": ["id": handle, "name": account, "displayName": account],
                "rp": ["id": rp, "name": rp], "excludeCredentials": exclusions,
                "pubKeyCredParams": [["type": "public-key", "alg": -7]],
                "authenticatorSelection": ["residentKey": "required", "userVerification": "required"]
            ]
            if let input = prf {
                var fields: Object = [:]
                if let values = input.inputValues { fields["eval"] = salts(values) }
                options["extensions"] = ["prf": fields]
            }
            self.perform("create", rp, hash, options) { [weak self] credential, fields, output in
                guard let self = self else { return }
                var ext: ASPasskeyRegistrationCredentialExtensionOutput?
                if let input = prf {
                    guard output["enabled"] as? Bool == true else { throw Invalid.response }
                    var result: ASAuthorizationPublicKeyCredentialPRFRegistrationOutput = .supported
                    if let values = input.inputValues {
                        let pair = try keys(output, input: values)
                        result = .init(first: pair.0, second: pair.1)
                    }
                    ext = .init(prf: result)
                }
                let result = try ASPasskeyRegistrationCredential(relyingParty: rp, clientDataHash: hash,
                    credentialID: decoded(credential["id"]), attestationObject: decoded(fields["attestationObject"]),
                    extensionOutput: ext)
                self.close()
                self.extensionContext.completeRegistrationRequest(using: result, completionHandler: nil)
            }
        }
    }

    override func prepareInterfaceToProvideCredential(for request: any ASCredentialRequest) {
        guard let req = request as? ASPasskeyCredentialRequest,
              let identity = req.credentialIdentity as? ASPasskeyCredentialIdentity,
              !identity.credentialID.isEmpty else { cancel(.failed); return }
        var prf: ASAuthorizationPublicKeyCredentialPRFAssertionInput?
        switch req.extensionInput {
        case .assertion(let input): prf = input.prf
        case .none: break
        default: cancel(.failed); return
        }
        choose(identity.relyingPartyIdentifier, req.clientDataHash, [identity.credentialID], prf)
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters req: ASPasskeyCredentialRequestParameters) {
        // Only the passkey request's RP is authoritative. The list may contain
        // affiliated sites and is not an authorization to use their credentials.
        choose(req.relyingPartyIdentifier, req.clientDataHash, req.allowedCredentials, req.extensionInput?.prf)
    }

    private func choose(_ rp: String, _ hash: Data, _ allowed: [Data],
                        _ prf: ASAuthorizationPublicKeyCredentialPRFAssertionInput?) {
        begin(rp, hash, registering: nil, prf: prf != nil) { [weak self] in
            self?.call(["op": "list"]) { [weak self] reply in
                guard let self = self, let entries = reply["entries"] as? [Object] else { throw Invalid.response }
                self.page("Choose a passkey")
                self.text(rp, .headline)
                var matches = 0
                for row in entries where row["rp"] as? String == rp {
                    let id = try decoded(row["id"])
                    guard allowed.isEmpty || allowed.contains(id) else { continue }
                    let values = prf?.perCredentialInputValues?[id] ?? prf?.inputValues
                    if rp == "filekey.app" && values == nil { continue }
                    guard values == nil || row["prf"] as? Bool == true else { continue }
                    let handle = try decoded(row["userHandle"])
                    let name = labelText(row["name"] as? String ?? "Passkey")
                    matches += 1
                    self.button("\(name)  ·  \(encoded(id).prefix(8))") { [weak self] in
                        self?.assertion(rp, hash, id, handle, values)
                    }
                }
                if matches == 0 {
                    self.problem("No matching passkey was found for \(rp). Encryption requires its original PRF secret.",
                                 .credentialIdentityNotFound)
                } else {
                    self.cancelButton()
                }
            }
        }
    }

    private func assertion(_ rp: String, _ hash: Data, _ id: Data, _ handle: Data, _ input: Input?) {
        var options: Object = ["rpId": rp, "allowCredentials": [descriptor(id)], "userVerification": "required"]
        if let input = input { options["extensions"] = ["prf": ["eval": salts(input)]] }
        perform("get", rp, hash, options, id: id) { [weak self] credential, fields, output in
            guard let self = self, try decoded(credential["id"]) == id,
                  try decoded(fields["userHandle"]) == handle else { throw Invalid.response }
            var ext: ASPasskeyAssertionCredentialExtensionOutput?
            if let input = input {
                let pair = try keys(output, input: input)
                ext = .init(prf: .init(first: pair.0, second: pair.1))
            }
            let result = try ASPasskeyAssertionCredential(userHandle: handle, relyingParty: rp,
                signature: decoded(fields["signature"]), clientDataHash: hash,
                authenticatorData: decoded(fields["authenticatorData"]), credentialID: id, extensionOutput: ext)
            self.close()
            self.extensionContext.completeAssertionRequest(using: result, completionHandler: nil)
        }
    }

    private func begin(_ rp: String, _ hash: Data, registering account: String?,
                       prf: Bool, approved: @escaping () -> Void) {
        demo = Vault.isDemo
        guard hash.count == 32, rp.utf8.count <= 253, rp.contains("."),
              rp.range(of: "^[a-z0-9.-]+$", options: .regularExpression) != nil else {
            cancel(.failed); return
        }
        if !prf && (rp == "filekey.app" || (rp == "nuri.com" && account != nil)) {
            problem("Passkey encryption support is required here. The system did not send a PRF request.")
            return
        }
        guard !demo || (account == nil && rp == "filekey.app" && prf) else {
            problem("The demo only opens the FileKey sample. Exit the demo to create a new test passkey.")
            return
        }
        page(account == nil ? "Use a passkey?" : "Save a passkey?")
        text(rp, .title2)
        if rp == "nuri.com" {
            text("Experimental provider. Use an empty test wallet only. Never use it to protect funds.", .headline, .systemRed)
        } else if !demo {
            text("Test build. Use disposable accounts and files only.", .headline, .systemRed)
        }
        if let account = account { text(labelText(account), .headline) }
        if prf { text("This request includes passkey encryption support (PRF).", .body) }
        button(account == nil ? "Verify and choose" : "Verify and save") { [weak self] in
            guard let self = self, self.context == nil else { return }
            let auth = LAContext()
            self.context = auth
            var error: NSError?
            guard auth.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
                self.problem("Set a device passcode to use Passkey Manager.")
                return
            }
            auth.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Verify for \(rp)") { [weak self] ok, _ in
                DispatchQueue.main.async { [weak self] in
                    guard let self = self, !self.finished, self.context === auth else { return }
                    guard ok else { self.cancel(.userCanceled); return }
                    self.verifiedAt = ProcessInfo.processInfo.systemUptime
                    DispatchQueue.main.asyncAfter(deadline: .now() + 60) { [weak self, weak auth] in
                        guard let self, let auth, self.context === auth else { return }
                        self.cancel(.userCanceled)
                    }
                    approved()
                }
            }
        }
        cancelButton()
    }

    // AuthenticationServices supplies the RP and SHA-256(clientDataJSON).
    // The opaque challenge field only satisfies the shared JSON schema.
    // Go signs the original 32-byte hash. It never generates client data here.
    private func perform(_ op: String, _ rp: String, _ hash: Data, _ options: Object,
                         id: Data? = nil, done: @escaping (Object, Object, Object) throws -> Void) {
        var parameters = options
        parameters["challenge"] = encoded(hash)
        var request: Object = ["op": op, "hash": encoded(hash), "origin": "https://" + rp, "options": parameters]
        if let id = id { request["id"] = encoded(id) }
        call(request) { result in
            guard let response = result["response"] as? Object,
                  let fields = response["response"] as? Object else { throw Invalid.response }
            let extensions = response["clientExtensionResults"] as? Object
            try done(response, fields, extensions?["prf"] as? Object ?? [:])
        }
    }

    private func call(_ request: Object, then: @escaping (Object) throws -> Void) {
        guard !finished, let auth = context,
              ProcessInfo.processInfo.systemUptime - verifiedAt < 60 else { cancel(.userCanceled); return }
        page("Working…")
        let payload = request.merging(["expectedDemo": demo]) { _, new in new }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result { try Vault.call(payload, context: auth) }
            DispatchQueue.main.async { [weak self] in
                guard let self = self, !self.finished, self.context === auth else { return }
                do {
                    guard ProcessInfo.processInfo.systemUptime - self.verifiedAt < 60 else {
                        self.cancel(.userCanceled)
                        return
                    }
                    try then(result.get())
                } catch Engine.Failure.excluded {
                    self.cancel(.matchedExcludedCredential)
                } catch let error as Vault.Failure {
                    self.problem(error.localizedDescription)
                } catch {
                    self.problem("Open Passkey Manager to check your vault, then try again.")
                }
            }
        }
    }
}
