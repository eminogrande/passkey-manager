import AuthenticationServices
import CryptoKit
import UIKit

// Local key wrapping only. The system picker can also offer third-party providers.
@MainActor
final class ApplePasskey: NSObject, ASAuthorizationControllerDelegate,
                          ASAuthorizationControllerPresentationContextProviding {
    private enum Failure: LocalizedError {
        case unavailable
        var errorDescription: String? { "Choose a passkey in Apple Passwords that supports PRF." }
    }

    private let domain: String
    private let provider: ASAuthorizationPlatformPublicKeyCredentialProvider
    private var anchor: UIWindow?
    private var active: ASAuthorizationController?
    private var pending: CheckedContinuation<ASAuthorization, Error>?

    init(domain: String) {
        self.domain = domain
        provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: domain)
        super.init()
    }

    private func random() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    nonisolated static func label(_ salt: Data) -> String {
        "Vault recovery " + salt.prefix(5).map { String(format: "%02x", $0) }.joined()
    }

    func create(salt: Data) async throws -> (id: Data, prf: Data) {
        guard salt.count == 32 else { throw Failure.unavailable }
        // Our own AutoFill extension can recognize this handle and reject circular registration.
        let handle = Data("PM1-unlock:".utf8) + random()
        let request = provider.createCredentialRegistrationRequest(
            challenge: random(), name: Self.label(salt), userID: handle)
        request.userVerificationPreference = .required
        request.prf = .checkForSupport
        let response = try await authorize(request)
        guard let result = response.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration,
              result.prf?.isSupported == true else { throw Failure.unavailable }
        let id = result.credentialID
        // Test a fresh assertion before committing a new wrapper.
        return (id, try await read(id: id, salt: salt))
    }

    func read(id: Data, salt: Data) async throws -> Data {
        guard (1...1023).contains(id.count), salt.count == 32 else { throw Failure.unavailable }
        let request = provider.createCredentialAssertionRequest(challenge: random())
        request.allowedCredentials = [ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: id)]
        request.userVerificationPreference = .required
        request.prf = .inputValues(.init(saltInput1: salt, saltInput2: nil))
        let response = try await authorize(request)
        guard let result = response.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion,
              result.credentialID == id,
              let auth = result.rawAuthenticatorData as Data?, auth.count >= 37,
              auth.prefix(32).elementsEqual(SHA256.hash(data: Data(domain.utf8))),
              auth[auth.startIndex + 32] & 0x05 == 0x05, // user present and verified
              let key = result.prf?.first, key.bitCount == 256 else { throw Failure.unavailable }
        return key.withUnsafeBytes { Data($0) }
    }

    private func authorize(_ request: ASAuthorizationRequest) async throws -> ASAuthorization {
        try Task.checkCancellation()
        // Registration can finish just before the system sheet releases focus.
        for _ in 0..<30 {
            guard UIApplication.shared.applicationState == .inactive else { break }
            try await Task.sleep(for: .milliseconds(100))
        }
        try Task.checkCancellation()
        guard active == nil, let window = UIApplication.shared.connectedScenes
            .compactMap({ $0 as? UIWindowScene })
            .first(where: { $0.activationState == .foregroundActive })?.keyWindow
        else { throw Failure.unavailable }
        let controller = ASAuthorizationController(authorizationRequests: [request])
        anchor = window
        active = controller
        defer { active = nil; anchor = nil; pending = nil }
        controller.delegate = self
        controller.presentationContextProvider = self
        let response: ASAuthorization = try await withCheckedThrowingContinuation { continuation in
            pending = continuation
            controller.performRequests()
        }
        try Task.checkCancellation()
        return response
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchor ?? ASPresentationAnchor()
    }

    func authorizationController(controller: ASAuthorizationController,
                                 didCompleteWithAuthorization result: ASAuthorization) {
        guard controller === active else { return }
        pending?.resume(returning: result)
        pending = nil
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
        guard controller === active else { return }
        pending?.resume(throwing: error)
        pending = nil
    }
}
