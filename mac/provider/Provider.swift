import AuthenticationServices

// Exchange only. macOS sends the import activity directly to the containing app.
// This extension has no access to the vault and offers no AutoFill credentials.
final class Provider: ASCredentialProviderViewController {
    override func viewDidAppear() {
        super.viewDidAppear()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
                                                         code: ASExtensionError.Code.userCanceled.rawValue))
    }
}
