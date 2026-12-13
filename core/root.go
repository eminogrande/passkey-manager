package core

import (
	"encoding/json"
	"errors"
)

// This synthetic RP never leaves the app. Its separate, device-wrapped
// record must never be listed, merged, or served by the web provider.
const rootRP = "passkey.manager.invalid"
const rootOrigin = "https://" + rootRP
const rootInput = "passkey-manager/v1/root/unlock"

// NewRoot creates a local software passkey. The caller wraps the returned
// root vault with Android Keystore, and keeps its PRF result off disk.
func NewRoot() (plaintextRootVault, rootPRF []byte, err error) {
	options := `{"rp":{"id":"` + rootRP + `","name":"Passkey Manager"},
        "user":{"id":"` + encode(random32()) + `","name":"Vault","displayName":"Vault"},
        "challenge":"` + encode(random32()) + `","pubKeyCredParams":[{"type":"public-key","alg":-7}],
        "authenticatorSelection":{"residentKey":"required","userVerification":"required"},
        "extensions":{"prf":{}}}`
	vault, _, err := Create(nil, options, rootOrigin, nil)
	if err != nil {
		return nil, nil, err
	}
	result, err := RootPRF(vault)
	if err != nil {
		clear(vault)
		return nil, nil, err
	}
	return vault, result, nil
}

// RootPRF evaluates the same local WebAuthn PRF on every verified unlock.
func RootPRF(rootVault []byte) ([]byte, error) {
	options := `{"rpId":"` + rootRP + `","challenge":"` + encode(random32()) + `","userVerification":"required",
        "extensions":{"prf":{"eval":{"first":"` + encode([]byte(rootInput)) + `"}}}}`
	assertion, err := Get(rootVault, options, rootOrigin, nil)
	if err != nil {
		return nil, err
	}
	var response struct {
		ClientExtensionResults struct {
			PRF struct{ Results struct{ First string } }
		}
	}
	if err := json.Unmarshal([]byte(assertion), &response); err != nil {
		return nil, err
	}
	result, err := decode(response.ClientExtensionResults.PRF.Results.First)
	if err != nil || len(result) != 32 {
		return nil, errors.New("local root passkey lacks a usable PRF")
	}
	return result, nil
}
