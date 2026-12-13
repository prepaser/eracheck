package authorization

import "crypto/sha256"

// GateAuthorization binds an engine-certified gate request to its source and execution policy.
type GateAuthorization struct {
	input GateAuthorizationInput
	seal  [sha256.Size]byte
}

type GateAuthorizationInput struct {
	Name           string
	Identity       string
	SourceSHA256   string
	PolicyRevision string
	SyntaxRevision string
	Profile        uint8
	Fingerprint    string
}

func IssueGateAuthorization(input GateAuthorizationInput) (GateAuthorization, bool) {
	if input.Name == "" || input.Identity == "" || !validDigest(input.SourceSHA256) || !validDigest(input.Fingerprint) {
		return GateAuthorization{}, false
	}
	authorization := GateAuthorization{input: input}
	authorization.seal = gateAuthorizationSeal(input)
	return authorization, true
}

func gateAuthorizationSeal(input GateAuthorizationInput) [sha256.Size]byte {
	h := sha256.New()
	writeString(h, input.Name)
	writeString(h, input.Identity)
	writeString(h, input.SourceSHA256)
	writeString(h, input.PolicyRevision)
	writeString(h, input.SyntaxRevision)
	writeUint(h, uint64(input.Profile))
	writeString(h, input.Fingerprint)
	var seal [sha256.Size]byte
	copy(seal[:], h.Sum(nil))
	return seal
}

func (authorization GateAuthorization) Matches(input GateAuthorizationInput) bool {
	return input.Name != "" && input.Identity != "" && validDigest(input.SourceSHA256) && validDigest(input.Fingerprint) && authorization.input == input && authorization.seal == gateAuthorizationSeal(input)
}
