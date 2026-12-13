package evidence

import "crypto/sha256"

// FormTargetAuthorization is an issuer-only handoff for a source-authenticated
// FORM claim. The public FORM proof is assembled by summary after this token
// has been checked against its facts and summary dependencies.
type FormTargetAuthorization struct {
	sourceSHA256    string
	node            int
	functionID      string
	namespace       uint8
	profile         uint8
	factsSHA256     string
	summariesSHA256 string
	seal            [sha256.Size]byte
}

type FormTargetAuthorizationInput struct {
	SourceSHA256    string
	Node            int
	FunctionID      string
	Namespace       uint8
	Profile         uint8
	FactsSHA256     string
	SummariesSHA256 string
}

func IssueFormTargetAuthorization(input FormTargetAuthorizationInput) (FormTargetAuthorization, bool) {
	if !validDigest(input.SourceSHA256) || input.Node < 0 || input.Namespace > 2 ||
		!validDigest(input.FactsSHA256) || !validDigest(input.SummariesSHA256) {
		return FormTargetAuthorization{}, false
	}
	authorization := FormTargetAuthorization{
		sourceSHA256: input.SourceSHA256, node: input.Node, functionID: input.FunctionID,
		namespace: input.Namespace, profile: input.Profile, factsSHA256: input.FactsSHA256,
		summariesSHA256: input.SummariesSHA256,
	}
	authorization.seal = formTargetAuthorizationSeal(authorization)
	return authorization, true
}

func formTargetAuthorizationSeal(authorization FormTargetAuthorization) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, authorization.sourceSHA256)
	writeUint(hash, uint64(authorization.node))
	writeString(hash, authorization.functionID)
	writeUint(hash, uint64(authorization.namespace))
	writeUint(hash, uint64(authorization.profile))
	writeString(hash, authorization.factsSHA256)
	writeString(hash, authorization.summariesSHA256)
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func (authorization FormTargetAuthorization) Valid() bool {
	return validDigest(authorization.sourceSHA256) && authorization.node >= 0 && authorization.namespace <= 2 &&
		validDigest(authorization.factsSHA256) && validDigest(authorization.summariesSHA256) &&
		authorization.seal == formTargetAuthorizationSeal(authorization)
}

func (authorization FormTargetAuthorization) Matches(sourceSHA256 string, node int, functionID string, namespace, profile uint8, factsSHA256, summariesSHA256 string) bool {
	return authorization.Valid() && authorization.sourceSHA256 == sourceSHA256 && authorization.node == node &&
		authorization.functionID == functionID && authorization.namespace == namespace && authorization.profile == profile &&
		authorization.factsSHA256 == factsSHA256 && authorization.summariesSHA256 == summariesSHA256
}

func (authorization FormTargetAuthorization) SourceSHA256() string { return authorization.sourceSHA256 }
func (authorization FormTargetAuthorization) Node() int            { return authorization.node }
func (authorization FormTargetAuthorization) FunctionID() string   { return authorization.functionID }
func (authorization FormTargetAuthorization) Namespace() uint8     { return authorization.namespace }
func (authorization FormTargetAuthorization) Profile() uint8       { return authorization.profile }
func (authorization FormTargetAuthorization) FactsSHA256() string  { return authorization.factsSHA256 }
func (authorization FormTargetAuthorization) SummariesSHA256() string {
	return authorization.summariesSHA256
}
