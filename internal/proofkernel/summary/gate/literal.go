package gate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type LiteralReturnGate struct {
	input LiteralInput
}

type LiteralInput struct {
	Name     string
	Value    int
	Policy   policy.NamePolicy
	Syntax   policy.SyntaxPolicy
	Profile  value.EngineProfile
	Revision source.Revision
}

func LiteralAuthorizationInput(input LiteralInput) summaryauth.GateAuthorizationInput {
	h := sha256.New()
	var length [8]byte
	for _, part := range []string{input.Name, input.Revision.Identity, input.Revision.SHA256, input.Policy.Revision(), input.Syntax.Revision()} {
		binary.LittleEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(part))
	}
	binary.LittleEndian.PutUint64(length[:], uint64(input.Value))
	_, _ = h.Write(length[:])
	binary.LittleEndian.PutUint64(length[:], uint64(input.Profile))
	_, _ = h.Write(length[:])
	return summaryauth.GateAuthorizationInput{Name: input.Name, Identity: input.Revision.Identity, SourceSHA256: input.Revision.SHA256, PolicyRevision: input.Policy.Revision(), SyntaxRevision: input.Syntax.Revision(), Profile: uint8(input.Profile), Fingerprint: hex.EncodeToString(h.Sum(nil))}
}

func CompileLiteral(input LiteralInput, authorization summaryauth.GateAuthorization) LiteralReturnGate {
	name, ok := input.Policy.Normalize(policy.NameFunctions, input.Name)
	if !ok || name == "" || name != input.Name || (input.Value != 0 && input.Value != 1) || !authorization.Matches(LiteralAuthorizationInput(input)) {
		return LiteralReturnGate{}
	}
	return LiteralReturnGate{input: input}
}

func (g LiteralReturnGate) Name() string { return g.input.Name }
func (g LiteralReturnGate) Value() (int, bool) {
	return g.input.Value, g.input.Name != "" && (g.input.Value == 0 || g.input.Value == 1)
}
func (g LiteralReturnGate) Policy() policy.NamePolicy    { return g.input.Policy }
func (g LiteralReturnGate) Syntax() policy.SyntaxPolicy  { return g.input.Syntax }
func (g LiteralReturnGate) Profile() value.EngineProfile { return g.input.Profile }
func (g LiteralReturnGate) Revision() source.Revision    { return g.input.Revision }
