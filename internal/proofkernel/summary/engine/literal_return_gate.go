package engine

import (
	summaryauth "github.com/prepaser/eracheck/internal/proofkernel/summary/internal/authorization"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	"encoding/hex"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/gate"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type GateDisabledVerifier struct{ certificate graph.CFGCertificate }

func CompileGateDisabledVerifier(certificate graph.CFGCertificate) *GateDisabledVerifier {
	certificate.Nodes = append([]graph.Node(nil), certificate.Nodes...)
	return &GateDisabledVerifier{certificate: certificate}
}
func (v *GateDisabledVerifier) compile(name string) *graph.GateDisabledVerifier {
	if v == nil {
		return nil
	}
	certificate, ok := graphCertificate(v.certificate, name)
	if !ok {
		return nil
	}
	return graph.CompileGateDisabledVerifier(*certificate)
}
func (v *GateDisabledVerifier) Certifies(g gate.LiteralReturnGate, witness graph.GateDisabledRegion) bool {
	return v.compile(g.Name()).Certifies(g, witness)
}
func (v *GateDisabledVerifier) CertifiesParameterized(g gate.ParameterizedReturnGate, witness graph.GateDisabledRegion) bool {
	return v.compile(g.Name()).CertifiesParameterized(g, witness)
}
func (v *GateDisabledVerifier) CertifiesParameterizedNested(g gate.ParameterizedReturnGate, witness graph.ParameterizedNestedRegion) bool {
	return v.compile(g.Name()).CertifiesParameterizedNested(g, witness)
}
func (v *GateDisabledVerifier) CertifiesParameterizedCondition(g gate.ParameterizedReturnGate, condition int) bool {
	return v.compile(g.Name()).CertifiesParameterizedCondition(g, condition)
}
func (v *GateDisabledVerifier) CertifiesParameterizedNestedCondition(g gate.ParameterizedReturnGate, parent graph.GateDisabledRegion, condition int) bool {
	return v.compile(g.Name()).CertifiesParameterizedNestedCondition(g, parent, condition)
}
func CertifiesGateDisabledRegion(c graph.CFGCertificate, g gate.LiteralReturnGate, w graph.GateDisabledRegion) bool {
	return CompileGateDisabledVerifier(c).Certifies(g, w)
}
func CertifiesParameterizedGateDisabledRegion(c graph.CFGCertificate, g gate.ParameterizedReturnGate, w graph.GateDisabledRegion) bool {
	return CompileGateDisabledVerifier(c).CertifiesParameterized(g, w)
}
func CertifiesParameterizedNestedRegion(c graph.CFGCertificate, g gate.ParameterizedReturnGate, w graph.ParameterizedNestedRegion) bool {
	return CompileGateDisabledVerifier(c).CertifiesParameterizedNested(g, w)
}
func CertifiesParameterizedCondition(c graph.CFGCertificate, g gate.ParameterizedReturnGate, condition int) bool {
	return CompileGateDisabledVerifier(c).CertifiesParameterizedCondition(g, condition)
}
func CertifiesParameterizedNestedCondition(c graph.CFGCertificate, g gate.ParameterizedReturnGate, parent graph.GateDisabledRegion, condition int) bool {
	return CompileGateDisabledVerifier(c).CertifiesParameterizedNestedCondition(g, parent, condition)
}

func VerifyLiteralReturnGateCondition(source string, c expr.ExprCertificate, g gate.LiteralReturnGate) (int, bool) {
	return graph.VerifyLiteralReturnGateCondition(source, c, g)
}
func VerifyParameterizedGateCondition(source string, c expr.ExprCertificate, g gate.ParameterizedReturnGate) (int, bool) {
	return graph.VerifyParameterizedGateCondition(source, c, g)
}

func gateConditionAuthorization(c expr.ExprCertificate, name string, authority *graph.CFGAuthority) summaryauth.CFGCallAuthorization {
	if authority == nil || c.Summaries == nil {
		return summaryauth.CFGCallAuthorization{}
	}
	proof, ok := c.Summaries.LookupSummaryProof(name)
	if !ok || !gateProofMatchesAuthority(authority, name, proof) {
		return summaryauth.CFGCallAuthorization{}
	}
	catalog := authority.Catalog()
	authorization, _ := summaryauth.IssueCFGCallAuthorization(proof, catalog.Digest(), catalog.SourceRevision())
	return authorization
}
func verifyParameterizedGateCondition(source string, c expr.ExprCertificate, g gate.ParameterizedReturnGate, authority *graph.CFGAuthority) (int, bool) {
	return graph.VerifyParameterizedGateConditionAuthorized(source, c, g, authority, gateConditionAuthorization(c, g.Name(), authority))
}
func parameterizedGateValid(g gate.ParameterizedReturnGate, names policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	return g.Name() != "" && g.Policy().Revision() == names.Revision() && g.Syntax().Revision() == syntax.Revision() && g.Profile() == profile
}

func CertifyParameterizedCondition(c *graph.CFGCertificate, condition int, gate gate.ParameterizedReturnGate) bool {
	if c == nil || condition < 0 || condition >= len(c.Nodes) || gate.Name() == "" || !parameterizedGateValid(gate, c.NamePolicy, c.SyntaxPolicy, c.Profile) {
		return false
	}
	nodes := authenticatedCFGNodes(*c)
	if condition >= len(nodes) {
		return false
	}
	value, ok := verifyParameterizedGateCondition(nodes[condition].Operand(), nodes[condition].Condition, gate, c.Authority)
	if !ok || value != 0 {
		return false
	}
	c.SetParameterizedCondition(condition, gate)
	return true
}

func gateProofMatchesAuthority(authority *graph.CFGAuthority, name string, proof evidence.SummaryCallProof) bool {
	if authority == nil || !authority.Valid() || (authority.Catalog() == nil || !authority.Catalog().SnapshotCurrent()) || authority.Context() == nil || !proof.Valid() {
		return false
	}
	context := authority.Context()
	catalog := context.SourceCatalog()
	if catalog == nil {
		return false
	}
	snapshot, found := catalog.InspectFunctionSnapshot(name)
	if !found || !snapshot.Valid() {
		return false
	}
	function := summaryFunctionFromInspection(snapshot)
	function.NamePolicy = context.NamePolicy()
	function.SyntaxPolicy = authority.SyntaxPolicy()
	function.Profile = authority.Profile()
	function.Context = context
	function.CFG.NamePolicy = context.NamePolicy()
	function.CFG.SyntaxPolicy = authority.SyntaxPolicy()
	function.CFG.Profile = authority.Profile()
	function.CFG.Authority = authority
	function.Debug = proof.Debug()
	definitionHash := summaryDefinitionSourceDigest(function)
	contextHash := summaryFunctionContextHash(function)
	return function.Name != "" && proof.Identity() == function.DefinitionIdentity &&
		proof.DefinitionSHA256() == hex.EncodeToString(definitionHash[:]) &&
		proof.ContextSHA256() == hex.EncodeToString(contextHash[:]) &&
		(proof.CFGIdentity() == "" || function.CFG.FunctionIdentity == "" || proof.CFGIdentity() == function.CFG.FunctionIdentity) &&
		proof.PolicyRevision() == context.NamePolicy().Revision() && proof.SyntaxRevision() == authority.SyntaxPolicy().Revision() &&
		value2.EngineProfile(proof.Profile()) == authority.Profile() && snapshot.Valid() && authority.Valid()
}

func authenticateLiteralReturn(function SummaryFunction) (int, bool) {
	if !validLiteralReturnSignature(function) {
		return 0, false
	}
	value, ok := literalReturnBodyWithPolicies(function.CFG.Nodes, function.NamePolicy, function.SyntaxPolicy)
	return value, ok && function.ClaimMayReturn && function.ClaimReturn == Constant(value) && function.ClaimPure
}

func validLiteralReturnSignature(function SummaryFunction) bool {
	command, rest := sourceCommandWithPolicy(strings.TrimSpace(function.ReturnDirective), function.SyntaxPolicy)
	return command == "#FUNCTION" && rest == "" && !function.StringReturn && len(function.Parameters) == 0 &&
		len(function.RefParameters) == 0 && verifySummarySignature(function)
}

func literalReturnBodyWithPolicies(nodes []graph.Node, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (int, bool) {
	value, found := 0, false
	for _, raw := range nodes {
		literal, returned, ok := literalReturnNodeWithPolicies(raw, policy, syntax)
		if !ok || returned && found {
			return 0, false
		}
		if returned {
			value, found = literal, true
		}
	}
	return value, found
}

func literalReturnNodeWithPolicies(raw graph.Node, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (int, bool, bool) {
	if strings.TrimSpace(raw.Source) == "" {
		return 0, false, true
	}
	node := graph.AuthenticateNodeWithSyntax(raw, policy, syntax)
	if node.Name != "" {
		return 0, false, false
	}
	if node.Command == "RETURNF" {
		value, ok := strictGateLiteralWithPolicy(node.Operand(), syntax)
		return value, true, ok
	}
	return 0, false, node.Command == "" || literalReturnDeclaration(node.Command)
}

func literalReturnDeclaration(command string) bool {
	switch command {
	case "#FUNCTION", "#DIM", "#DIMS", "#LOCALSIZE", "#LOCALSSIZE":
		return true
	default:
		return false
	}
}

func strictGateLiteralWithPolicy(source string, syntax policy2.SyntaxPolicy) (int, bool) {
	value, ok := 0, false
	parsed := withSourceExpressionNamePolicy(source, defaultNamePolicy(), syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		value, ok = node.value, node.kind == sourceInteger && (node.value == 0 || node.value == 1)
		return ok
	})
	return value, parsed && ok
}
