package claims

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Node = graph.Node
type CFGCertificate = graph.CFGCertificate
type CFGAuthority = graph.CFGAuthority
type CompiledCFG = graph.CompiledCFG
type ExprCertificate = expr.ExprCertificate
type NamePolicy = policy.NamePolicy
type SyntaxPolicy = policy.SyntaxPolicy
type VerificationFailure = engine.VerificationFailure
type ExprNode = expr.ExprNode
type Fact = expr.Fact

const (
	NameFunctions           = policy.NameFunctions
	NameLabels              = policy.NameLabels
	NameVariables           = policy.NameVariables
	ExprInteger             = expr.ExprInteger
	ExprString              = expr.ExprString
	ExprFact                = expr.ExprFact
	ExprArray               = expr.ExprArray
	ExprCall                = expr.ExprCall
	ExprSubstitution        = expr.ExprSubstitution
	ExprUnary               = expr.ExprUnary
	ExprBinary              = expr.ExprBinary
	ExprConditional         = expr.ExprConditional
	LiteralProvenance       = expr.LiteralProvenance
	MutableFactProvenance   = expr.MutableFactProvenance
	ImmutableFactProvenance = expr.ImmutableFactProvenance
	SummaryProvenance       = expr.SummaryProvenance
	BuiltinProvenance       = expr.BuiltinProvenance
)

func Compile(certificate CFGCertificate) *CompiledCFG { return engine.Compile(certificate) }
func defaultNamePolicy() NamePolicy                   { return policy.DefaultNamePolicy() }
func Unknown() Value                                  { return value.Unknown() }
func Interval(minimum, maximum int) Value             { return value.Interval(minimum, maximum) }
func topologyStops(command string) bool               { return cfg.TopologyStops(command) }
func declaredTryCGotoTarget(nodes []Node, target string, policies ...NamePolicy) (bool, bool) {
	return engine.DeclaredTryCGotoTarget(nodes, target, policies...)
}

func key(input string) string { return strings.ToUpper(strings.TrimSpace(input)) }
func sourceCommand(input string) (string, string) {
	return cfg.CommandWithPolicy(input, policy.DefaultSyntaxPolicy())
}
func sourceQuotedState(character rune, escaped bool) (bool, bool) {
	return syntax.QuotedState(character, escaped)
}
func withSourceExpression(input string, use func(syntax.Ref) bool) bool {
	arena := syntax.NewArena()
	ref, ok := syntax.Parse(arena, strings.TrimSpace(input), policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy())
	return ok && use(ref)
}
func evalSourceConstantText(input string) (int, bool) {
	var result value.Value
	ok := withSourceExpression(input, func(ref syntax.Ref) bool {
		parsed, state := syntax.EvaluateConstant(ref, nil, policy.DefaultNamePolicy())
		result = parsed
		return state == syntax.ConstantKnown && result.Constant()
	})
	return result.Min, ok
}
func VerifySourceExpression(input string, certificate ExprCertificate) bool {
	return expr.VerifySourceExpression(input, certificate)
}

func Verify(certificate ExprCertificate) (Value, bool) {
	return expr.Verify(certificate)
}
func VerifyCondition(certificate ExprCertificate) (int, bool) {
	return expr.VerifyCondition(certificate)
}

func CertifiesArrayDeclaration(witness proofsource.ArrayDeclarationWitness, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) != 0 {
		policy = policies[0]
	}
	return proofsource.CertifiesArrayDeclarationWithPolicy(witness, policy)
}
func CertifiesSummaryArrayDeclaration(witness proofsource.ArrayDeclarationWitness) bool {
	return proofsource.CertifiesSummaryArrayDeclarationWithPolicy(witness)
}

func BuiltinArgumentOrder(name string, count int) []int {
	return expr.BuiltinArgumentOrder(name, count)
}

func NewFormTargetProof(source, target string, facts []FormFact) *application.FormTargetProof {
	return application.NewFormTargetProof(source, target, facts)
}
func witnessFailure(stage, reason string) (bool, VerificationFailure) {
	return false, VerificationFailure{Stage: stage, Reason: reason}
}
