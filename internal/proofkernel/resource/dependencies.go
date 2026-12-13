package resource

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type Value = value.Value
type EngineProfile = value.EngineProfile
type NamePolicy = policy.NamePolicy
type SyntaxPolicy = policy.SyntaxPolicy
type Contract = contracts.Contract
type VerifierContractKind = contracts.VerifierContractKind

const (
	EngineCommon        = value.EngineCommon
	StringValue         = value.StringValue
	NameFunctions       = policy.NameFunctions
	VerifierMethodKind  = contracts.VerifierMethodKind
	VerifierCommandKind = contracts.VerifierCommandKind
	DataTableXMLValid   = xmlproof.DataTableXMLValid
)

var (
	Constant                              = value.Constant
	resourceUnknown                       = value.Unknown
	ApplicableVerifierContracts           = contracts.ApplicableVerifierContracts
	LookupVerifierContracts               = contracts.LookupVerifierContracts
	JoinVerifierContracts                 = contracts.JoinVerifierContracts
	VerifierContracts                     = contracts.VerifierContracts
	builtinPreconditionRelevant           = expr.BuiltinPreconditionRelevant
	definitelyInvalidBuiltinCallWithState = expr.DefinitelyInvalidBuiltinCallWithState
	ValidateDataTableFromXML              = xmlproof.ValidateDataTableFromXML
	sourceCommandWithPolicy               = cfg.CommandWithPolicy
)

func withSourceExpressionNamePolicy(input string, names NamePolicy, options SyntaxPolicy, use func(syntax.Ref) bool) bool {
	ref, ok := syntax.Parse(syntax.NewArena(), input, names, options)
	return ok && use(ref)
}

func runtimeFactLiteral(input string) (Value, bool) {
	ref, ok := syntax.ParseDefault(syntax.NewArena(), strings.TrimSpace(input))
	if !ok {
		return value.Unknown(), false
	}
	v, state := syntax.EvaluateConstant(ref, nil, policy.DefaultNamePolicy())
	return v, state == syntax.ConstantKnown
}

func runtimeMutationExactInteger(ref syntax.Ref) (int, bool) {
	n := ref.Node()
	if n.Kind == syntax.Integer {
		return n.Value, true
	}
	op := ref.Symbol()
	if n.Kind != syntax.Unary || op != "-" && op != "+" {
		return 0, false
	}
	v, ok := runtimeMutationExactInteger(ref.Child(n.Left))
	if !ok || op != "-" {
		return v, ok
	}
	if v == -v && v != 0 {
		return 0, false
	}
	return -v, true
}

func runtimeMutationArguments(input string) ([]string, bool) {
	if strings.TrimSpace(input) == "" {
		return nil, true
	}
	parts, ok := syntax.SplitTopLevel(input)
	if !ok {
		return nil, false
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
		if parts[i] == "" {
			return nil, false
		}
	}
	return parts, true
}

func runtimeMutationCallExpression(input string) (string, []string, bool) {
	open := strings.IndexByte(input, '(')
	input = strings.TrimSpace(input)
	if open <= 0 || !strings.HasSuffix(input, ")") {
		return "", nil, false
	}
	name := strings.TrimSpace(input[:open])
	args, ok := runtimeMutationArguments(input[open+1 : len(input)-1])
	return name, args, ok
}
