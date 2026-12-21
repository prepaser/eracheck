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
