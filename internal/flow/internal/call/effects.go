package call

import (
	source "github.com/prepaser/eracheck/internal/proofkernel/source"
	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type Summary struct {
	Globals           map[string]bool                    `json:"-"`
	GlobalElements    map[string]bool                    `json:"-"`
	RefParams         map[int]bool                       `json:"-"`
	RefWhole          map[int]bool                       `json:"-"`
	RefElements       map[int]map[string]bool            `json:"-"`
	RefValues         map[int]flowvalue.Value            `json:"-"`
	RefElementValues  map[int]map[string]flowvalue.Value `json:"-"`
	GlobalValues      map[string]flowvalue.Value         `json:"-"`
	ResourceValues    map[string]flowvalue.Value         `json:"-"`
	CertifiedPost     PostValueCertification             `json:"-"`
	ReturnValue       flowvalue.Value                    `json:"-"`
	ReturnExpression  string                             `json:"-"`
	ReturnExpr        flowir.ExprRef                     `json:"-"`
	ReturnParams      []string                           `json:"-"`
	ReturnRefs        []bool                             `json:"-"`
	ParameterCount    int                                `json:"-"`
	ParameterDefaults []string                           `json:"-"`
	ParameterOptional []bool                             `json:"-"`
	ReturnPure        bool                               `json:"-"`
	ReturnUnsafe      bool                               `json:"-"`
	ReturnDeps        ReturnDependencySet                `json:"-"`
	Effects           contracts.EffectMask               `json:"-"`
	UnknownEffects    contracts.EffectMask               `json:"-"`
	UnknownWrites     UnknownWriteMask                   `json:"-"`
	TargetWrite       bool                               `json:"-"`
	ReturnState       functionReturnState                `json:"-"`
	MayReturn         bool                               `json:"-"`
	LiteralGate       gate.LiteralReturnGate             `json:"-"`
	ParameterizedGate gate.ParameterizedReturnGate       `json:"-"`
	BranchReturn      gate.BranchReturnGate              `json:"-"`
	BranchPlan        *BranchPlan                        `json:"-"`
	PureFunction      gate.PureFunctionToken             `json:"-"`
	Certified         summaryCertification               `json:"-"`
	CharacterCount    *flowvalue.Value                   `json:"-"`
	PostTokens        []pksummary.SummaryPostToken       `json:"-"`
	PreservationToken pksummary.SummaryPreservationToken `json:"-"`
	Capability        *pksummary.SummaryCapability       `json:"-"`
	SourceRevision    source.Revision                    `json:"-"`
}

func SummaryCharacterCountValue(s Summary) flowvalue.Value {
	if s.CharacterCount == nil {
		return flowvalue.Unknown()
	}
	return *s.CharacterCount
}

func SummarySetCharacterCount(s *Summary, value flowvalue.Value) {
	if !value.Tracked() {
		s.CharacterCount = nil
		return
	}
	s.CharacterCount = &value
}

type summaryCertification uint16

const (
	SummaryCertifiedEffects summaryCertification = 1 << iota
	SummaryCertifiedUnknownEffects
	SummaryCertifiedWrites
	SummaryCertifiedControl
	SummaryCertifiedReturnValue
	SummaryCertifiedReturnExpression
	SummaryCertifiedDependencies
	SummaryCertifiedPurity
	SummaryCertifiedMutationFootprint
	SummaryCertifiedLiteralGate
	SummaryCertifiedParameterizedGate
	SummaryCertifiedCharacterCount
	SummaryCertifiedResourcePost
)

type PostValueCertification struct {
	Refs        map[int]bool            `json:"-"`
	RefElements map[int]map[string]bool `json:"-"`
	Globals     map[string]bool         `json:"-"`
	Resources   map[string]bool         `json:"-"`
}

func (c PostValueCertification) Ref(index int) bool { return c.Refs[index] }

func (c PostValueCertification) RefElement(index int, suffix string) bool {
	return c.RefElements[index][suffix]
}

func (c PostValueCertification) Global(name string) bool { return c.Globals[name] }

func (c PostValueCertification) Resource(name string) bool { return c.Resources[name] }

type UnknownWriteMask uint8

const (
	UnknownWriteGlobals UnknownWriteMask = 1 << iota
	UnknownWriteReferences
	UnknownWriteArrayElements
	UnknownWriteEngine
	UnknownWriteAll = UnknownWriteGlobals | UnknownWriteReferences |
		UnknownWriteArrayElements | UnknownWriteEngine
)

type ReturnDependencySet struct {
	Formals        []uint64 `json:"-"`
	Globals        []string `json:"-"`
	GlobalElements []string `json:"-"`
}

type functionReturnState uint8

const (
	functionReturnUnknown functionReturnState = iota
	FunctionReturnNever
	FunctionReturnMay
)

func SummaryProvenNonReturning(s Summary) bool {
	return s.Certified&SummaryCertifiedControl != 0 && s.ReturnState == FunctionReturnNever
}

func SummaryMarkUnknown(s *Summary) {
	s.UnknownEffects |= contracts.EffectAll
	s.UnknownWrites |= UnknownWriteAll
}

func SummaryMarkUnknownMutableWrite(s *Summary) {
	s.UnknownWrites |= UnknownWriteGlobals | UnknownWriteReferences | UnknownWriteArrayElements
}

func SummaryUnknown(s Summary) bool {
	return s.UnknownWrites != 0 || s.UnknownEffects != 0
}

type SummaryInvocation struct {
	At           flowir.Location `json:"-"`
	Target       string          `json:"-"`
	Alternatives []string        `json:"-"`
	// sourceTarget/sourceArgs preserve the dynamic call site when target is a
	// user function selected by GETMETH or GETMETHS. State transfer uses the
	// function arguments after the method name and default value.
	SourceTarget string            `json:"-"`
	SourceArgs   []string          `json:"-"`
	Statement    model.StatementID `json:"-"`
	Site         uint32            `json:"-"`
	Args         []string          `json:"-"`
	Actuals      []flowir.ActualIR `json:"-"`
	// Proof witnesses retain source spelling; state transfer uses owner-normalized actuals.
	SourceActuals     []flowir.ActualIR               `json:"-"`
	FormSeed          *FormTargetSeed                 `json:"-"`
	BuiltinEffect     contracts.EffectMask            `json:"-"`
	BuiltinTransfer   contracts.BuiltinTransferFamily `json:"-"`
	Optional          bool                            `json:"-"`
	Tail              bool                            `json:"-"`
	DefinitelyPresent bool                            `json:"-"`
}

func InvocationWithActuals(target string, args []string, actuals []flowir.ActualIR, optional, tail bool) SummaryInvocation {
	return SummaryInvocation{
		Target: target, Args: append([]string(nil), args...), Actuals: append([]flowir.ActualIR(nil), actuals...),
		Optional: optional, Tail: tail,
	}
}

func InvocationForCall(current Call, target string, policies ...pkpolicy.NamePolicy) SummaryInvocation {
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	invocation := InvocationWithActuals(
		target, current.Args, current.Actuals, current.Optional,
		strings.Contains(current.Op, "JUMP"),
	)
	sourceBound := current.Source || current.FormSeed != nil && current.FormSeed.Proof != nil
	invocation.DefinitelyPresent = sourceBound && current.Optional && (flowir.IsStaticCall(current.Op) || flowir.IsFormCall(current.Op)) &&
		current.TargetDefined && current.TargetDefinite && !current.TargetAmbiguous && flowir.FunctionReferenceName(policy, current.Target) == flowir.FunctionReferenceName(policy, target)
	invocation.FormSeed = current.FormSeed
	invocation.Alternatives = current.Alternatives
	return invocation
}

func (i SummaryInvocation) Actual(index int) (model.ActualOperand, bool) {
	return summaryInvocationActual(i, index)
}

func summaryInvocationActual(i SummaryInvocation, index int) (model.ActualOperand, bool) {
	if index < 0 || index >= len(i.Actuals) {
		return model.ActualOperand{}, false
	}
	return i.Actuals[index].Value, i.Actuals[index].Parsed
}

func (i SummaryInvocation) ActualArrayRank(index int) int {
	return summaryInvocationActualArrayRank(i, index)
}

func summaryInvocationActualArrayRank(i SummaryInvocation, index int) int {
	if index < 0 || index >= len(i.Actuals) {
		return 0
	}
	return i.Actuals[index].ArrayRank
}

type SummaryControlFlowNode struct {
	Source  int32 `json:"-"`
	Returns bool  `json:"-"`
}

type SummaryControlFlow struct {
	Nodes []SummaryControlFlowNode `json:"-"`
	Edges []flowgraph.EdgeSet      `json:"-"`
}
