package engine

import (
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	gate "github.com/prepaser/eracheck/internal/proofkernel/summary/gate"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type SummaryCall struct {
	Target            string
	Optional          bool
	Tail              bool
	DefinitelyPresent bool
}

type SummaryFunction struct {
	Name               string
	DefinitionIdentity string
	// NamePolicy binds identifier resolution to the runtime configuration used
	// to produce this source-bound summary.
	NamePolicy policy.NamePolicy
	// SyntaxPolicy binds expression tokenization to the runtime configuration
	// used to produce this source-bound summary.
	SyntaxPolicy policy.SyntaxPolicy
	// Profile binds expression evaluation to the authenticated runtime.
	// EngineCommon is the conservative default when no engine profile is specified.
	Profile value2.EngineProfile
	// Debug binds debug-only operand evaluation to the summary's execution mode.
	Debug                     bool
	Context                   *graph.Context
	RequireSourceDeclarations bool
	// ContextRevision binds imported summary capability revisions to this
	// function's source revision. VerifySummaryClaims fills it from external
	// capabilities rather than trusting caller flags.
	ContextRevision          string
	RequestParameterizedGate bool
	RequestBranchReturn      bool
	RequestPureToken         bool
	RequestCapability        bool
	PureHelpers              []gate.PureFunctionToken
	Header                   string
	ReturnDirective          string
	Declarations             []string
	DefinitionEndLine        int
	SourceLineCount          int
	SourceLines              []proofsource.FunctionLine
	Parameters               []string
	// ParameterTargets preserves exact formal slots; Parameters stores their base names.
	ParameterTargets []string
	RefParameters    []bool
	// ParameterDefaults and ParameterOptional describe the source header. An
	// omitted argument is safe only when it is trailing and optional; a
	// non-empty default must itself be source-constant.
	ParameterDefaults              []string
	ParameterOptional              []bool
	StringReturn                   bool
	CFG                            graph.CFGCertificate
	Calls                          map[int][]SummaryCall
	ClaimEffects                   uint64
	ClaimUnknown                   uint64
	ClaimWrites                    uint8
	ClaimMutations                 []mutation.MutationTarget
	ClaimMayReturn                 bool
	ClaimReturn                    value2.Value
	ClaimExpression                string
	ClaimDependencies              []uint64
	ClaimGlobalDependencies        []string
	ClaimGlobalElementDependencies []string
	ClaimPure                      bool
	ClaimRefValues                 map[int]value2.Value
	ClaimRefElements               map[int]map[string]value2.Value
	ClaimGlobalValues              map[string]value2.Value
	ClaimResources                 map[string]value2.Value
	GlobalDeclarations             []proofsource.GlobalDeclaration
	CharacterCatalog               proofsource.CharacterCatalog
	ClaimCharacterCount            value2.Value
	declarationIndex               *summaryDeclarationIndex
}

type SummaryField uint16

const (
	SummaryEffects SummaryField = 1 << iota
	SummaryUnknownEffects
	SummaryWrites
	SummaryMayReturn
	SummaryReturnValue
	SummaryReturnExpression
	SummaryDependencies
	SummaryPurity
	SummaryMutationFootprint
	SummaryCharacterCountPost
	SummaryResourcePost
	SummaryNormalCompletion
)

type SummaryVerification struct {
	InferredReturn      value2.Value
	Fields              SummaryField
	Mutations           []mutation.MutationTarget
	RefValues           map[int]bool
	RefElements         map[int]map[string]bool
	Globals             map[string]bool
	CallClaims          bool
	LiteralReturn       gate.LiteralReturnGate
	ParameterizedReturn gate.ParameterizedReturnGate
	BranchReturn        gate.BranchReturnGate
	PureFunction        gate.PureFunctionToken
	CharacterCountPost  CharacterCountPost
	Resources           map[string]bool
	NormalCompletion    bool
	PostTokens          []SummaryPostToken
	Preservation        SummaryPreservationToken
	Capability          *SummaryCapability
	dependencies        map[string]*SummaryCapability
	batchDependencies   *summaryBatchDependencySnapshot
	postContext         *summaryPostIndexContext
	batchRoot           string
}

// CharacterCountPost is an independently certified, input-independent
// CHARANUM value at every normal function return.
type CharacterCountPost struct {
	value value2.Value
}

func NewCharacterCountPost(value value2.Value) CharacterCountPost {
	if !value.Constant() || value.Min < 0 {
		return CharacterCountPost{}
	}
	return CharacterCountPost{value: value}
}

func (p CharacterCountPost) Value() (value2.Value, bool) {
	return p.value, p.value.Constant() && p.value.Min >= 0
}

const SummaryControlFields = SummaryEffects | SummaryUnknownEffects | SummaryWrites | SummaryMayReturn
const SummaryCallSafetyFields = SummaryControlFields | SummaryMutationFootprint

type VerificationFailure struct {
	Stage            string
	Reason           string
	Node             int
	Expected, Actual value2.Value
}
