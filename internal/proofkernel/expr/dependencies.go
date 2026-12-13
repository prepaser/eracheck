package expr

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Value = value.Value
type ValueKind = value.ValueKind

const (
	UnknownValue = value.UnknownValue
	IntegerValue = value.IntegerValue
	StringValue  = value.StringValue
)

func Unknown() Value                           { return value.Unknown() }
func Constant(v int) Value                     { return value.Constant(v) }
func Interval(a, b int) Value                  { return value.Interval(a, b) }
func String(v string) Value                    { return value.String(v) }
func minInt() int                              { return value.MinInt() }
func maxInt() int                              { return value.MaxInt() }
func unary(op string, v Value) Value           { return value.Unary(op, v) }
func binary(op string, a, b Value) Value       { return value.Binary(op, a, b) }
func stringBinary(op string, a, b Value) Value { return value.StringBinary(op, a, b) }
func resourceResult(effect, transfer string, current Value) Value {
	return value.ResourceResult(effect, transfer, current)
}

type EngineProfile = value.EngineProfile

const (
	EngineCommon     = value.EngineCommon
	EngineEmueraEM   = value.EngineEmueraEM
	EngineEmuera1824 = value.EngineEmuera1824
)

type NamePolicy = policy.NamePolicy
type NameNamespace = policy.NameNamespace
type NameMatch = policy.NameMatch

const (
	NameVariables  = policy.NameVariables
	NameFunctions  = policy.NameFunctions
	NameLabels     = policy.NameLabels
	NameMatchFold  = policy.NameMatchFold
	NameMatchExact = policy.NameMatchExact
)

type SyntaxPolicy = policy.SyntaxPolicy
type Contract = contracts.Contract
type VerifierContractKind = contracts.VerifierContractKind
type ResultKind = contracts.ResultKind
type StateResultKind = contracts.StateResultKind
type StateResult = contracts.StateResult
type StateResultProfiles = contracts.StateResultProfiles
type StateResults = contracts.StateResults

const (
	VerifierMethodKind = contracts.VerifierMethodKind
	ResultExact        = contracts.ResultExact
	ResultUnknown      = contracts.ResultUnknown
	ResultBounded      = contracts.ResultBounded
	ResultVoid         = contracts.ResultVoid
	StateResultUnknown = contracts.StateResultUnknown
	StateResultInteger = contracts.StateResultInteger
	StateResultString  = contracts.StateResultString
)

func ApplicableVerifierContracts(name string, kind VerifierContractKind, profile EngineProfile, arity int, types []string) []contracts.VerifierContractVariant {
	return contracts.ApplicableVerifierContracts(name, kind, profile, arity, types)
}
func JoinVerifierContracts(v []contracts.VerifierContractVariant) (Contract, bool) {
	return contracts.JoinVerifierContracts(v)
}

func keyWithPolicy(input string, p NamePolicy, namespace NameNamespace) string {
	return policy.KeyWithPolicy(input, p, namespace)
}
func SpriteResourceKey(input string, profile EngineProfile) (string, bool) {
	return policy.SpriteResourceKey(input, profile)
}
func OrdinalIgnoreCaseFold(input string) string { return policy.OrdinalIgnoreCaseFold(input) }

// These interfaces keep expression replay independent from the issuers that
// authenticate source and runtime-specific capabilities.
type ExistVarCapability = source.ExistVarCapability
type GameBaseCapability = source.GameBaseDefaultCharacterCapability
type ERDNameCapability = source.ERDNameCapability
type ExistCSVCapability = source.ExistCSVCapability
type EvaluationSourceReader interface{ LookupEvaluationSource(uint32) (string, bool) }
type EvaluationContextReader interface {
	LookupEvaluationContext(uint32) (sourceDigest, functionIdentity string, known bool)
}
type ArrayDeclarationReader interface {
	LookupArrayDeclaration(string) (source.Declaration, bool)
}

type ArrayDeclarationProofReader interface {
	LookupArrayDeclarationProof(string) (evidence.ArrayDeclarationProof, bool)
}

type Fact struct {
	Value Value
	Auth  string
}
type FactReader interface{ Lookup(string) (Fact, bool) }
type ExistCSVReader interface {
	LookupExistCSV() (ExistCSVCapability, bool)
}

type SummaryCallReader interface {
	LookupSummaryProof(string) (evidence.SummaryCallProof, bool)
}

type SummaryCall struct {
	Proof                     evidence.SummaryCallProof
	Name                      string
	PolicyRevision            string
	SyntaxRevision            string
	Profile                   EngineProfile
	Pure                      bool
	UnknownEffects            uint64
	Writes                    uint8
	StateResult               State
	ReadGlobal                bool
	ReadGlobalElement         bool
	GlobalDependencies        []string
	GlobalElementDependencies []string
	LiteralZeroReturn         bool
	DirectRefReturn           bool
	RefDimensions             [][]int
	Mutations                 []evidence.SummaryMutationProjection
	ReadOnlyRefs              []bool
	NormalCompletion          bool
	BranchReturn              bool
	ParameterKinds            []ValueKind
	RefParameters             []bool
	Parameters                int
	Optional                  []bool
	ParameterDefaults         []string
}

func summaryCallFromProof(proof evidence.SummaryCallProof) (SummaryCall, bool) {
	if !proof.Valid() {
		return SummaryCall{}, false
	}
	state := proof.State()
	parameters := proof.Parameters()
	call := SummaryCall{
		Proof: proof, Name: proof.Name(), PolicyRevision: proof.PolicyRevision(), SyntaxRevision: proof.SyntaxRevision(),
		Profile: EngineProfile(proof.Profile()), Pure: state.Pure, UnknownEffects: state.Unknown, Writes: state.Writes, NormalCompletion: proof.NormalCompletion(),
		ReadGlobal: state.ReadGlobal, ReadGlobalElement: state.ReadGlobalElement, Parameters: len(parameters),
		GlobalDependencies: append([]string(nil), state.GlobalDependencies...), GlobalElementDependencies: append([]string(nil), state.GlobalElementDependencies...),
		LiteralZeroReturn: state.LiteralZeroReturn, DirectRefReturn: state.DirectRefReturn,
		RefDimensions: make([][]int, len(parameters)), Mutations: append([]evidence.SummaryMutationProjection(nil), state.Mutations...),
		ParameterKinds: make([]ValueKind, len(parameters)), RefParameters: make([]bool, len(parameters)),
		Optional: make([]bool, len(parameters)), ParameterDefaults: make([]string, len(parameters)), ReadOnlyRefs: append([]bool(nil), state.ReadOnlyRef...),
	}
	for index, parameter := range parameters {
		call.ParameterKinds[index] = ValueKind(parameter.Kind)
		call.RefParameters[index] = parameter.Ref
		call.Optional[index] = parameter.Optional
		call.ParameterDefaults[index] = parameter.Default
		call.RefDimensions[index] = append([]int(nil), parameter.Dimensions...)
	}
	return call, true
}

func (c ExprCertificate) summary(name string) (SummaryCall, bool) {
	if c.Summaries == nil {
		return SummaryCall{}, false
	}
	name, ok := c.NamePolicy.Normalize(NameFunctions, name)
	if !ok {
		return SummaryCall{}, false
	}
	proof, ok := c.Summaries.LookupSummaryProof(name)
	if !ok {
		return SummaryCall{}, false
	}
	call, ok := summaryCallFromProof(proof)
	return call, ok && call.ValidForProfile(c.Profile) && call.PolicyRevision == c.NamePolicy.Revision() && call.SyntaxRevision == c.SyntaxPolicy.Revision()
}

func (s SummaryCall) ValidForProfile(profile EngineProfile) bool {
	return s.Proof.Valid() && s.Name != "" && s.Profile == profile
}

func (s SummaryCall) CertifiesPureCall() bool {
	const safety = uint16(1 | 2 | 4 | 8 | 256)
	const purity = uint16(128)
	return s.Pure && s.UnknownEffects == 0 && s.Writes == 0 && s.Proof.Fields()&safety == safety && s.Proof.Fields()&purity != 0
}
func (s SummaryCall) ReadOnlyRefParameter(index int) bool {
	return index >= 0 && index < len(s.ReadOnlyRefs) && s.ReadOnlyRefs[index]
}
func (s SummaryCall) CertifiesNormalCompletion(_ string) bool      { return s.NormalCompletion }
func (s SummaryCall) NormalCompletionFor(_ string, _ []Value) bool { return s.NormalCompletion }

type State struct {
	Known bool
	Value Value
}

func valueFromProjection(projection evidence.ValueProjection) (Value, bool) {
	if projection.Kind == uint8(IntegerValue) {
		return Value{Kind: IntegerValue, Min: projection.Min, Max: projection.Max}, true
	}
	if projection.Kind == uint8(StringValue) {
		return String(projection.Text), true
	}
	return Unknown(), false
}
