package engine

import (
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func PureBuiltinWithPolicy(name string, policy policy2.NamePolicy) bool {
	return summaryPureBuiltinWithPolicy(name, policy)
}

func SourceIsAssignment(source string) bool {
	return sourceIsAssignment(source)
}

const (
	SummaryEffectEngine    = summaryEffectEngine
	SummaryEffectCharacter = summaryEffectCharacter
)

func SummaryPreservationEffectOverlap(effects uint64, fact string) bool {
	return summaryPreservationEffectOverlap(effects, fact)
}

func summaryPreservationEffectOverlap(effects uint64, fact string) bool {
	if effects&summaryEffectCallback != 0 {
		return true
	}
	switch {
	case fact == "CHARANUM":
		return effects&summaryEffectCharacter != 0
	case strings.HasPrefix(fact, "$STATE:"):
		return summaryResourceEffectMatches(fact, effects)
	case strings.HasPrefix(fact, runtimeFactArrayPrefix):
		base := strings.TrimPrefix(fact, runtimeFactArrayPrefix)
		if separator := strings.IndexByte(base, ':'); separator >= 0 {
			base = base[:separator]
		}
		if contract, ok := summarySystemVariable(base); ok && contract.storage == systemVariableCharacter {
			return effects&(summaryEffectCharacter|summaryEffectEngine) != 0
		}
		return summaryEngineVariable(base) && effects&summaryEffectEngine != 0
	default:
		return summaryEngineVariable(fact) && effects&summaryEffectEngine != 0
	}
}

func SummaryEngineVariable(name string) bool { return summaryEngineVariable(name) }
func SummaryEffectMask(effect string) uint64 { return summaryEffectMask(effect) }
func SummaryResourceEffectMatches(name string, effects uint64) bool {
	return summaryResourceEffectMatches(name, effects)
}

// CapabilityState is the immutable projection of summary facts consumed by
// downstream proof packages. Slices are copied so callers cannot mutate the
// state sealed into a capability.
type CapabilityState struct {
	Fields                    SummaryField
	Name                      string
	Policy                    policy2.NamePolicy
	Syntax                    policy2.SyntaxPolicy
	Parameters                []string
	ParameterKinds            []value2.ValueKind
	ParameterDefaults         []string
	ParameterOptional         []bool
	Profile                   value2.EngineProfile
	Expression                string
	MayReturn                 bool
	Pure                      bool
	Effects                   uint64
	Unknown                   uint64
	Writes                    uint8
	Mutations                 []mutation.MutationTarget
	Dependencies              []uint64
	GlobalDependencies        []string
	GlobalElementDependencies []string
	RefParameters             []bool
	RefDimensions             [][]int
	ReturnKnown               bool
	ReturnValue               value2.Value
	LiteralZeroReturn         bool
	DirectRefReturn           bool
	ParameterTargets          []string
}

func (c *SummaryCapability) StateSnapshot() (CapabilityState, bool) {
	if c == nil || !c.Valid() {
		return CapabilityState{}, false
	}
	state := c.state
	return CapabilityState{
		Fields: c.fields, Name: c.name, Policy: c.policy, Syntax: c.syntax, Profile: state.profile,
		Parameters: append([]string(nil), state.parameters...), ParameterKinds: append([]value2.ValueKind(nil), state.parameterKinds...),
		ParameterDefaults: append([]string(nil), state.parameterDefaults...), ParameterOptional: append([]bool(nil), state.parameterOptional...),
		Expression: c.expression, MayReturn: state.mayReturn, Pure: state.pure,
		Effects: state.effects, Unknown: state.unknown, Writes: state.writes,
		Mutations:                 append([]mutation.MutationTarget(nil), state.mutations...),
		Dependencies:              append([]uint64(nil), state.dependencies...),
		GlobalDependencies:        append([]string(nil), state.globalDependencies...),
		GlobalElementDependencies: append([]string(nil), state.globalElementDependencies...),
		RefParameters:             append([]bool(nil), state.refParameters...),
		RefDimensions:             cloneSummaryDimensions(state.refDimensions),
		ReturnKnown:               state.returnKnown, ReturnValue: state.returnValue, LiteralZeroReturn: state.literalZeroReturn,
		DirectRefReturn:  state.directRefReturn,
		ParameterTargets: append([]string(nil), state.parameterTargets...),
	}, true
}

func (c SummaryCallCapability) StateSnapshot() (CapabilityState, bool) {
	if c.Capability == nil {
		return CapabilityState{}, false
	}
	return c.Capability.StateSnapshot()
}

type PostTokenSnapshot struct {
	Function       string
	Policy         policy2.NamePolicy
	Profile        value2.EngineProfile
	SyntaxRevision string
	Identity       string
	ContextHash    [32]byte
	ContextCatalog bool
	Name           string
	Parameter      int
	Suffix         string
	Value          value2.Value
}

func (t SummaryPostToken) Snapshot() (PostTokenSnapshot, bool) {
	if !t.Valid() {
		return PostTokenSnapshot{}, false
	}
	return PostTokenSnapshot{
		Function: t.function, Policy: t.policy, Profile: t.profile,
		SyntaxRevision: t.syntax, Identity: t.identity, ContextHash: t.contextHash,
		ContextCatalog: t.contextCatalog, Name: t.name, Parameter: t.parameter,
		Suffix: t.suffix, Value: t.value,
	}, true
}

type PreservationSnapshot struct {
	Function       string
	Policy         policy2.NamePolicy
	Profile        value2.EngineProfile
	SyntaxRevision string
	Identity       string
	ContextHash    [32]byte
	ContextCatalog bool
	Effects        uint64
	Mutations      []mutation.MutationTarget
	RefMask        uint64
	ScopedWrites   []string
	ScopedUnknown  bool
}

func (t SummaryPreservationToken) Snapshot() (PreservationSnapshot, bool) {
	if !t.Valid() {
		return PreservationSnapshot{}, false
	}
	result := PreservationSnapshot{
		Function: t.function, Policy: t.policy, Profile: t.profile,
		SyntaxRevision: t.syntax, Identity: t.identity, ContextHash: t.contextHash,
		ContextCatalog: t.contextCatalog,
	}
	if t.footprint != nil {
		result.Effects = t.footprint.effects
		result.Mutations = append([]mutation.MutationTarget(nil), t.footprint.mutations...)
		result.RefMask = t.footprint.refMask
		result.ScopedWrites = append([]string(nil), t.footprint.scopedLocalWrites...)
		result.ScopedUnknown = t.footprint.scopedLocalUnknown
	}
	return result, true
}
