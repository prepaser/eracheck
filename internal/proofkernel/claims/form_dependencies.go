package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Value = value.Value
type ValueKind = value.ValueKind
type EngineProfile = value.EngineProfile
type NameMatch = policy.NameMatch
type FormFact = application.FormFact
type FormTargetProof = application.FormTargetProof
type SummaryCallCapability = engine.SummaryCallCapability
type MutationDeclaration = lineage.MutationDeclaration
type RuntimeFactLineageWitness = lineage.RuntimeFactLineageWitness
type RuntimeFactTransition = lineage.RuntimeFactTransition
type RuntimeFactWitness = lineage.RuntimeFactWitness
type RuntimeStatementPreservationWitness = lineage.RuntimeStatementPreservationWitness
type RuntimeFactKind = lineage.RuntimeFactKind

const RuntimeFactDirectAssignment = lineage.RuntimeFactDirectAssignment

const (
	UnknownValue = value.UnknownValue
	IntegerValue = value.IntegerValue
	StringValue  = value.StringValue

	EngineCommon     = value.EngineCommon
	EngineEmueraEM   = value.EngineEmueraEM
	EngineEmuera1824 = value.EngineEmuera1824

	NameMatchUnknown = policy.NameMatchUnknown
	NameMatchFold    = policy.NameMatchFold
	NameMatchExact   = policy.NameMatchExact
)

func Constant(input int) Value  { return value.Constant(input) }
func String(input string) Value { return value.String(input) }
