package loop

import (
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type RangeWitness struct {
	Header, Next, IndexSource, Counter string
	Start, End, Step                   expr.ExprCertificate
	Array                              source.ArrayDeclarationWitness
	Body                               []string
	Execution                          *ExecutionWitness
	localScalars                       map[string]bool
	source                             *Source
}

type ExecutionWitness struct {
	BodyIndex, AccessOrdinal int
	Statement                string
	BodyLines                []ExecutionPhysicalLine
	Min, Max                 int
}

type ExecutionPhysicalLine struct{ Start, End uint32 }

type ReturnRegionsGuard struct {
	Source string
	Gate   ReturnRegionsGate
	Callee ReturnRegionIdentity
}

type VerificationFailure struct {
	Stage, Reason    string
	Node             int
	Expected, Actual value.Value
}

func witnessFailure(stage, reason string) (bool, VerificationFailure) {
	return false, VerificationFailure{Stage: stage, Reason: reason}
}
