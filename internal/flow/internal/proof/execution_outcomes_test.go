package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"
)

func TestFirstCauseRequiresOrderedEvidence(t *testing.T) {
	for _, reversed := range []bool{false, true} {
		var outcomes executionOutcomes
		first, second := execution.Failure(execution.Runtime, 0), execution.Failure(execution.Runtime, 2)
		if reversed {
			first, second = second, first
		}
		retainFailure(&outcomes, 0, first, failedOutput)
		retainFailure(&outcomes, 0, second, invalidTarget)
		if result := outcomes.at(0); !result.Failed() || result.evidence != nonUniqueFailure || result.Reached != 0 {
			t.Fatalf("unranked failure won by insertion order: %+v", result)
		}
		retainFailure(&outcomes, 0, execution.Rejection(execution.Runtime), rejectedCall)
		if outcomes.at(0).evidence != rejectedCall {
			t.Fatal("admission must precede operand execution")
		}
		retainFailure(&outcomes, 0, execution.Failure(execution.Construction, 1), rejectedConstruction)
		if outcomes.at(0).evidence != rejectedConstruction {
			t.Fatal("construction must precede runtime admission")
		}
	}
}
