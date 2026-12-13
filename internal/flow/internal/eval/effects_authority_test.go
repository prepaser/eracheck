package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestUncertifiedSummaryCannotPreserveMutableFacts(t *testing.T) {
	out := flowvalue.Env{
		"GLOBAL":        flowvalue.Constant(1),
		"$ARRAY:A:0":    flowvalue.Constant(2),
		"$STATE:MAP:id": flowvalue.Constant(1),
	}
	summary := flowcall.Summary{
		Globals:      map[string]bool{"OTHER": true},
		GlobalValues: map[string]flowvalue.Value{"GLOBAL": flowvalue.Constant(3)},
		Effects:      contracts.EffectCharacter,
	}
	applyFunctionEffect(out, summary, flowcall.SummaryInvocation{})
	for fact := range out {
		if !flowvalue.ImmutableAbstractName(fact) {
			t.Fatalf("uncertified summary preserved %q: %#v", fact, out)
		}
	}
}
