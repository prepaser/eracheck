package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestRetainedXMLCallMatchesOccurrence(t *testing.T) {
	arena := flowir.NewExprArena()
	first := flowir.NewOperandIRIn(arena, `"<r>"`)
	second := flowir.NewOperandIRIn(arena, `"<r>"`)
	outcomes := &executionOutcomes{}
	outcomes.recordDomain(0, domainOutcome{Outcome: execution.Failure(execution.Runtime, 1), failure: domainXMLDocument, name: "XML_GET", arena: first.Arena, operand: first.Expression})
	c := abstractCheckContext{outcomes: outcomes}
	if outcome, ok := c.retainedXMLCall(0, "XML_GET", []flowir.OperandIR{first}); !ok || outcome.failure != domainXMLDocument {
		t.Fatal("matching call did not recover its failure")
	}
	if _, ok := c.retainedXMLCall(0, "XML_GET", []flowir.OperandIR{second}); ok {
		t.Fatal("failure was reused for another call")
	}
	if _, ok := c.retainedXMLCall(0, "XML_SET", []flowir.OperandIR{first}); ok {
		t.Fatal("failure was reused for another operation")
	}
}
