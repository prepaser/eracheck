package summary

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestLiteralReturnSummaries(t *testing.T) {
	lines := []string{
		"@ONE", "#FUNCTION", "RETURNF 2",
		"@MIXED", "#FUNCTION", "RETURNF 1", "RETURNF 2",
		"@CHAINED", "#FUNCTION", "RETURNF ONE() + 1",
	}
	functions := map[string]flowir.Function{
		"ONE": {Name: "ONE", Expression: true}, "MIXED": {Name: "MIXED", Expression: true}, "CHAINED": {Name: "CHAINED", Expression: true},
	}
	bodies := summaryTestBodies("test.erb", lines, functions)
	plans := map[string]flowcall.FunctionReturnPlan{}
	for name, function := range functions {
		_, plan := flowcfg.FunctionCFGNodesWithReturnPlanInto(bodies[name], function, "", nil, true)
		plans[name] = plan
	}
	env := flowvalue.Env{"$FUNC:ONE": flowvalue.Constant(2)}
	if value := literalReturnValue(plans["ONE"], functions["ONE"], env); !value.IsConstant() || value.Min != 2 {
		t.Fatalf("ONE literal return = %#v", value)
	}
	if value := literalReturnValue(plans["MIXED"], functions["MIXED"], env); value.Tracked() {
		t.Fatalf("MIXED literal return = %#v", value)
	}
	if value := literalReturnValue(plans["CHAINED"], functions["CHAINED"], env); !value.IsConstant() || value.Min != 3 {
		t.Fatalf("CHAINED literal return = %#v", value)
	}
}
