package engine

import (
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestSummaryDebugOnlyArgumentsFollowDebugMode(t *testing.T) {
	node := graph.Node{Command: "ASSERT", Source: "ASSERT 1 / 0"}
	node.SetOperand("1 / 0")
	for _, test := range []struct {
		name  string
		debug bool
		fault bool
	}{
		{name: "release", debug: false, fault: false},
		{name: "debug", debug: true, fault: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := compileSummarySourceOperationWithDebug(node, newSummaryExpressionCache(), defaultNamePolicy(), defaultSyntaxPolicy(), test.debug, value.EngineEmueraEM)
			op, unsupported := (&summaryProgram{}).prepareSummaryOperation(SummaryFunction{Profile: value.EngineEmueraEM, Debug: test.debug}, source, newSummaryExpressionCache())
			wantOperands := 0
			if test.debug {
				wantOperands = 1
			}
			if unsupported || source.inactive != !test.debug || len(source.operands) != wantOperands {
				t.Fatalf("source=%#v unsupported=%v", source, unsupported)
			}
			operands := make([]summaryExprRef, len(source.operands))
			for i, operand := range source.operands {
				operands[i] = operand.expression
			}
			if got := summaryOperationFault(op, operands, SummaryFunction{Profile: value.EngineEmueraEM, Debug: test.debug}, nil); got != test.fault {
				t.Fatalf("fault=%v, want %v", got, test.fault)
			}
		})
	}
}

func TestSummaryRawPrintDoesNotDiscoverCalls(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Profile: value.EngineEmueraEM,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Command: "PRINTL", Source: "PRINTL STOP()"}}},
	}
	function.CFG.Nodes[0].SetOperand(strings.TrimPrefix(function.CFG.Nodes[0].Source, function.CFG.Nodes[0].Command+" "))
	program := compileSummaryProgram(function, map[string]summaryState{"STOP": {mayReturn: false}}, newSummaryExpressionCache())
	if len(program.operationOperands(program.operations[0])) != 0 {
		t.Fatalf("raw print retained evaluated operands: %#v", program.operations[0])
	}
	if len(program.calls[0]) != 0 {
		t.Fatalf("raw print discovered calls: %#v", program.calls[0])
	}
	if program.unknown != 0 {
		t.Fatalf("raw print made the summary unknown: %#v", program)
	}
}

func TestSummaryRawPrintFormRetainsEvaluatedFragments(t *testing.T) {
	function := SummaryFunction{
		Name: "F", Profile: value.EngineEmueraEM,
		CFG: graph.CFGCertificate{Nodes: []graph.Node{{Command: "PRINTFORM", Source: "PRINTFORM {STOP()}"}}},
	}
	function.CFG.Nodes[0].SetOperand(strings.TrimPrefix(function.CFG.Nodes[0].Source, function.CFG.Nodes[0].Command+" "))
	program := compileSummaryProgram(function, map[string]summaryState{"STOP": {mayReturn: false}}, newSummaryExpressionCache())
	if len(program.operationOperands(program.operations[0])) != 1 {
		t.Fatalf("formatted print lost evaluated fragment: %#v", program.operations[0])
	}
	if len(program.calls[0]) != 1 || program.calls[0][0].Target != "STOP" {
		t.Fatalf("formatted print calls = %#v", program.calls[0])
	}
}

func TestSummaryCapabilityBindsDebugMode(t *testing.T) {
	function := preservationSummaryFunction("SAFE", "RETURN")
	function.Debug = true
	capability := testSummaryCapability(t, function)
	bundle := SummaryCallCapability{Capability: capability, Revision: SummaryFunctionRevision(function), Debug: true}
	if !bundle.validRevision() {
		t.Fatal("matching debug mode rejected")
	}
	bundle.Debug = false
	if bundle.validRevision() || bundle.ValidForProfile(function.Profile) {
		t.Fatal("mismatched debug mode accepted")
	}
	function.Debug = false
	if capability.ValidFor(function) || capability.ValidForSource(function) {
		t.Fatal("debug capability authenticated release source")
	}
}
