package eval

import (
	"fmt"
	"strings"
	"testing"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

// branchLookupReader deliberately does not implement a useful RangeFacts.
// Branch-return evaluation must bind one selected REF element, not enumerate
// the caller's complete environment.
type branchLookupReader struct {
	facts      flowvalue.Env
	plan       *flowcall.BranchPlan
	name       string
	bundle     pksummary.SummaryCallCapability
	lookups    []string
	rangeCalls int
}

func (r *branchLookupReader) LookupFact(fact flowstate.FactKey) (flowvalue.Value, bool) {
	name := fact.Name
	r.lookups = append(r.lookups, name)
	value, ok := r.facts[name]
	return value, ok
}

func (r *branchLookupReader) RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool) {
	r.rangeCalls++
	panic("branch return lookup enumerated state")
}

func (r *branchLookupReader) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	if flowir.Key(name) != flowir.Key(r.name) {
		return nil, false
	}
	return r.plan, r.plan != nil
}

func (r *branchLookupReader) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	if flowir.Key(name) != flowir.Key(r.name) {
		return pksummary.SummaryCallCapability{}, false
	}
	return r.bundle, r.bundle.Capability != nil
}

func (r *branchLookupReader) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return r.LookupSummaryEntry(name)
}

func branchLookupBundle(t testing.TB, rank int, returnSource string) pksummary.SummaryCallCapability {
	t.Helper()
	declaration := "#DIM REF OUT"
	if rank == 1 {
		declaration += ",0"
	} else {
		declaration += ",0,0"
	}
	function := pksummary.SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE)",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false},
		Declarations:  []string{declaration, "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE == 0"}, {Source: "RETURNF " + returnSource},
			{Source: "ELSE"}, {Source: "RETURNF " + returnSource}, {Source: "ENDIF"},
		}},
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
	function.RequestCapability = true
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[function.Name]
	if verified.BranchReturn.Name() == "" || verified.Capability == nil {
		t.Fatalf("branch return capability was not certified: %#v", verified)
	}
	return pksummary.SummaryCallCapability{Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}
}

func branchLookupPlan(t testing.TB, ref bool, rank int, returnSource string) (*flowcall.BranchPlan, *flowir.Arena, abstractCallIR) {
	t.Helper()
	lines := []string{
		"@F(OUT, CHOICE)",
		"#FUNCTION",
		"IF CHOICE == 0",
		"RETURNF " + returnSource,
		"ELSE",
		"RETURNF " + returnSource,
		"ENDIF",
	}
	plan := &flowcall.BranchPlan{
		Flow: flowcall.SummaryControlFlow{
			Nodes: []flowcall.SummaryControlFlowNode{{Source: 2}, {Source: 3}, {Source: 5}},
			Edges: []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1, 2), flowgraph.NewCFGEdgeSet(), flowgraph.NewCFGEdgeSet()},
		},
		Source:     branchTestSource("MAIN.ERB", lines),
		Parameters: []string{"OUT:0", "CHOICE:0"},
		RefIndex:   -1,
	}
	if ref {
		plan.RefIndex, plan.RefRank = 0, rank
	}
	arena := flowir.NewExprArena()
	actuals := []model.ExprID{mustBranchExpr(t, arena, "TABLE"), mustBranchExpr(t, arena, "0")}
	return plan, arena, abstractCallIR{arena: arena, args: actuals}
}

func mustBranchExpr(t testing.TB, arena *flowir.Arena, source string) model.ExprID {
	t.Helper()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatalf("parse %q", source)
	}
	return id
}

func BenchmarkCertifiedBranchSelectedLookup(b *testing.B) {
	for _, unrelated := range []int{0, 10000} {
		b.Run(fmt.Sprint(unrelated), func(b *testing.B) {
			plan, _, call := branchLookupPlan(b, true, 1, "OUT:0")
			facts := flowvalue.Env{"$ARRAY:TABLE:0": flowvalue.Constant(7)}
			for index := range unrelated {
				facts[fmt.Sprintf("$ARRAY:UNRELATED:%d", index)] = flowvalue.Constant(index)
			}
			reader := &branchLookupReader{facts: facts, plan: plan, name: "F", bundle: branchLookupBundle(b, 1, "OUT:0"), lookups: make([]string, 0, 2)}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				reader.lookups = reader.lookups[:0]
				if value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F"); !ok || !value.IsConstant() || value.Min != 7 {
					b.Fatal("selected REF lookup lost its certified value")
				}
			}
		})
	}
}

func TestCertifiedBranchReturnDoesNotEnumerateCallerState(t *testing.T) {
	plan, _, call := branchLookupPlan(t, true, 1, "OUT:0")
	reader := &branchLookupReader{
		facts: flowvalue.Env{"$ARRAY:TABLE:0": flowvalue.Constant(7)}, plan: plan, name: "F",
		bundle: branchLookupBundle(t, 1, "OUT:0"),
	}
	value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F")
	if !ok || !value.IsConstant() || value.Min != 7 {
		t.Fatalf("certified value = %#v/%v", value, ok)
	}
	if reader.rangeCalls != 0 || len(reader.lookups) == 0 {
		t.Fatalf("reader accesses = %#v, range calls=%d", reader.lookups, reader.rangeCalls)
	}
	for _, name := range reader.lookups {
		if name != "$ARRAY:TABLE:0" {
			t.Fatalf("reader accessed unrelated fact %q", name)
		}
	}
}

func TestCertifiedBranchReturnLookupDoesNotScaleWithUnrelatedFacts(t *testing.T) {
	counts := make([]int, 2)
	keys := make([][]string, 2)
	for index, unrelated := range []int{0, 10000} {
		plan, _, call := branchLookupPlan(t, true, 1, "OUT:0")
		facts := flowvalue.Env{"$ARRAY:TABLE:0": flowvalue.Constant(9)}
		for i := 0; i < unrelated; i++ {
			facts[fmt.Sprintf("$ARRAY:UNRELATED:%d", i)] = flowvalue.Constant(i)
		}
		reader := &branchLookupReader{facts: facts, plan: plan, name: "F", bundle: branchLookupBundle(t, 1, "OUT:0")}
		if _, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F"); !ok {
			t.Fatalf("unrelated=%d did not produce a certified result", unrelated)
		}
		if reader.rangeCalls != 0 {
			t.Fatalf("unrelated=%d enumerated caller state %d times", unrelated, reader.rangeCalls)
		}
		counts[index], keys[index] = len(reader.lookups), append([]string(nil), reader.lookups...)
	}
	if counts[0] != counts[1] || counts[0] == 0 {
		t.Fatalf("lookup counts small/large = %v", counts)
	}
	for index := range keys[0] {
		if keys[0][index] != keys[1][index] || keys[0][index] != "$ARRAY:TABLE:0" {
			t.Fatalf("lookup keys small/large = %#v", keys)
		}
	}
}

func TestCertifiedBranchReturnUsesSelectedRankTwoElement(t *testing.T) {
	plan, _, call := branchLookupPlan(t, true, 2, "OUT:0:CHOICE")
	call.args[1] = mustBranchExpr(t, call.arena, "1")
	reader := &branchLookupReader{
		facts: flowvalue.Env{"$ARRAY:TABLE:0:1": flowvalue.Constant(13)}, plan: plan, name: "F",
		bundle: branchLookupBundle(t, 2, "OUT:0:CHOICE"),
	}
	value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F")
	if !ok || !value.IsConstant() || value.Min != 13 {
		t.Fatalf("rank-two value = %#v/%v", value, ok)
	}
	if len(reader.lookups) == 0 {
		t.Fatalf("rank-two accesses = %#v", reader.lookups)
	}
	for _, name := range reader.lookups {
		if name != "$ARRAY:TABLE:0:1" {
			t.Fatalf("rank-two accessed unrelated fact %q", name)
		}
	}
}

func TestCertifiedBranchReturnUsesDefaultFormalSlot(t *testing.T) {
	plan, _, call := branchLookupPlan(t, true, 1, "OUT:0")
	call.args = call.args[:1]
	plan.Defaults = []flowvalue.Value{flowvalue.Unknown(), flowvalue.Constant(0)}
	reader := &branchLookupReader{
		facts: flowvalue.Env{"$ARRAY:TABLE:0": flowvalue.Constant(17)}, plan: plan, name: "F",
		bundle: branchLookupBundleWithDefault(t),
	}
	value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F")
	if !ok || !value.IsConstant() || value.Min != 17 {
		t.Fatalf("default-slot value = %#v/%v", value, ok)
	}
	for _, name := range reader.lookups {
		if name != "$ARRAY:TABLE:0" {
			t.Fatalf("default-slot accessed unrelated fact %q", name)
		}
	}
}

func TestCertifiedBranchReturnSkipsUnselectedREFBranch(t *testing.T) {
	plan, _, call := branchLookupPlan(t, true, 1, "OUT:0")
	plan.Source = branchTestSource("MAIN.ERB", []string{
		"@F(OUT, CHOICE)", "#FUNCTION", "IF CHOICE == 0", "RETURNF 1", "ELSE", "RETURNF OUT:0", "ENDIF",
	})
	reader := &branchLookupReader{
		facts: flowvalue.Env{}, plan: plan, name: "F",
		bundle: branchLookupBundleMixed(t),
	}
	value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F")
	if !ok || !value.IsConstant() || value.Min != 1 {
		t.Fatalf("literal branch = %#v/%v", value, ok)
	}
	if len(reader.lookups) != 0 || reader.rangeCalls != 0 {
		t.Fatalf("unselected REF branch read state: %#v, ranges=%d", reader.lookups, reader.rangeCalls)
	}
}

func TestCertifiedScalarBranchDoesNotReadREFState(t *testing.T) {
	plan, _, call := branchLookupPlan(t, false, 0, "1")
	call.args = call.args[1:]
	plan.Parameters = []string{"CHOICE:0"}
	plan.Source = branchTestSource("MAIN.ERB", []string{
		"@F(CHOICE)", "#FUNCTION", "IF CHOICE == 0", "RETURNF 1", "ELSE", "RETURNF 2", "ENDIF",
	})
	reader := &branchLookupReader{facts: flowvalue.Env{}, plan: plan, name: "F", bundle: branchLookupBundleScalar(t)}
	if value, ok := evalCertifiedBranchReturn(call, Context{Reader: reader}, "F"); !ok || !value.IsConstant() || value.Min != 1 {
		t.Fatalf("scalar branch = %#v/%v", value, ok)
	}
	if len(reader.lookups) != 0 || reader.rangeCalls != 0 {
		t.Fatalf("scalar branch read REF state: %#v, ranges=%d", reader.lookups, reader.rangeCalls)
	}
}

func branchLookupBundleScalar(t *testing.T) pksummary.SummaryCallCapability {
	t.Helper()
	function := pksummary.SummaryFunction{
		Name: "F", Header: "@F(CHOICE)", Parameters: []string{"CHOICE"}, ParameterTargets: []string{"CHOICE:0"},
		RefParameters: []bool{false}, Declarations: []string{"#DIM CHOICE"},
		CFG:             graph.CFGCertificate{Nodes: []graph.Node{{Source: "IF CHOICE == 0"}, {Source: "RETURNF 1"}, {Source: "ELSE"}, {Source: "RETURNF 2"}, {Source: "ENDIF"}}},
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
	function.RequestCapability = true
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[function.Name]
	if verified.BranchReturn.Name() == "" || verified.Capability == nil {
		t.Fatal("scalar branch capability was not certified")
	}
	return pksummary.SummaryCallCapability{Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}
}

func branchLookupBundleWithDefault(t *testing.T) pksummary.SummaryCallCapability {
	t.Helper()
	function := pksummary.SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE=0)",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false},
		Declarations:  []string{"#DIM REF OUT,0", "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE == 0"}, {Source: "RETURNF OUT:0"},
			{Source: "ELSE"}, {Source: "RETURNF OUT:0"}, {Source: "ENDIF"},
		}},
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
	function.RequestCapability = true
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[function.Name]
	if verified.BranchReturn.Name() == "" || verified.Capability == nil {
		t.Fatal("default-slot branch capability was not certified")
	}
	return pksummary.SummaryCallCapability{Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}
}

func branchLookupBundleMixed(t *testing.T) pksummary.SummaryCallCapability {
	t.Helper()
	function := pksummary.SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE)",
		Parameters: []string{"OUT", "CHOICE"}, ParameterTargets: []string{"OUT:0", "CHOICE:0"},
		RefParameters: []bool{true, false},
		Declarations:  []string{"#DIM REF OUT,0", "#DIM CHOICE"},
		CFG: graph.CFGCertificate{Nodes: []graph.Node{
			{Source: "IF CHOICE == 0"}, {Source: "RETURNF 1"},
			{Source: "ELSE"}, {Source: "RETURNF OUT:0"}, {Source: "ENDIF"},
		}},
		ReturnDirective: "#FUNCTION", RequestBranchReturn: true,
	}
	function.RequestCapability = true
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[function.Name]
	if verified.BranchReturn.Name() == "" || verified.Capability == nil {
		t.Fatal("mixed branch capability was not certified")
	}
	return pksummary.SummaryCallCapability{Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}
}

func branchTestSource(path string, lines []string) flowir.Source {
	sourceText := strings.Join(lines, "\n")
	builder := model.NewIRBuilder([]string{sourceText})
	lineRecords := make([]model.SourceLine, 0, len(lines))
	flowLines := make([]model.FlowLine, 0, len(lines))
	statementIDs := make([]model.StatementID, len(lines))
	offset := 0
	for index, raw := range lines {
		parsed := model.ParseStatement(raw)
		text := builder.SourceText(1, uint32(offset), uint32(len(raw)))
		detail := model.StatementDetail{}
		if parsed.Operands != "" {
			expression := builder.AddOperand(builder.SourceText(1, uint32(offset)+parsed.OperandStart, uint32(len(parsed.Operands))))
			detail.Expression = expression
		}
		detailID := builder.AddStatementDetail(detail)
		flags := model.StatementFlags(0)
		if detail.Expression != 0 {
			flags |= model.StatementEvaluatedParsed
		}
		record := model.StatementRecord{
			Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(index + 1), Column: 1},
			Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name), Target: builder.Intern(parsed.Target),
			First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind, TokenCount: parsed.TokenCount,
			OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detailID, Flags: flags,
		}
		id := builder.AddStatement(record)
		statementIDs[index] = id
		lineRecords = append(lineRecords, model.SourceLine{
			Line: uint32(index + 1), EndLine: uint32(index + 1), Statement: id, CFGCommand: model.CFGNone,
			Analyze: true, TextRef: text,
		})
		flowLines = append(flowLines, model.NewFlowLine(id, model.CFGNone))
		offset += len(raw) + 1
	}
	source := model.SourceFile{ID: 1, Path: path, Text: sourceText, Lines: lineRecords, IR: builder.Reader()}
	view := flowir.NewModelStatementView(source.IR, []model.SourceFile{source})
	return flowir.Source{Path: path, Model: view, Flow: model.NewFlowFile(source, flowLines)}
}
