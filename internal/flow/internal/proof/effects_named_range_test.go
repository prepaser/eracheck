package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestNamedRangeFunctionDependenciesReachDirectAndCFGChecks(t *testing.T) {
	const source = `VARSETEX("NUMBERS",0,0,BOUND_START(),BOUND_END())`
	arena := flowir.NewExprArena()
	id, ok := flowir.ParseExprInto(arena, source)
	if !ok {
		t.Fatal("failed to parse VARSETEX fixture")
	}
	namePolicy := pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}
	runtimeAuthority := flowcertificate.NewRuntimeProofContextWithPolicy(model.IRReader{}, nil, model.SemanticResult{Functions: []model.FunctionSymbol{{Name: "MAIN"}}, Globals: []model.GlobalSymbol{{Name: "NUMBERS", Dimensions: []int{5}, Known: true, Count: 1, Evidence: []model.DeclarationEvidence{{At: model.Location{File: "MAIN.ERH", Line: 1}, Source: "#DIM NUMBERS,5"}}}}}, model.LoaderFacts{}, namePolicy)
	catalog := testDeclarationSourceCatalog("#DIM NUMBERS,5", namePolicy)
	runtimeAuthority.Context = graph.NewContext(catalog)
	runtimeAuthority.BindSourceCatalogArrayAuthorities(catalog)
	result := &WorkResult{Metrics: &flowreport.Metrics{}, Audit: &Era200AuditCollector{}, SummaryRuntimeProof: runtimeAuthority}
	startAuthority := namedRangeReturnAuthority(t, "BOUND_START", "4", constant(4))
	endAuthority := namedRangeReturnAuthority(t, "BOUND_END", "6", constant(6))
	summaries := namedRangeSummaryTable(startAuthority, endAuthority)
	authority := flowcall.FunctionSummaryAuthorities(summaries)
	state := floweval.MapStateView{Values: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: constant(1), "$FUNC:BOUND_START": flowvalue.WithAbstractDependency(constant(4), flowvalue.AbstractCallProof, "$FUNC:BOUND_START"), "$FUNC:BOUND_END": flowvalue.WithAbstractDependency(constant(6), flowvalue.AbstractCallProof, "$FUNC:BOUND_END")}, Authority: authority, NamePolicy: namePolicy}
	checkAbstractNamedVarSetRangeID(namedRangeCheckContext{result: result, arena: arena, call: arena.NodeAt(id), evaluation: flowir.ExprRef{Arena: arena, ID: id}, evaluationSource: flowir.ExpressionSourceID(arena, id), state: state, dimensions: map[string][]int{"NUMBERS": {5}}})
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "ERA178" {
		t.Fatalf("named range diagnostics = %#v metrics=%+v audit=%#v", result.Diagnostics, result.Metrics.ProofClaims[flowreport.ProofNamedRangeFailure], result.Audit.ProofOutcomes)
	}

	root := t.TempDir()
	main := `@MAIN
#DIM MAYBE
PRINTV ` + source + "\n"
	if err := os.WriteFile(filepath.Join(root, "MAIN.ERB"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	sources := loaded.Project.SourceView()
	if len(sources) != 1 {
		t.Fatalf("typed sources = %#v", sources)
	}
	view := flowir.NewModelStatementView(sources[0].IR, sources)
	lines := make([]model.FlowLine, len(sources[0].Lines))
	for index, line := range sources[0].Lines {
		lines[index] = model.NewFlowLine(line.Statement, line.CFGCommand)
	}
	typedSource := flowir.Source{Path: sources[0].Path, Model: view, Flow: model.NewFlowFile(sources[0], lines)}
	cfgResult := &WorkResult{Metrics: &flowreport.Metrics{}, Audit: &Era200AuditCollector{}, SummaryRuntimeProof: runtimeAuthority}
	var cfgCalls []flowcall.Call
	cfgConfig := CfgStreamConfig{
		Result: cfgResult, Path: typedSource.Path, Source: &typedSource,
		Dimensions: map[string][]int{"NUMBERS": {5}}, NamedArrays: map[string][]int{"NUMBERS": {5}},
		Summaries: flowvalue.Env{
			flowvalue.AbstractEmueraEMProfileFact: constant(1),
			"$FUNC:BOUND_START":                   flowvalue.WithAbstractDependency(constant(4), flowvalue.AbstractCallProof, "$FUNC:BOUND_START"),
			"$FUNC:BOUND_END":                     flowvalue.WithAbstractDependency(constant(6), flowvalue.AbstractCallProof, "$FUNC:BOUND_END"),
		}, SymbolFacts: flowvalue.Env{},
		Available: map[string]bool{}, Calls: &cfgCalls, DeadLines: map[flowir.Location]bool{},
		Effects: summaries, Invocations: map[flowir.Location][]flowcall.SummaryInvocation{},
		Scratch: &flowcfg.Frame{}, Report: true, Engine: "emuera-em", Authority: authority,
		Metrics: cfgResult.Metrics, NamePolicy: namePolicy,
	}
	CheckCFGConfig(cfgConfig)
	if len(cfgResult.Diagnostics) != 1 || cfgResult.Diagnostics[0].Code != "ERA178" {
		t.Fatalf("CFG named range diagnostics = %#v metrics=%+v audit=%#v", cfgResult.Diagnostics, cfgResult.Metrics.ProofClaims[flowreport.ProofNamedRangeFailure], cfgResult.Audit.ProofOutcomes)
	}
}

type namedRangeAuthority struct {
	*proofSummaryAuthority
	value abstractValue
}

func namedRangeSummaryTable(values ...*namedRangeAuthority) map[string]flowcall.Summary {
	summaries := make(map[string]flowcall.Summary, len(values))
	for _, value := range values {
		for name, entry := range value.entries {
			summaries[name] = flowcall.Summary{
				Capability: entry.Capability, SourceRevision: entry.Revision,
				ReturnPure: true, ReturnValue: value.value, MayReturn: true,
				ReturnState: flowcall.FunctionReturnMay,
				Certified:   flowcall.SummaryCertifiedReturnValue | flowcall.SummaryCertifiedReturnExpression | flowcall.SummaryCertifiedDependencies | flowcall.SummaryCertifiedPurity,
			}
		}
	}
	return summaries
}

func namedRangeReturnAuthority(t *testing.T, name, source string, value abstractValue) *namedRangeAuthority {
	t.Helper()
	function := pksummary.SummaryFunction{
		Name: name, Header: "@" + name, ReturnDirective: "#FUNCTION", Profile: pkvalue.EngineEmueraEM,
		RequestCapability: true, NamePolicy: pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true},
		CFG:          graph.CFGCertificate{Profile: pkvalue.EngineEmueraEM, NamePolicy: pkpolicy.NamePolicy{Variables: pkpolicy.NameMatchFold, Functions: pkpolicy.NameMatchFold, Labels: pkpolicy.NameMatchFold, Configured: true}, Nodes: []graph.Node{{Source: "RETURNF " + source}}},
		ClaimEffects: pksummary.SummaryEffectEngine, ClaimReturn: flowcertificate.KernelProofValue(value), ClaimMayReturn: true, ClaimPure: true,
		DefinitionIdentity: "MAIN.ERB:1",
	}
	for index, text := range []string{"RETURNF " + source} {
		digest := sha256.Sum256([]byte(text))
		function.SourceLines = append(function.SourceLines, source2.FunctionLine{Index: index, Identity: "MAIN.ERB:" + strconv.Itoa(index+2), EndLine: index + 2, Source: text, SHA256: hex.EncodeToString(digest[:]), Active: true})
	}
	function.SourceLineCount = len(function.SourceLines)
	function.DefinitionEndLine = function.SourceLineCount + 1
	verified := pksummary.VerifySummaryClaims([]pksummary.SummaryFunction{function}, nil)[name]
	if verified.Capability == nil || !verified.Capability.Valid() || !verified.Capability.ValidForProfile(pkvalue.EngineEmueraEM) {
		t.Fatalf("invalid EM summary authority fixture: %#v", verified)
	}
	return &namedRangeAuthority{proofSummaryAuthority: &proofSummaryAuthority{entries: map[string]pksummary.SummaryCallCapability{name: {Capability: verified.Capability, Revision: verified.Capability.SourceRevision()}}}, value: value}
}
