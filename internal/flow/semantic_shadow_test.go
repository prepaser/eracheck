package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowsummary "github.com/prepaser/eracheck/internal/flow/internal/summary"

	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/semantic"
)

func TestProjectSemanticPassMatchesFunctionSymbols(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	source := "@MAIN(A = 1, B)\n#DIM A, 3\n#FUNCTION\n$START\nCALL HELPER, A\nGOTO START\nRETURNF A\n@EVENTFIRST\n#SINGLE\nRETURN\n@HELPER(X)\nRETURN\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	semanticResult := semantic.Analyze(loaded.Project, config)
	flowSemantics := semanticResult
	project, err := analyzeLoadedProject(root, loaded.Project, &flowSemantics, config)
	if err != nil {
		t.Fatal(err)
	}
	if len(semanticResult.Functions) != len(project.functions) {
		t.Fatalf("semantic functions = %#v; flow functions = %#v", semanticResult.Functions, project.functions)
	}
	adapted := functionsFromSemantic(semanticResult)
	if !reflect.DeepEqual(adapted, project.functions) {
		t.Fatalf("adapted semantic functions = %#v; flow functions = %#v", adapted, project.functions)
	}
	assertSemanticFunctionsMatch(t, semanticResult, project.functions)
	assertSemanticCallsMatch(t, semanticResult.Calls, project.calls)
	if len(semanticResult.Jumps) != 1 || !semanticResult.Jumps[0].Known {
		t.Fatalf("semantic jumps = %#v", semanticResult.Jumps)
	}
}

func assertSemanticFunctionsMatch(t *testing.T, result model.SemanticResult, functions map[string]flowir.Function) {
	t.Helper()
	for _, symbol := range result.Functions {
		fn, ok := functions[flowir.Key(symbol.Name)]
		if !ok {
			t.Fatalf("missing flow function %q", symbol.Name)
		}
		if symbol.Expression != fn.Expression || symbol.StringReturn != fn.StringReturn ||
			symbol.Definite != fn.Definite || symbol.Ambiguous != fn.Ambiguous || symbol.Duplicate != fn.Duplicate ||
			len(symbol.Header.Parameters) != fn.ParamCount || symbol.HasReturnF != fn.HasReturnF {
			t.Fatalf("semantic function = %#v; flow function = %#v", symbol, fn)
		}
	}
}

func assertSemanticCallsMatch(t *testing.T, calls []model.CallReference, flowCalls []flowcall.Call) {
	t.Helper()
	if len(calls) != 1 || len(flowCalls) != 1 {
		t.Fatalf("semantic calls = %#v; flow calls = %#v", calls, flowCalls)
	}
	semanticCall, flowCall := calls[0], flowCalls[0]
	if semanticCall.Target != flowCall.Target || semanticCall.Owner != flowCall.Fn || semanticCall.Op != flowCall.Op || semanticCall.ArgumentCount != len(flowCall.Args) {
		t.Fatalf("semantic call = %#v; flow call = %#v", semanticCall, flowCall)
	}
	if len(flowCall.Actuals) != 1 || !flowCall.Actuals[0].Parsed || flowCall.Actuals[0].Value.Kind != model.ActualName || flowCall.Actuals[0].Value.Name != "A" {
		t.Fatalf("flow call actuals = %#v", flowCall.Actuals)
	}
}

func TestSemanticExpressionOperandsPreserveIndexedActual(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_VALUES,2\nUSER_VALUES:1=7\nIF READ_ITEM(USER_VALUES:1)==7\nPRINTL yes\nENDIF\nRETURN\n@READ_ITEM(ARG)\n#FUNCTION\nRETURNF ARG\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, Options{Engine: "emuera-em", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Engine: config.Engine, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
		Debug: config.Debug,
	})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(loaded.Project, config)
	if len(loaded.Candidates) != 0 || len(semantics.Candidates) != 0 {
		t.Fatalf("invalid fixture: frontend=%#v semantic=%#v", loaded.Candidates, semantics.Candidates)
	}
	refs := expressionsFromSemantic(semantics)
	if len(refs) != 1 || refs[0].Target != "READ_ITEM" || len(refs[0].Actuals) != 1 {
		t.Fatalf(testRefsFormat, refs)
	}
	actual := refs[0].Actuals[0]
	if !actual.Parsed || actual.Value.Kind != model.ActualElement || actual.Value.Name != "USER_VALUES" || actual.Value.Suffix != ":1" {
		t.Fatalf("actual = %#v", actual)
	}
	semanticRefs := append([]model.ExpressionReference(nil), semantics.Expressions...)
	project, err := analyzeLoadedProject(root, loaded.Project, &semantics, config)
	if err != nil {
		t.Fatal(err)
	}
	if missing, extra := expressionReferenceParity(t, refs, semanticRefs, project.namePolicy); missing != 0 || extra != 0 {
		t.Fatalf("semantic reference identity mismatch: missing=%d extra=%d", missing, extra)
	}
	changed := append([]flowcall.ExprRef(nil), refs...)
	changed[0].Site++
	if missing, extra := expressionReferenceParity(t, changed, semanticRefs, project.namePolicy); missing != 1 || extra != 1 {
		t.Fatalf("changed call site escaped parity: missing=%d extra=%d", missing, extra)
	}
	found := false
	for _, diagnostic := range project.result.Diagnostics {
		found = found || diagnostic.Code == "ERA200" && diagnostic.Line == 4 && strings.Contains(diagnostic.Message, "provably true")
	}
	if project.result.Errors != 0 || !found {
		t.Fatalf("indexed semantic argument did not reach flow: %#v", project.result.Diagnostics)
	}
}

func TestSemanticExpressionReferencesFeedFunctionSummaries(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nKEEP = 4\nVALUE = CHAINED()\nIF KEEP == 4 && VALUE == 3\nPRINTL live\nENDIF\n@CHAINED\n#FUNCTION\nRETURNF CONST_FUNC() + 1\n@CONST_FUNC\n#FUNCTION\nRETURNF ABS(-2)\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	refs := semanticExpressionRefsForTest(t, root, Options{})
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf(testRefsFormat, refs)
	}
	for _, name := range []string{"CONST_FUNC", "CHAINED"} {
		summary := project.functionSummaries[name]
		facts := flowcall.FunctionSummaryFacts(map[string]flowcall.Summary{name: summary})
		if !facts["$FUNC:"+name].IsConstant() || !summary.ReturnPure {
			t.Fatalf("%s summary = %#v", name, summary)
		}
	}
	invocations := flowsummary.ResolvedSummaryInvocations(project.calls, refs, project.functionSummaries)
	if len(invocations[flowir.Location{File: filepath.Join(root, "main.erb"), Line: 3, Column: 1}]) != 1 {
		t.Fatalf("invocations = %#v", invocations)
	}
	found := false
	for _, diagnostic := range project.result.Diagnostics {
		found = found || diagnostic.Code == "ERA200" && diagnostic.Line == 4
	}
	if !found {
		t.Fatalf("diagnostics = %#v metrics=%#v", project.result.Diagnostics, project.metrics)
	}
}

func semanticExpressionRefsForTest(t *testing.T, root string, options Options) []flowcall.ExprRef {
	t.Helper()
	config, err := frontend.ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, Defines: config.Defines, Debug: config.Debug,
		TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(),
		ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return expressionsFromSemantic(semantic.Analyze(loaded.Project, config))
}

func TestSemanticCorpusFunctionParity(t *testing.T) {
	root := os.Getenv("ERACHECK_SEMANTIC_CORPUS")
	if root == "" {
		t.Skip("ERACHECK_SEMANTIC_CORPUS is not set")
	}
	config, err := frontend.ResolveConfig(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
		Debug: config.Debug,
	})
	if err != nil {
		t.Fatal(err)
	}
	semantics := semantic.Analyze(loaded.Project, config)
	flowSemantics := semantics
	project, err := analyzeLoadedProject(root, loaded.Project, &flowSemantics, config)
	if err != nil {
		t.Fatal(err)
	}
	adapted := functionsFromSemantic(semantics)
	functionsEqual := reflect.DeepEqual(adapted, project.functions)
	missing, changed, extra := compareSemanticFunctions(t, adapted, project.functions)
	globals := globalsFromSemantic(semantics)
	legacyCalls := legacyStaticCallReferences(project.calls, project.functions, loaded.Project.SourceView())
	semanticCalls := append([]model.CallReference(nil), semantics.Calls...)
	for i := range semanticCalls {
		semanticCalls[i].Arguments = nil
	}
	callsEqual := slices.EqualFunc(semanticCalls, legacyCalls, func(a, b model.CallReference) bool { return reflect.DeepEqual(a, b) })
	legacyForms := legacyFormReferences(project.formRefs)
	formsEqual := slices.EqualFunc(semantics.Forms, legacyForms, func(a, b model.FormReference) bool { return reflect.DeepEqual(a, b) })
	logFirstFormMismatch(t, semantics.Forms, legacyForms, formsEqual)
	logFirstCallMismatch(t, semantics.Calls, legacyCalls, callsEqual)
	refs := expressionsFromSemanticWithPolicy(semantics, project.namePolicy)
	expressionMissing, expressionExtra := expressionReferenceParity(t, refs, semantics.Expressions, project.namePolicy)
	if functionsEqual && reflect.DeepEqual(globals, project.globalDecls) && callsEqual && formsEqual && expressionMissing == 0 && expressionExtra == 0 {
		return
	}
	globalMissing, globalChanged, globalExtra := compareSemanticGlobals(t, globals, project.globalDecls)
	t.Fatalf(
		"semantic parity: functions missing=%d changed=%d extra=%d; globals missing=%d changed=%d extra=%d; calls=%d/%d equal=%t; forms=%d/%d equal=%t; expressions missing=%d extra=%d",
		missing, changed, extra, globalMissing, globalChanged, globalExtra,
		len(semantics.Calls), len(legacyCalls), callsEqual,
		len(semantics.Forms), len(legacyForms), formsEqual, expressionMissing, expressionExtra,
	)
}

func compareSemanticFunctions(t *testing.T, got, want map[string]flowir.Function) (missing, changed, extra int) {
	t.Helper()
	for name, wantFn := range want {
		gotFn, ok := got[name]
		if !ok {
			missing++
		} else if !reflect.DeepEqual(gotFn, wantFn) {
			changed++
			if changed <= 5 {
				t.Logf("%s semantic=%#v flow=%#v", name, gotFn, wantFn)
			}
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			extra++
		}
	}
	return missing, changed, extra
}

func logFirstFormMismatch(t *testing.T, semanticForms, legacyForms []model.FormReference, equal bool) {
	t.Helper()
	if equal {
		return
	}
	for i := 0; i < min(len(semanticForms), len(legacyForms)); i++ {
		if !reflect.DeepEqual(semanticForms[i], legacyForms[i]) {
			t.Logf("first form mismatch at %d: semantic=%#v legacy=%#v", i, semanticForms[i], legacyForms[i])
			return
		}
	}
}

func logFirstCallMismatch(t *testing.T, semanticCalls, legacyCalls []model.CallReference, equal bool) {
	t.Helper()
	if equal {
		return
	}
	for i := 0; i < min(len(semanticCalls), len(legacyCalls)); i++ {
		if !reflect.DeepEqual(semanticCalls[i], legacyCalls[i]) {
			t.Logf("first call mismatch at %d: semantic=%#v legacy=%#v", i, semanticCalls[i], legacyCalls[i])
			return
		}
	}
}

func compareSemanticGlobals(t *testing.T, got, want map[string]flowir.GlobalDecl) (missing, changed, extra int) {
	t.Helper()
	missing, changed = compareWantedSemanticGlobals(t, got, want)
	extra = countExtraSemanticGlobals(t, got, want)
	return missing, changed, extra
}

func compareWantedSemanticGlobals(t *testing.T, got, want map[string]flowir.GlobalDecl) (missing, changed int) {
	t.Helper()
	for name, wantGlobal := range want {
		gotGlobal, ok := got[name]
		if !ok {
			missing++
			if missing <= 10 {
				t.Logf("missing semantic global %s=%#v", name, wantGlobal)
			}
		} else if !reflect.DeepEqual(gotGlobal, wantGlobal) {
			changed++
			if changed <= 5 {
				t.Logf("global %s semantic=%#v flow=%#v", name, gotGlobal, wantGlobal)
			}
		}
	}
	return missing, changed
}

func countExtraSemanticGlobals(t *testing.T, got, want map[string]flowir.GlobalDecl) (extra int) {
	t.Helper()
	for name := range got {
		if _, ok := want[name]; !ok {
			extra++
			if extra <= 10 {
				t.Logf("extra semantic global %s=%#v", name, got[name])
			}
		}
	}
	return extra
}

func expressionReferenceParity(t *testing.T, flowRefs []flowcall.ExprRef, semanticRefs []model.ExpressionReference, policy pkpolicy.NamePolicy) (missing, extra int) {
	t.Helper()
	counts := make(map[string]int, len(semanticRefs))
	semanticByIdentity := make(map[string]model.ExpressionReference, len(semanticRefs))
	for _, ref := range semanticRefs {
		if !ref.Flow {
			continue
		}
		owner, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, ref.Owner)
		target := flowir.FunctionReferenceName(policy, ref.Target)
		if !ok || target == "" {
			continue
		}
		identity := expressionReferenceIdentity(modelLocationValue(ref.At), owner, target, ref.Statement, ref.Site, modelArgumentSources(ref.Arguments))
		counts[identity]++
		semanticByIdentity[identity] = ref
	}
	missing, missingByTarget, missingExamples := collectMissingExpressionReferences(flowRefs, counts)
	extra, extraByTarget, extraExamples := collectExtraExpressionReferences(counts, semanticByIdentity)
	if missing != 0 || extra != 0 {
		t.Logf("expression missing targets=%v examples=%q", missingByTarget, missingExamples)
		t.Logf("expression extra targets=%v examples=%q", extraByTarget, extraExamples)
	}
	return missing, extra
}

func collectMissingExpressionReferences(flowRefs []flowcall.ExprRef, counts map[string]int) (int, map[string]int, []string) {
	missing, targets, examples := 0, map[string]int{}, []string{}
	for _, ref := range flowRefs {
		identity := expressionReferenceIdentity(ref.At, ref.Fn, ref.Target, ref.Statement, ref.Site, ref.Args)
		if counts[identity] == 0 {
			missing++
			targets[flowir.Key(ref.Target)]++
			if len(examples) < 10 {
				examples = append(examples, identity)
			}
		} else {
			counts[identity]--
		}
	}
	return missing, targets, examples
}

func collectExtraExpressionReferences(counts map[string]int, refs map[string]model.ExpressionReference) (int, map[string]int, []string) {
	extra, targets, examples := 0, map[string]int{}, []string{}
	for identity, count := range counts {
		extra += count
		if count != 0 {
			targets[flowir.Key(refs[identity].Target)] += count
			if len(examples) < 10 {
				examples = append(examples, identity)
			}
		}
	}
	return extra, targets, examples
}

func modelLocationValue(at model.Location) flowir.Location {
	return flowir.Location{File: at.File, Line: at.Line, Column: at.Column}
}

func modelArgumentSources(arguments []model.Argument) []string {
	values := make([]string, len(arguments))
	for i := range arguments {
		values[i] = arguments[i].Source
	}
	return values
}

func expressionReferenceIdentity(at flowir.Location, owner, target string, statement model.StatementID, site uint32, arguments []string) string {
	var identity strings.Builder
	identity.WriteString(at.File)
	identity.WriteByte(0)
	identity.WriteString(strconv.Itoa(at.Line))
	identity.WriteByte(0)
	identity.WriteString(strconv.Itoa(at.Column))
	identity.WriteByte(0)
	identity.WriteString(owner)
	identity.WriteByte(0)
	identity.WriteString(target)
	identity.WriteByte(0)
	identity.WriteString(strconv.FormatUint(uint64(statement), 10))
	identity.WriteByte(0)
	identity.WriteString(strconv.FormatUint(uint64(site), 10))
	for _, argument := range arguments {
		identity.WriteByte(0)
		identity.WriteString(strings.TrimSpace(argument))
	}
	return identity.String()
}

func legacyFormReferences(refs []flowcall.FormRef) []model.FormReference {
	out := make([]model.FormReference, len(refs))
	for i, ref := range refs {
		out[i] = model.FormReference{At: model.Location{File: ref.At.File, Line: ref.At.Line, Column: ref.At.Column}, Owner: ref.Fn, Prefix: ref.Prefix}
	}
	return out
}

func legacyStaticCallReferences(calls []flowcall.Call, functions map[string]flowir.Function, sources []model.SourceFile) []model.CallReference {
	commands := sourceCommands(sources)
	refs := make([]model.CallReference, 0, len(calls))
	for _, c := range calls {
		if !flowir.IsStaticCall(c.Op) || !flowir.IsStaticCall(commands[flowir.Location{File: c.At.File, Line: c.At.Line, Column: c.At.Column}]) {
			continue
		}
		owner, ownerOK := functions[c.Fn]
		target, targetOK := functions[flowir.Key(c.Target)]
		refs = append(refs, model.CallReference{
			At: model.Location{File: c.At.File, Line: c.At.Line, Column: c.At.Column}, Owner: c.Fn, Op: c.Op, Target: c.Target,
			ArgumentCount: len(c.Args), ParameterCount: target.ParamCount, Optional: c.Optional,
			OwnerResolved:  c.Fn == "" || ownerOK && !owner.Ambiguous,
			TargetDefinite: target.Definite,
			TargetDefined:  targetOK, TargetAmbiguous: target.Ambiguous,
			TargetExpression: target.Expression, HasSignature: target.HasSignature,
		})
	}
	slices.SortStableFunc(refs, func(a, b model.CallReference) int {
		if n := strings.Compare(a.At.File, b.At.File); n != 0 {
			return n
		}
		if a.At.Line != b.At.Line {
			return a.At.Line - b.At.Line
		}
		return a.At.Column - b.At.Column
	})
	return refs
}

func sourceCommands(sources []model.SourceFile) map[flowir.Location]string {
	commands := map[flowir.Location]string{}
	for _, source := range sources {
		for _, line := range source.Lines {
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			commands[flowir.Location{File: source.Path, Line: int(line.Line), Column: 1}] = source.StatementAt(line.Statement).Command
		}
	}
	return commands
}
