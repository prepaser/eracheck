package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func projectWrite(t testing.TB, root, name, source string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hasProjectDiagnostic(project *projectIR, code string, line int) bool {
	for _, diagnostic := range project.result.Diagnostics {
		if diagnostic.Code == code && diagnostic.Line == line {
			return true
		}
	}
	return false
}

func projectSummaryConditionLine(source string) int {
	position := strings.LastIndex(source, "\nIF ")
	if position < 0 {
		return 0
	}
	return strings.Count(source[:position], "\n") + 2
}

func projectSummaryHasProvenFalseCondition(project *projectIR, line int) bool {
	for _, diagnostic := range project.result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == line && diagnostic.Message == "condition is provably false from abstract data flow" {
			return true
		}
	}
	return false
}

func TestNestedAssignmentReferencePostState(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", `@MAIN
#DIM USER_ARRAY,2
#DIM USER_ZERO
#DIM USER_RESULT
USER_RESULT = USER_WRAP(USER_ARRAY)
IF USER_ARRAY:1 != 7
USER_ZERO = 0
PRINTV 1 / USER_ZERO
ENDIF
RETURN
@USER_MUTATE(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
USER_REF:1 = 7
RETURNF 0
@USER_WRAP(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
#DIM USER_TMP
USER_TMP = USER_MUTATE(USER_REF)
RETURNF 0
`)
	project, err := analyzeProject(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	post := project.functionSummaries["USER_WRAP"].RefElementValues[0][":1"]
	if !post.IsConstant() || post.Min != 7 {
		t.Fatalf("nested assignment REF post-state was not restored: %#v", project.functionSummaries["USER_WRAP"])
	}
	if hasProjectDiagnostic(project, "ERA146", 8) {
		t.Fatalf("nested assignment REF post-state retained a false divisor diagnostic: %+v", project.result.Diagnostics)
	}
}

func TestBareReferenceZeroPostStateRestoresArrayAlias(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", `@MAIN
#DIM USER_ARRAY,2
#DIM USER_ZERO
USER_ZERO = 0
CALLF USER_SET, USER_ARRAY
IF USER_ARRAY:0 != 7
USER_ZERO = 0
PRINTV 1 / USER_ZERO
ENDIF
RETURN
@USER_SET(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
USER_REF = 7
RETURNF 0
`)
	project, err := analyzeProject(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["USER_SET"]
	if value := summary.RefValues[0]; !value.IsConstant() || value.Min != 7 || !summary.CertifiedPost.Ref(0) {
		t.Fatalf("bare REF post-state was not certified: %#v", summary)
	}
	if hasProjectDiagnostic(project, "ERA146", 8) {
		t.Fatalf("bare REF element-zero alias was not restored: %+v", project.result.Diagnostics)
	}
}

func TestNestedConditionalReferencePostStateRemainsUnknown(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", `@MAIN
#DIM USER_ARRAY,2
#DIM USER_RESULT
#DIM USER_ZERO
USER_RESULT = USER_WRAP(USER_ARRAY)
IF USER_ARRAY:1 != 7
USER_ZERO = 0
PRINTV 1 / USER_ZERO
ENDIF
RETURN
@USER_MUTATE(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
USER_REF:1 = 7
RETURNF 0
@USER_WRAP(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
#DIM USER_TMP
USER_TMP = RAND(2) ? USER_MUTATE(USER_REF) # 0
RETURNF 0
`)
	project, err := analyzeProject(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if project.functionSummaries["USER_WRAP"].RefElementValues[0][":1"].Tracked() {
		t.Fatalf("conditional nested REF write was treated as unconditional: %#v", project.functionSummaries["USER_WRAP"])
	}
	if !hasProjectDiagnostic(project, "ERA146", 8) {
		t.Fatalf("conditional nested REF write lost its conservative barrier: %+v", project.result.Diagnostics)
	}
}

func TestRepeatedNestedReferencePostStateRemainsUnknown(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", `@MAIN
#DIM USER_ARRAY,2
#DIM USER_RESULT
#DIM USER_ZERO
USER_RESULT = USER_WRAP(USER_ARRAY)
IF USER_ARRAY:1 != 7
USER_ZERO = 0
PRINTV 1 / USER_ZERO
ENDIF
RETURN
@USER_MUTATE(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
USER_REF:1 = 7
RETURNF 0
@USER_WRAP(USER_REF)
#FUNCTION
#DIM REF USER_REF,0
#DIM USER_TMP
USER_TMP = USER_MUTATE(USER_REF) + USER_MUTATE(USER_REF)
RETURNF 0
`)
	project, err := analyzeProject(root, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if project.functionSummaries["USER_WRAP"].RefElementValues[0][":1"].Tracked() {
		t.Fatalf("repeated nested REF write selected one actual site: %#v", project.functionSummaries["USER_WRAP"])
	}
	if !hasProjectDiagnostic(project, "ERA146", 8) {
		t.Fatalf("repeated nested REF write lost its conservative barrier: %+v", project.result.Diagnostics)
	}
}

func TestFunctionCharacterElementPostSynchronizesNaturalAlias(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", "@SET\nCFLAG:0:0=2\nRETURN\n@MAIN\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nCFLAG:0=1\nCALL SET\nIF CFLAG:0!=2\nPRINTV 1/0\nENDIF\n")
	project, err := analyzeProject(root, Options{Engine: "emuera-em", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if hasProjectDiagnostic(project, "ERA146", 11) {
		t.Fatalf("stale character alias: diagnostics=%+v summary=%#v", project.result.Diagnostics, project.functionSummaries["SET"])
	}
}

func TestCertifiedReturnExpressionAuthenticatesGlobalDependency(t *testing.T) {
	dir := t.TempDir()
	projectWrite(t, dir, "global.erh", "#DIM GLOBVAR\n")
	projectWrite(t, dir, "main.erb", `@VALUE(ARG)
#FUNCTION
RETURNF GLOBVAR + ARG
@MAIN
GLOBVAR = 0
IF VALUE(0) != 0
PRINTL impossible
ENDIF
`)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["VALUE"]
	if strings.Join(summary.ReturnDeps.Globals, "\x1f") != "GLOBVAR" {
		t.Fatalf("global dependency was not certified: %#v", summary)
	}
	facts := flowcall.FunctionSummaryFacts(project.functionSummaries)
	facts["GLOBVAR"] = flowvalue.Constant(0)
	arena, id, ok := flowir.ParseScratchExpr("VALUE(0)")
	if !ok {
		t.Fatal("failed to parse summary call")
	}
	value := floweval.EvalAbstractID(&arena, id, facts)
	if !value.IsConstant() || value.Min != 0 {
		t.Fatalf("global-dependent summary evaluation = %#v", value)
	}
}

func TestCertifiedReturnExpressionAuthenticatesGlobalElementDependency(t *testing.T) {
	dir := t.TempDir()
	projectWrite(t, dir, "global.erh", "#DIM GLOBARR,2\n")
	projectWrite(t, dir, "main.erb", `@VALUE(ARG)
#FUNCTION
RETURNF GLOBARR:1 + ARG
@MAIN
GLOBARR:1 = 0
IF VALUE(0) != 0
PRINTL impossible
ENDIF
`)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["VALUE"]
	if strings.Join(summary.ReturnDeps.GlobalElements, "\x1f") != "$ARRAY:GLOBARR:1" {
		t.Fatalf("global element dependency was not certified: %#v", summary)
	}
}

func TestDivisionDiagnosticRequiresEarlierEvaluationToComplete(t *testing.T) {
	for _, test := range []struct {
		name, expression, callee string
		want                     bool
	}{
		{"literal prefix", "1 + (1 / ZERO)", "", true},
		{"unknown array access", "A:ARG + (1 / ZERO)", "", false},
		{"index before access", "A:(1 / ZERO)", "", true},
		{"total function", "F(1) + (1 / ZERO)", "RETURNF ARG + 1", true},
		{"partial function", "F(ARG) + (1 / ZERO)", "RETURNF 1 / ARG", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM ZERO\n#DIM A,1\nZERO=0\nPRINTV " + test.expression + "\n"
			if test.callee != "" {
				source += "@F(ARG)\n#FUNCTION\n" + test.callee + "\n"
			}
			projectWrite(t, root, "main.erb", source)
			project, err := analyzeProject(root, Options{Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			got := hasProjectDiagnostic(project, "ERA146", 5)
			if got != test.want {
				t.Fatalf("division diagnostic=%v, want %v: %#v", got, test.want, project.result.Diagnostics)
			}
		})
	}
}

func TestLoadedFunctionCertifiesAssignedLocalReturn(t *testing.T) {
	root := t.TempDir()
	projectWrite(t, root, "main.erb", "@F(ARG)\n#FUNCTION\n#DIM DYNAMIC RETVAL\nIF ARG\nRETVAL = 7\nELSE\nRETVAL = 9\nENDIF\nRETURNF RETVAL\n@MAIN\nPRINTV F(0)\n")
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["F"]
	if project.result.Errors != 0 || !summary.ReturnValue.Known() || summary.ReturnValue.Min != 7 || summary.ReturnValue.Max != 9 {
		t.Fatalf("loaded local return was not certified: summary=%+v diagnostics=%+v", summary, project.result.Diagnostics)
	}
}

func TestNestedResourceMutationSummary(t *testing.T) {
	for _, expression := range []string{`MAP_SET("m", "k", "v")`, `1 + MAP_SET("m", "k", "v")`} {
		root := t.TempDir()
		projectWrite(t, root, "main.erb", "@MUTATE\n#DIM X\nX = "+expression+"\nRETURN\n@MAIN\nCALL MUTATE\n")
		project, err := analyzeProject(root, Options{Engine: "emuera-em"})
		if err != nil {
			t.Fatal(err)
		}
		summary := project.functionSummaries["MUTATE"]
		if (summary.Effects|summary.UnknownEffects)&contracts.EffectMap == 0 {
			t.Fatalf("nested mutation lost MAP effect: %s", expression)
		}
	}
}

func TestNestedSummaryKeepsReorderedFormalSlots(t *testing.T) {
	source := "@F(ARG:1, ARG:0)\n#FUNCTION\nRETURNF ARG:0\n@WRAP\n#FUNCTION\nRETURNF F(1, 3)\n@MAIN\nIF WRAP() != 3\nPRINTL branch\nENDIF\n"
	dir := t.TempDir()
	projectWrite(t, dir, "main.erb", source)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !projectSummaryHasProvenFalseCondition(project, projectSummaryConditionLine(source)) {
		t.Fatalf("nested formal slot order changed: %+v", project.result.Diagnostics)
	}
}

func TestSummaryApplicationKeepsPureExternalHelperBounds(t *testing.T) {
	source := "@MAIN\nIF CHECK(0) && TFLAG:0\nPRINTL disabled\nENDIF\n@PERCENT(ARG)\n#FUNCTION\nRETURNF (ARG - RAND:100) > 0\n@CHECK(ARG = 100)\n#FUNCTION\nRETURNF PERCENT(ARG) ? ARG # 0\n"
	root := t.TempDir()
	projectWrite(t, root, "main.erb", source)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	facts := flowcall.FunctionSummaryFacts(project.functionSummaries)
	authority := flowcall.FunctionSummaryAuthorities(project.functionSummaries, project.namePolicy)
	state := floweval.MapStateView{Values: facts, Authority: authority, NamePolicy: project.namePolicy}
	arena, id, ok := flowir.ParseScratchExpr("CHECK(0)")
	if !ok {
		t.Fatal("failed to parse proof expression")
	}
	certificate := floweval.BuildSourceProofCertificate(flowir.ExprRef{Arena: &arena, ID: id}, state, "CHECK(0)")
	value, valid := pkexpr.Verify(flowcertificate.KernelProofCertificate(certificate))
	if !valid || !value.Constant() || value.Min != 0 {
		t.Fatalf("CHECK(0): value=%+v valid=%v", value, valid)
	}
}

func TestUnsupportedCalleePreservesCertifiedNonReturn(t *testing.T) {
	dir := t.TempDir()
	projectWrite(t, dir, "main.erb", `@MAIN
CALL STOP
RETURN
@STOP
CBGREMOVEMAPB
BEGIN AFTERTRAIN
`)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	stop := project.functionSummaries["STOP"]
	if !stop.Capability.Valid() || stop.MayReturn || !flowcall.SummaryProvenNonReturning(stop) {
		t.Fatalf("STOP summary = %#v", stop)
	}
	if !hasProjectDiagnostic(project, "ERA200", 3) {
		t.Fatalf("diagnostics = %#v", project.result.Diagnostics)
	}
}

func TestMapGetKeysCommandDoesNotPreserveCallerResults(t *testing.T) {
	for _, flag := range []string{"0", "1"} {
		t.Run(flag, func(t *testing.T) {
			source := "@SET_KEYS\n#DIMS USER_OUT,2\nMAP_GETKEYS \"m\",USER_OUT," + flag + "\nRETURN\n@MAIN\n#DIM USER_N\nUSER_N = MAP_CREATE(\"m\")\nRESULTS '= \"old\"\nCALL SET_KEYS\nIF RESULTS == \"old\"\nPRINTL observed\nENDIF\nRETURN\n"
			root := t.TempDir()
			projectWrite(t, root, "main.erb", source)
			project, err := analyzeProject(root, Options{Engine: "emuera-em", World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			if project.result.Errors != 0 {
				t.Fatalf("invalid fixture: %#v", project.result.Diagnostics)
			}
			line := projectSummaryConditionLine(source)
			for _, diagnostic := range project.result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == line && strings.Contains(diagnostic.Message, "provably true") {
					t.Fatalf("stale RESULTS crossed command call: %#v", project.result.Diagnostics)
				}
			}
		})
	}
}

func TestSummaryPreservesRefPostAcrossSkippedNestedMethod(t *testing.T) {
	source := `@SET_VALUE(USER_REF)
#DIM REF USER_REF,0
#DIM USER_TMP
USER_REF = 7
USER_TMP = 0 && STRLENS(HTML_SUBSTRING("new",2))
RETURN
@MAIN
#DIM USER_VAR,1
USER_VAR = 0
CALL SET_VALUE,USER_VAR
IF USER_VAR == 7
PRINTL yes
ENDIF
RETURN
`
	root := t.TempDir()
	projectWrite(t, root, "main.erb", source)
	project, err := analyzeProject(root, Options{Engine: "emuera-em", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if project.result.Errors != 0 {
		t.Fatalf("invalid fixture: %#v", project.result.Diagnostics)
	}
	line := projectSummaryConditionLine(source)
	for _, diagnostic := range project.result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == line && strings.Contains(diagnostic.Message, "provably true") {
			return
		}
	}
	t.Fatalf("skipped method lost the REF post-state: %#v", project.result.Diagnostics)
}
