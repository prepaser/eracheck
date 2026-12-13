package flow

import (
	"path/filepath"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
)

func TestReturnUnsafeIgnoresLiteralDeadCallButPreservesLiveCall(t *testing.T) {
	root := t.TempDir()
	source := `@IMPURE
#FUNCTION
RETURNF HTML_STRINGLINES("x", 1)
@DEAD
#FUNCTION
RETURNF 0 && IMPURE()
@LIVE
#FUNCTION
RETURNF 1 && IMPURE()
@UNKNOWN
#FUNCTION
RETURNF MISSING()
@DEAD_UNKNOWN
#FUNCTION
RETURNF 0 && MISSING()
@UNAVAILABLE
#FUNCTION
RETURNF 0 && HTML_STRINGLINES("x", 1)
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{Engine: testEngine1824})
	if err != nil {
		t.Fatal(err)
	}
	if !project.functionSummaries["IMPURE"].ReturnUnsafe {
		t.Fatal("disabled builtin did not make IMPURE unsafe")
	}
	if project.functionSummaries["DEAD"].ReturnUnsafe {
		t.Fatal("literal-dead IMPURE call poisoned DEAD")
	}
	if summary := project.functionSummaries["DEAD"]; !summary.ReturnPure || !summary.ReturnValue.IsConstant() || summary.ReturnValue.Min != 0 {
		t.Fatalf("dead call still blocked certified literal return: %+v", summary)
	}
	if !project.functionSummaries["LIVE"].ReturnUnsafe {
		t.Fatal("reachable IMPURE call did not poison LIVE")
	}
	if project.functionSummaries["UNKNOWN"].ReturnPure {
		t.Fatal("unknown return target gained purity")
	}
	for _, name := range []string{"DEAD_UNKNOWN", "UNAVAILABLE"} {
		if summary := project.functionSummaries[name]; summary.ReturnPure {
			t.Fatalf("%s gained purity without a resolvable source contract", name)
		}
	}
}

func TestReturnPurityIgnoresNeutralUnreachableTail(t *testing.T) {
	root := t.TempDir()
	source := "@DEAD\n#FUNCTION\nRETURNF 7\nCALL UNKNOWN\nRETURNF UNKNOWN()\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["DEAD"]
	if !summary.ReturnPure || !summary.ReturnValue.IsConstant() || summary.ReturnValue.Min != 7 || flowcall.SummaryUnknown(summary) {
		t.Fatalf("unreachable calls poisoned return: %+v", summary)
	}
}
