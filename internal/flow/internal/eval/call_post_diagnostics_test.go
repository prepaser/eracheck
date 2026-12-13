package eval

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestUnknownReferenceActualPreservesNonWritableState(t *testing.T) {
	summary := flowcall.Summary{RefParams: map[int]bool{0: true}, Certified: flowcall.SummaryCertifiedWrites | flowcall.SummaryCertifiedMutationFootprint | flowcall.SummaryCertifiedEffects | flowcall.SummaryCertifiedUnknownEffects}
	out := abstractEnv{
		"VALUE": constant(1), "$ARRAY:VALUES:0": constant(2), "CHARANUM": constant(3), "$STATE:MAP:ACTIVE": constant(1),
	}
	actual := flowcall.InvocationWithActuals("SET", []string{"UNKNOWN"}, []flowir.ActualIR{{Parsed: true}}, false, false)
	applyFunctionEffect(out, summary, actual)
	if _, ok := out["VALUE"]; ok {
		t.Fatalf("scalar fact survived unknown REF: %#v", out)
	}
	if _, ok := out["$ARRAY:VALUES:0"]; ok {
		t.Fatalf("array fact survived unknown REF: %#v", out)
	}
	for _, name := range []string{"CHARANUM", "$STATE:MAP:ACTIVE"} {
		if got := out[name]; !got.IsConstant() {
			t.Fatalf("%s was not preserved: %#v", name, got)
		}
	}
}
