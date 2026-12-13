package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckCalls(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 2, Column: 1}
	issues := contracts.CheckCalls([]model.CallReference{
		{At: at, Op: "CALL", Target: "MISSING", OwnerResolved: true},
		{At: at, Op: "CALLF", Target: "COMMAND", OwnerResolved: true, TargetDefined: true, TargetDefinite: true},
		{At: at, Op: "CALL", Target: "ARGS", OwnerResolved: true, TargetDefined: true, TargetDefinite: true, HasSignature: true, ArgumentCount: 2, ParameterCount: 1},
	}, true)
	want := []string{"ERA100", "ERA102", "ERA139"}
	if len(issues) != len(want) {
		t.Fatalf("issues = %#v", issues)
	}
	for i, code := range want {
		if issues[i].Code != code {
			t.Fatalf("issue %d = %s, want %s", i, issues[i].Code, code)
		}
	}
}

func TestCheckCallsPreservesOpenWorldAndAmbiguity(t *testing.T) {
	calls := []model.CallReference{
		{Target: "MISSING", OwnerResolved: true},
		{Target: "DUP", OwnerResolved: true, TargetDefined: true, TargetAmbiguous: true},
		{Target: "KNOWN", TargetDefined: true},
	}
	if issues := contracts.CheckCalls(calls, false); len(issues) != 0 {
		t.Fatalf("issues = %#v", issues)
	}
}
