package loop

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestRiskCoverageGuardedSafeCallCacheFailsClosedAndCaches(t *testing.T) {
	if (&guardedSafeCallCache{}).allows("UNKNOWN", 0, nil) {
		t.Fatal("nil source was accepted as a safe call")
	}
	s := CompileSource("fixture.ERB", []source.Line{{ID: 1, Text: "@MAIN", Active: true}})
	if s == nil {
		t.Fatal("source fixture did not compile")
	}
	resolver := newForExecutionGateResolver(s)
	calls := &guardedSafeCallCache{source: s, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
	for range 2 {
		if calls.allows("UNKNOWN", 0, resolver) {
			t.Fatal("unknown helper was accepted or cache changed the result")
		}
	}
	if !calls.checked[guardedSafeCallIdentity{"UNKNOWN", 0}] {
		t.Fatal("safe-call rejection was not cached")
	}
}

func TestRiskCoverageReadOnlyArrayFormalUsesNamePolicyAndExactIndex(t *testing.T) {
	names := policy.DefaultNamePolicy()
	arena := syntax.NewArena()
	expression, ok := syntax.Parse(arena, "arg:2", names, policy.SyntaxPolicy{})
	if !ok || readOnlyArrayFormal(expression, names) != "ARG:2" {
		t.Fatal("read-only array formal was not normalized")
	}
	negative, ok := syntax.Parse(arena, "ARG:-1", names, policy.SyntaxPolicy{})
	if !ok || readOnlyArrayFormal(negative, names) != "" {
		t.Fatal("negative array index was accepted")
	}
	unknown := policy.NamePolicy{Variables: policy.NameMatchUnknown, Functions: policy.NameMatchUnknown, Labels: policy.NameMatchUnknown, Configured: true}
	if readOnlyArrayFormal(expression, unknown) != "" {
		t.Fatal("unknown variable policy was accepted")
	}
}

func TestRiskCoveragePureFormSourceConditionsAndCasesRejectUnknownInputs(t *testing.T) {
	formals := map[string]bool{"ARG:0": true}
	names := policy.DefaultNamePolicy()
	if !pureFormSourceCondition("ARG + 1", formals, names) {
		t.Fatal("pure formal condition was rejected")
	}
	for _, text := range []string{"ARG +", "MISSING + 1"} {
		if pureFormSourceCondition(text, formals, names) {
			t.Fatalf("invalid pure condition %q was accepted", text)
		}
	}
	if !pureFormSourceCase("0 TO ARG", formals, names) {
		t.Fatal("pure CASE range was rejected")
	}
	for _, text := range []string{"0 TO MISSING", "IS"} {
		if pureFormSourceCase(text, formals, names) {
			t.Fatalf("invalid CASE %q was accepted", text)
		}
	}
}
