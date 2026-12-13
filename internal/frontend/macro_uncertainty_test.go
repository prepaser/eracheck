package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestUncertainMacroMarkersInvalidateAfterMacroStateChange(t *testing.T) {
	p := sourcePreprocessor{
		macros:        map[string]string{"ALIAS": "UNKNOWN"},
		unknownMacros: map[string]bool{"UNKNOWN": true},
	}
	policy := model.DefaultSyntaxPolicy()
	first := p.uncertainMacroMarkers(policy)
	if first["ALIAS"] == "" || first["UNKNOWN"] == "" {
		t.Fatalf("initial markers = %#v", first)
	}

	p.define("#DEFINE ALIAS 1", model.Location{})
	if markers := p.uncertainMacroMarkers(policy); markers["ALIAS"] != "" || markers["UNKNOWN"] == "" {
		t.Fatalf("redefined markers = %#v", markers)
	}
	p.restoreMacros(macroEnvironment{
		values: map[string]string{"ALIAS": "NEW_UNKNOWN"}, unknown: map[string]bool{"NEW_UNKNOWN": true},
	})
	second := p.uncertainMacroMarkers(policy)
	if second["UNKNOWN"] != "" || second["NEW_UNKNOWN"] == "" || second["ALIAS"] == "" {
		t.Fatalf("updated markers = %#v", second)
	}
}

func TestUncertainMacroMarkersUseFullSyntaxPolicyKey(t *testing.T) {
	p := sourcePreprocessor{
		macros:        map[string]string{"ALIAS": "unknown"},
		unknownMacros: map[string]bool{"UNKNOWN": true},
	}
	firstPolicy := model.DefaultSyntaxPolicy()
	first := p.uncertainMacroMarkers(firstPolicy)
	secondPolicy := firstPolicy
	secondPolicy.CaseSensitive = !secondPolicy.CaseSensitive
	second := p.uncertainMacroMarkers(secondPolicy)
	if first["ALIAS"] == "" || second["ALIAS"] != "" || second["UNKNOWN"] == "" {
		t.Fatalf("policy-specific markers = %#v", second)
	}
}
