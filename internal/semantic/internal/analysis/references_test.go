package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckFormReferences(t *testing.T) {
	references := []FormReference{
		{At: model.Location{File: "a.erb", Line: 1, Column: 1}, Prefix: "KNOWN"},
		{At: model.Location{File: "a.erb", Line: 2, Column: 1}, Prefix: "missing"},
	}
	issues := CheckFormReferences(references, map[string]bool{"KNOWN_TARGET": true}, nil, true)
	if len(issues) != 1 || issues[0].Code != "ERA204" || issues[0].At.Line != 2 {
		t.Fatalf("CheckFormReferences() = %#v", issues)
	}
	if issues := CheckFormReferences(references, map[string]bool(nil), nil, false); len(issues) != 0 {
		t.Fatalf("open world issues = %#v", issues)
	}
}

func TestCheckFormReferencesUsesLabelNamespaceForDynamicGoto(t *testing.T) {
	references := []FormReference{{
		Owner: "MAIN", Prefix: "LABEL", Operation: model.FormOperationGoto,
	}}
	labels := map[string]map[string]bool{"MAIN": {"LABEL_OK": true}}
	if issues := CheckFormReferencesWithLabels(references, map[string]bool{"LABEL": true}, nil, labels, true); len(issues) != 0 {
		t.Fatalf("dynamic goto with a matching label: %#v", issues)
	}
	labels["MAIN"] = map[string]bool{"OTHER": true}
	if issues := CheckFormReferencesWithLabels(references, map[string]bool(nil), nil, labels, true); len(issues) != 1 || issues[0].Code != "ERA204" {
		t.Fatalf("dynamic goto without a matching label: %#v", issues)
	}
}

func TestCheckJumps(t *testing.T) {
	references := []JumpReference{
		{Target: "present", Known: true},
		{Target: "required", Function: "F"},
		{Target: "optional", Function: "F", Optional: true},
	}
	issues := CheckJumps(references)
	if len(issues) != 2 {
		t.Fatalf("CheckJumps() = %#v", issues)
	}
	if issues[0].Code != "ERA101" {
		t.Fatalf("required issue = %#v", issues[0])
	}
	if issues[1].Code != "ERA206" {
		t.Fatalf("optional issue = %#v", issues[1])
	}
}
