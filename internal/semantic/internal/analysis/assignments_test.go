package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckDeclaredAssignmentType(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	issues := contracts.CheckDeclaredAssignmentType(at, "VALUE", false, true, true)
	if len(issues) != 1 || issues[0].Message != "declared variable VALUE receives a string value; numeric value expected" {
		t.Fatalf("unexpected mismatch: %+v", issues)
	}
	if issues := contracts.CheckDeclaredAssignmentType(at, "VALUE", false, false, true); len(issues) != 0 {
		t.Fatalf("matching type got %+v", issues)
	}
	if issues := contracts.CheckDeclaredAssignmentType(at, "VALUE", false, true, false); len(issues) != 0 {
		t.Fatalf("unknown type got %+v", issues)
	}
}

func TestCheckReturnType(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	if issues := contracts.CheckReturnType(at, false, true, true); len(issues) != 1 || issues[0].Code != "ERA149" {
		t.Fatalf("numeric function mismatch got %+v", issues)
	}
	if issues := contracts.CheckReturnType(at, true, false, true); len(issues) != 1 || issues[0].Message != "#FUNCTIONS returns a statically numeric value" {
		t.Fatalf("string function mismatch got %+v", issues)
	}
	if issues := contracts.CheckReturnType(at, true, true, true); len(issues) != 0 {
		t.Fatalf("matching return got %+v", issues)
	}
}

func TestCheckSourceFactsOrder(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	issues := contracts.CheckSourceFacts(at, true, true)
	if len(issues) != 2 || issues[0].Code != "ERA197" || issues[1].Code != "ERA211" {
		t.Fatalf("unexpected source facts: %+v", issues)
	}
	implicit := contracts.CheckImplicitArgumentReference(at, "ARG", "MAIN")
	if len(implicit) != 1 || implicit[0].Code != "ERA199" {
		t.Fatalf("unexpected implicit argument issue: %+v", implicit)
	}
}
