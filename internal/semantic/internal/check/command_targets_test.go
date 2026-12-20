package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckReadonlyCommandTargets(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 2, Column: 1}
	argument := func(name string, shadowed bool) model.MutationArgument {
		return model.MutationArgument{
			Actual: model.ActualOperand{Kind: model.ActualName, Name: name}, Shadowed: shadowed,
		}
	}
	tests := []struct {
		name    string
		command string
		args    []model.MutationArgument
		want    int
	}{
		{"readonly", "VARSET", []model.MutationArgument{argument("RAND", false)}, 1},
		{"shadowed", "VARSET", []model.MutationArgument{argument("RAND", true)}, 0},
		{"mutable", "VARSET", []model.MutationArgument{argument("LOCAL", false)}, 0},
		{"indexed target", "SPLIT", []model.MutationArgument{argument("LOCAL", false), argument("LOCAL", false), argument("ITEMPRICE", false)}, 1},
		{"printdata", "PRINTDATAK", []model.MutationArgument{argument("ITEMPRICE", false)}, 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			issues := contracts.CheckReadonlyCommandTargets(at, test.command, contracts.ReadonlyCommandTargetArguments(test.command), test.args)
			if len(issues) != test.want {
				t.Fatalf("got %d issues, want %d: %+v", len(issues), test.want, issues)
			}
		})
	}
}

func TestCheckReadonlyAssignment(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 2, Column: 1}
	if issues := CheckReadonlyAssignment(at, "RAND", false); len(issues) != 1 {
		t.Fatalf("readonly assignment got %+v", issues)
	}
	if issues := CheckReadonlyAssignment(at, "RAND", true); len(issues) != 0 {
		t.Fatalf("shadowed assignment got %+v", issues)
	}
	if issues := CheckReadonlyAssignment(at, "LOCAL", false); len(issues) != 0 {
		t.Fatalf("mutable assignment got %+v", issues)
	}
}

func TestCheckConstAssignment(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 2, Column: 1}
	if issues := CheckConstAssignment(at, "LOCKED", true); len(issues) != 1 {
		t.Fatalf("const assignment got %+v", issues)
	}
	if issues := CheckConstAssignment(at, "LOCKED", false); len(issues) != 0 {
		t.Fatalf("mutable assignment got %+v", issues)
	}
}
