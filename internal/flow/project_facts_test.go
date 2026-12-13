package flow

import (
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestProjectSymbolFactsExposeOnlyExplicitEmueraEMProfile(t *testing.T) {
	for _, test := range []struct {
		engine string
		want   bool
	}{
		{"", false},
		{"common", false},
		{"emuera-1824", false},
		{"emuera-em", true},
		{"EMUERA-EM", true},
	} {
		project := projectIR{options: Options{Engine: test.engine}}
		_, got := project.ProjectSymbolFacts()[value.AbstractEmueraEMProfileFact]
		if got != test.want {
			t.Fatalf("engine %q profile fact = %t, want %t", test.engine, got, test.want)
		}
	}
}
