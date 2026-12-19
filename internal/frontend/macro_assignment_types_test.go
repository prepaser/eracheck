package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMacroAssignmentTypes(t *testing.T) {
	sources := []model.SourceFile{
		{Path: "vars.erh", Text: "#DIMS GLOBAL_S\n#DIM GLOBAL_N\n"},
		{Path: "main.erb", Text: "@MAIN\n#DIMS LOCAL_S\n#DIM GLOBAL_S\n[IF MAYBE]\n#DIMS CONDITIONAL\n[ELSE]\n#DIM CONDITIONAL\n[ENDIF]\n@OTHER\n#DIM LOCAL_S\n"},
	}
	types := collectMacroAssignmentTypes(sources, model.DefaultSyntaxPolicy())
	for _, tc := range []struct {
		owner, target string
		want          bool
	}{
		{"MAIN", "LOCAL_S:0", true}, {"OTHER", "LOCAL_S", false},
		{"MAIN", "GLOBAL_S", false}, {"OTHER", "GLOBAL_S", true},
		{"MAIN", "GLOBAL_N", false}, {"MAIN", "CONDITIONAL", false},
		{"MAIN", "LOCAL_S@OTHER", false},
	} {
		if got := types.targetType("main.erb", tc.owner, tc.target) == macroString; got != tc.want {
			t.Errorf("%s %s: got %t", tc.owner, tc.target, got)
		}
	}
}

func TestStringAssignmentMacroExpansion(t *testing.T) {
	macros := map[string]string{"LABEL": "MISSING()"}
	for _, tc := range []struct{ source, want string }{
		{"LOCALS = LABEL", "LOCALS = LABEL"},
		{"LOCAL = LABEL + STRLENS(@\"{1}\")", "LOCAL = MISSING() + STRLENS(@\"{1}\")"},
		{`LOCALS = {LABEL} {STRLENS(@"{1}")}`, `LOCALS = {MISSING()} {STRLENS(@"{1}")}`},
		{`LOCALS = {STRLENS(@"{LABEL}")}`, `LOCALS = {STRLENS(@"{MISSING()}")}`},
	} {
		got, _, _ := ExpandStatementMacros(tc.source, macros, macroContext(tc.source, ""))
		if got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.source, got, tc.want)
		}
	}
}
