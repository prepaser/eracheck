package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestLiteralDivisionRestructuringSelectorRisk(t *testing.T) {
	checker := New(nil, model.Config{Engine: "emuera-em"}, symbols.NewPolicy(model.RuntimeSettings{
		Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled,
	}), model.LoaderFacts{}, Scope{})
	for _, test := range []struct {
		name, source string
		want         bool
	}{
		{"ordinary method", `MAP_SET("missing","k",TOSTR(RAND:(1/0)))`, true},
		{"nonzero selector", `MAP_SET("missing","k",TOSTR(RAND:(1/1)))`, false},
		{"nonconstant numerator", `MAP_SET("missing","k",TOSTR(RAND:(USER_X/0)))`, false},
		{"unknown array", `MAP_SET("missing","k",TOSTR(USER_UNKNOWN:(1/0)))`, false},
		{"earlier unknown fault", `MAP_SET(TOSTR(STRCOUNT("x","(")),"k",TOSTR(RAND:(1/0)))`, false},
		{"dynamic metadata key", `MAP_SET("missing","k",TOSTR(GETNUM(ITEMPRICE,USER_S,RAND:(1/0))))`, false},
		{"constant metadata key", `MAP_SET("missing","k",TOSTR(GETNUM(ITEMPRICE,"KEY",RAND:(1/0))))`, true},
		{"calculated metadata reference", `MAP_SET("missing","k",TOSTR(GETNUM(RAND,"KEY",RAND:(1/0))))`, false},
		{"dynamic ERD index", `MAP_SET("missing","k",ERDNAME(ITEMPRICE,USER_X,RAND:(1/0)))`, false},
		{"constant ERD index", `MAP_SET("missing","k",ERDNAME(ITEMPRICE,1-1,RAND:(1/0)))`, true},
		{"metadata reference identity", `GETNUM(ITEMPRICE:(1/0),"KEY",0)`, false},
		{"runtime short circuit under metadata", `MAP_SET("missing","k",TOSTR(GETNUM(ITEMPRICE,"KEY",RAND:(0&&(1/0)))))`, false},
		{"restructuring visits both branches", `MAP_SET("missing","k",TOSTR(RAND:(0&&(1/0))))`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := model.NewExprStore()
			id, parsed := model.ParseExpression(&store, test.source)
			if !parsed {
				t.Fatalf("expression did not parse: %s", test.source)
			}
			if got := checker.literalDivisionRestructuringRisk(&store, id, nil, false); got != test.want {
				t.Fatalf("restructuring selector fault = %v, want %v", got, test.want)
			}
		})
	}
}
