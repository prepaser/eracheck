package defaults

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestSelectedHeaderNamesUseFullViewForOpaqueExpressions(t *testing.T) {
	policy := symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em", Loaded: true, IgnoreCase: model.TriEnabled})
	engine := New(model.Config{Engine: "emuera-em"}, model.LoaderFacts{}, policy, nil, Facts{}, nil, nil, true)
	for _, source := range []string{"USER_X++", "++USER_X", "ABS(USER_X)", "USER_A:0", "USER_X@OWNER", `@"{USER_X}"`} {
		header := model.FunctionHeader{Parameters: []model.FunctionParameter{{Term: "ARG:0", Default: source}}}
		if names := engine.selectedHeaderNames(header); names != nil {
			t.Errorf("%q unexpectedly selected names: %v", source, names)
		}
	}
	header := model.FunctionHeader{Parameters: []model.FunctionParameter{{Term: "ARG:USER_INDEX", Default: "USER_X + 1p63"}}}
	names := engine.selectedHeaderNames(header)
	for _, name := range []string{"USER_INDEX", "USER_X", "1P63"} {
		if _, ok := names[name]; !ok {
			t.Errorf("%s missing from selected names %v", name, names)
		}
	}
}
