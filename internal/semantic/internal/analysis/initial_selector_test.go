package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestLoaderSelectorRespectsRelevantTableAndBuiltinName(t *testing.T) {
	runtime := model.RuntimeSettings{Loaded: true, Engine: "emuera-em", IgnoreCase: model.TriEnabled}
	a := projectAnalyzer{
		config: model.Config{Engine: "emuera-em", World: "closed"},
		loader: model.LoaderFacts{Runtime: runtime, CSVNameTables: model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
			{Variable: "ITEM"}: {Names: map[string]int{"KEY": 2, "ABS": 3}, CaseSensitive: true},
			{Variable: "FLAG"}: {Ambiguous: true},
		}}},
		names: symbols.NewPolicy(runtime), sourceContentsComplete: true,
	}
	a.symbols = symbols.New(a.names)
	host := initialHost{analyzer: &a}
	for _, tc := range []struct {
		key  string
		want int
	}{{"KEY", 2}, {"ABS", 3}} {
		if got, state := host.ResolveLoaderSelector("", "ITEMPRICE", 0, tc.key, true); state != initial.SelectorKey || got != tc.want {
			t.Errorf("%s: index %d, state %v", tc.key, got, state)
		}
	}
	item := a.loader.CSVNameTables.Tables[model.NameTableKey{Variable: "ITEM"}]
	item.SourceAmbiguous = true
	a.loader.CSVNameTables.Tables[model.NameTableKey{Variable: "ITEM"}] = item
	if _, state := host.ResolveLoaderSelector("", "ITEMPRICE", 0, "KEY", true); state != initial.SelectorUnknown {
		t.Fatalf("ambiguous ITEM table: state %v", state)
	}
}
