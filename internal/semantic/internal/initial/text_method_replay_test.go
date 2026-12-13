package initial

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoaderTextMethodReplayByEngine(t *testing.T) {
	for _, test := range []struct {
		name, engine, source string
		value                int
		exact                bool
	}{
		{"load-em", "emuera-em", `LOADTEXT(++USER_Y,1/USER_Y)`, 0, true},
		{"load-legacy", "emuera-1824", `LOADTEXT(++USER_Y,1/USER_Y)`, 1, true},
		{"load-common", "common", `LOADTEXT(++USER_Y,1/USER_Y)`, 0, false},
		{"skip-legacy-flags", "emuera-1824", `LOADTEXT(-1,++USER_Y)`, 0, true},
		{"em-reads-flags", "emuera-em", `LOADTEXT(-1,++USER_Y)`, 1, true},
		{"save-em", "emuera-em", `SAVETEXT("",-(1/USER_Y),++USER_Y)`, 1, true},
		{"save-legacy", "emuera-1824", `SAVETEXT("",-(1/USER_Y),++USER_Y)`, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newTestHost()
			host.globals["USER_Y"] = model.GlobalSymbol{Name: "USER_Y", Known: true, Count: 1, Dimensions: []int{1}}
			state := NewState(host)
			state.SetLoaderRuntime(test.engine, model.TriEnabled)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_Y", Declaration: model.ParseDeclaration("#DIM USER_Y=0"), Symbol: host.globals["USER_Y"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", test.source, map[string]int{"USER_Y": 0})
			value, known, exact, _ := state.InitialValue("", "USER_Y")
			if !known || exact != test.exact || exact && value != test.value {
				t.Fatalf("value=%d known=%v exact=%v", value, known, exact)
			}
		})
	}
}
