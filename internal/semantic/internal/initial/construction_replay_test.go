package initial

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestConstructionReachedCallsExcludeUnconstructedOuterMethod(t *testing.T) {
	state := constructionState("emuera-em", true)
	state.host = &domainTestHost{state.host.(*constructionTestHost)}
	for _, test := range []struct {
		source string
		want   []int
	}{
		{`POWER(SQRT("x"),1,2)`, []int{2}},
		{`POWER(SQRT(1),1,2)`, []int{2, 1}},
		{`POWER(SQRT("x"),1)`, []int{2}},
	} {
		gotState, _, got := state.LoaderConstructionReachedCalls("", test.source, nil, nil)
		if gotState != ConstructionFault || !slices.Equal(got, test.want) {
			t.Errorf("%s: state=%v calls=%v, want fault calls=%v", test.source, gotState, got, test.want)
		}
	}
}

func TestPrivateTermNullMediatorAndNameFrontier(t *testing.T) {
	for _, test := range []struct {
		name, source string
		dimension    bool
		missing      int
		wantState    ConstructionState
		wantX        int
	}{
		{"dimension", `GETNUM(ITEMPRICE,"",++USER_X)`, true, 0, ConstructionFault, 1},
		{"initializer", `GETNUM(ITEMPRICE,"",++USER_X)`, false, 0, ConstructionSingle, 1},
		{"missing private name", `GETNUM(ITEMPRICE,"",++USER_X+USER_C)`, false, 1, ConstructionUnknown, 0},
		{"formatted missing name", `@"{++USER_X+USER_C}"`, false, 1, ConstructionUnknown, 0},
		{"effectful divisor", `GETNUM(ITEMPRICE,"",1/(++USER_X-1))`, false, 0, ConstructionFault, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := constructionState("emuera-em", true)
			constants := state.MetadataConstants("", nil, nil)
			lookup := func(name string) int {
				if name == "USER_C" {
					return test.missing
				}
				return 0
			}
			_, result, missing := state.ReducePrivateTerm(test.source, test.dimension, constants, lookup)
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if result.State != test.wantState || missing != test.missing || !known || !exact || value != test.wantX {
				t.Fatalf("result=%+v missing=%d USER_X=%d known=%v exact=%v", result, missing, value, known, exact)
			}
			if test.name == "effectful divisor" && result.Fault != "division or remainder by zero" {
				t.Fatalf("fault reason lost: %+v", result)
			}
		})
	}
}

func TestConstantArrayRespectsCultureDependentName(t *testing.T) {
	for _, test := range []struct {
		engine, name string
		want         ConstructionState
	}{
		{"emuera-1824", "user_i", ConstructionUnknown},
		{"emuera-1824", "USER_I", ConstructionSingle},
		{"emuera-em", "user_i", ConstructionSingle},
	} {
		t.Run(test.engine+"/"+test.name, func(t *testing.T) {
			state := constructionState(test.engine, true)
			host := state.host.(*constructionTestHost)
			host.policy = symbols.NewPolicy(model.RuntimeSettings{Engine: test.engine, Loaded: true, IgnoreCase: model.TriEnabled})
			host.globals["USER_I"] = model.GlobalSymbol{Name: "USER_I", Known: true, Count: 1, Constant: true, Dimensions: []int{1}}
			state.facts.globalValues["USER_I"] = scalarFact{value: 3, known: true, exact: true}
			constants := state.MetadataConstants("", nil, nil)
			source := test.name + ":0"
			check := state.CheckLoaderConstruction("", source, constants)
			_, result := state.ReduceLoaderConstruction("", source, constants, check)
			if result.State != test.want {
				t.Fatalf("state=%v, want %v", result.State, test.want)
			}
		})
	}
}

func TestLoaderFoldStatusFormattedExpressions(t *testing.T) {
	state := constructionState("emuera-em", true)
	state.host = &domainTestHost{state.host.(*constructionTestHost)}
	for _, test := range []struct {
		source string
		want   ConstructionState
		fault  string
	}{
		{`@"{1}"`, ConstructionSingle, ""},
		{`@"{ABS(1)}"`, ConstructionSingle, ""},
		{`@"{USER_X}"`, ConstructionDynamic, ""},
		{`@"{RAND(1)}"`, ConstructionDynamic, ""},
		{`@"{1/0}"`, ConstructionFault, "division or remainder by zero"},
		{`@"{USER_X/0}"`, ConstructionDynamic, ""},
	} {
		got, fault := state.LoaderFoldStatus("", test.source, nil)
		if got != test.want || fault != test.fault {
			t.Errorf("%s: state=%v fault=%q, want %v %q", test.source, got, fault, test.want, test.fault)
		}
	}
}

func TestFormattedTripleFoldUsesRuntimeSetting(t *testing.T) {
	state := constructionState("emuera-em", true)
	for _, test := range []struct {
		setting model.TriState
		source  string
		want    ConstructionState
	}{
		{model.TriDisabled, `@"***"`, ConstructionDynamic},
		{model.TriEnabled, `@"***"`, ConstructionSingle},
		{model.TriUnknown, `@"***"`, ConstructionUnknown},
		{model.TriUnknown, `@"***{USER_X}"`, ConstructionDynamic},
		{model.TriDisabled, `@"\***{1}"`, ConstructionSingle},
	} {
		state.SetLoaderIgnoreTripleSymbol(test.setting)
		got, fault := state.LoaderFoldStatus("", test.source, nil)
		if got != test.want || fault != "" {
			t.Errorf("%v/%s: state=%v fault=%q, want %v", test.setting, test.source, got, fault, test.want)
		}
	}
}

func TestFormattedExpressionsWidthAndQuotedBraces(t *testing.T) {
	for _, test := range []struct {
		body     string
		want     []string
		complete bool
	}{
		{`{1,5}`, []string{"1", "5"}, true},
		{`{1,USER_X,LEFT}`, []string{"1", "USER_X"}, true},
		{`{STRLENS("}"),5,RIGHT}`, []string{`STRLENS("}")`, "5"}, true},
		{`%TOSTR(1,2),3%`, []string{`TOSTR(1,2)`, "3"}, true},
		{`{1,5,OTHER}`, []string{"1", "5"}, false},
		{`{1,5`, nil, false},
	} {
		got, complete := FormattedExpressions(test.body, model.NamePolicy{Variables: model.NameMatchExact})
		if complete != test.complete || !slices.Equal(got, test.want) {
			t.Errorf("%q: expressions=%q complete=%v, want %q %v", test.body, got, complete, test.want, test.complete)
		}
	}
}

type constructionTestHost struct {
	*testHost
	resolved bool
}

type domainTestHost struct{ *constructionTestHost }

func (h *domainTestHost) BuiltinResolved(name string) bool {
	switch name {
	case "ABS", "SQRT", "LOG", "TOINT", "STRLENS", "RAND", "POWER":
		return true
	default:
		return h.constructionTestHost.BuiltinResolved(name)
	}
}

func (h *domainTestHost) LoaderBuiltin(name string) bool {
	switch name {
	case "ABS", "SQRT", "LOG", "TOINT", "STRLENS", "POWER":
		return true
	default:
		return h.constructionTestHost.LoaderBuiltin(name)
	}
}

func TestConstructionBuiltinCompletionAndFault(t *testing.T) {
	for _, profile := range []string{"emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			source string
			want   ConstructionState
			known  bool
		}{
			{`SQRT(-1)`, ConstructionFault, false},
			{`SQRT("x")`, ConstructionFault, false},
			{`RAND(SQRT(-1))`, ConstructionFault, false},
			{`LOG(1)`, ConstructionSingle, false},
			{`LOG(0)`, ConstructionFault, false},
			{`TOINT("1")`, ConstructionSingle, true},
			{`TOINT("9223372036854775808")`, ConstructionFault, false},
			{`STRLENS("A")`, ConstructionSingle, false},
		} {
			t.Run(profile+"/"+test.source, func(t *testing.T) {
				base := constructionState(profile, true)
				base.host = &domainTestHost{base.host.(*constructionTestHost)}
				constants := base.MetadataConstants("", nil, nil)
				state := base.CheckLoaderConstruction("", test.source, constants)
				_, result := base.ReduceLoaderConstruction("", test.source, constants, state)
				if result.State != test.want || result.Known != test.known {
					t.Fatalf("result = %+v, want state %v known %v", result, test.want, test.known)
				}
			})
		}
	}
}

func TestConstructionDomainFaultPreservesEarlierEffects(t *testing.T) {
	state := constructionState("emuera-em", true)
	state.host = &domainTestHost{state.host.(*constructionTestHost)}
	constants := state.MetadataConstants("", nil, nil)
	source := `POWER(GETNUM(ITEMPRICE,"KEY",++USER_X),SQRT(-1))`
	check := state.CheckLoaderConstruction("", source, constants)
	_, result := state.ReduceLoaderConstruction("", source, constants, check)
	value, known, exact, _ := state.InitialValue("", "USER_X")
	if result.State != ConstructionFault || !known || !exact || value != 1 {
		t.Fatalf("result = %+v; USER_X = %d, known=%v, exact=%v", result, value, known, exact)
	}
}

func TestWidenLoaderExpressionRetainsUnrelatedFacts(t *testing.T) {
	state := constructionState("emuera-em", true)
	constants := state.MetadataConstants("", nil, nil)
	state.WidenLoaderExpression("", `GETNUM(ITEMPRICE,"KEY",++USER_X)`, constants)
	_, known, exact, _ := state.InitialValue("", "USER_X")
	if !known || exact {
		t.Fatalf("possible mutation must invalidate USER_X: known=%v exact=%v", known, exact)
	}
	value, known, exact, _ := state.InitialValue("", "USER_OTHER")
	if !known || !exact || value != 0 {
		t.Fatalf("unrelated USER_OTHER = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestLoaderKnownDomainFaultNestedAndGuarded(t *testing.T) {
	state := constructionState("emuera-em", true)
	state.host = &domainTestHost{state.host.(*constructionTestHost)}
	for _, test := range []struct {
		source string
		fault  bool
	}{
		{`1+SQRT(-1)`, true},
		{`RAND(SQRT(-1))`, true},
		{`POWER(1,SQRT(-1))`, true},
		{`0 && SQRT(-1)`, true},
		{`1 || SQRT(-1)`, true},
		{`0 ? SQRT(-1) # 1`, true},
		{`1 ? SQRT(-1) # 1`, true},
		{`UNKNOWN+SQRT(-1)`, false},
		{`RAND(1)+SQRT(-1)`, true},
		{`++USER_X+SQRT(-1)`, true},
	} {
		if got := state.LoaderKnownDomainFault(test.source, nil); got != test.fault {
			t.Errorf("%s: fault=%v, want %v", test.source, got, test.fault)
		}
	}
}

func (h *constructionTestHost) BuiltinResolved(name string) bool {
	if !h.resolved {
		return false
	}
	switch name {
	case "GETNUM", "ERDNAME", "REPLACE", "ALLSAMES", "TOSTR", "ENCODETOUNI", "MAP_HAS":
		return true
	default:
		return false
	}
}

func (h *constructionTestHost) MetadataBuiltin(name string) bool {
	return name == "GETNUM" || name == "ERDNAME"
}

func (h *constructionTestHost) LoaderBuiltin(name string) bool {
	return name == "GETNUM" || name == "ERDNAME" || name == "TOSTR"
}
func (h *constructionTestHost) ReferenceVariable(_ string, name string, _ expr.Reader, _ model.ExprID) bool {
	return name == "GETNUM" || name == "ERDNAME"
}

func constructionState(engine string, resolved bool) *Engine {
	host := &constructionTestHost{testHost: newTestHost(), resolved: resolved}
	for _, name := range []string{"USER_X", "USER_Y", "USER_OTHER"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	state.SetLoaderRuntime(engine, model.TriDisabled)
	for name, symbol := range host.globals {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: symbol})
	}
	state.Resolve()
	return state
}

func TestConstructionMutationFollowsRestructure(t *testing.T) {
	for _, test := range []struct {
		name, source string
		x, y         int
	}{
		{"direct-increment", "++USER_X", 0, 0},
		{"unfoldable-call", "ALLSAMES(0,1,++USER_X)", 0, 0},
		{"unfoldable-replace", `REPLACE("a","b",TOSTR(++USER_X))`, 0, 0},
		{"replace-mode", `REPLACE("a","b","x",++USER_X)`, 1, 0},
		{"nested-metadata", `ALLSAMES(GETNUM(ITEMPRICE,"KEY",++USER_X),1)`, 1, 0},
		{"nested-key", `GETNUM(ITEMPRICE,TOSTR(GETNUM(ITEMPRICE,"KEY",++USER_X)),++USER_Y)`, 1, 1},
		{"earlier-fault", `ALLSAMES(GETNUM(ITEMPRICE,"KEY",1/0),GETNUM(ITEMPRICE,"KEY",++USER_Y))`, 0, 0},
		{"earlier-effect", `ALLSAMES(GETNUM(ITEMPRICE,"KEY",++USER_X),GETNUM(ITEMPRICE,"KEY",1/0))`, 1, 0},
		{"invalid-reference", `GETNUM(1,TOSTR(GETNUM(ITEMPRICE,"KEY",++USER_X)))`, 0, 0},
		{"invalid-arity", `GETNUM(ITEMPRICE,"KEY",++USER_X,0)`, 0, 0},
		{"invalid-replace-type", `REPLACE(1,"b","x",++USER_X)`, 0, 0},
		{"invalid-addition", `REPLACE("x"+1,"b","x",++USER_X)`, 0, 0},
		{"invalid-multiplication", `REPLACE("x"*"y","b","x",++USER_X)`, 0, 0},
		{"repeat-left", `GETNUM(ITEMPRICE,"K"*2,++USER_X)`, 1, 0},
		{"repeat-right", `GETNUM(ITEMPRICE,2*"K",++USER_X)`, 1, 0},
		{"formatted-key-decimal", `GETNUM(ITEMPRICE,TOSTR(1,"D2"),++USER_X)`, 1, 0},
		{"formatted-key-hex", `GETNUM(ITEMPRICE,TOSTR(255,"X2"),++USER_X)`, 1, 0},
		{"repeat-negative", `GETNUM(ITEMPRICE,"K"*(-1),++USER_X)`, 0, 0},
		{"repeat-too-large", `GETNUM(ITEMPRICE,"K"*10000,++USER_X)`, 0, 0},
		{"skipped-user-method", `GETNUM(ITEMPRICE,"KEY",ALLSAMES(0,1,SIDE()))`, 0, 0},
		{"empty-encode-user-method", `GETNUM(ITEMPRICE,"KEY",ENCODETOUNI("",SIDE()))`, 0, 0},
		{"missing-map-user-method", `GETNUM(ITEMPRICE,"KEY",MAP_HAS("missing",SIDE()))`, 0, 0},
		{"later-real-effect", `ALLSAMES(GETNUM(ITEMPRICE,"KEY",ALLSAMES(0,1,SIDE())),GETNUM(ITEMPRICE,"KEY",++USER_X))`, 1, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := constructionState("emuera-em", true)
			constants := state.MetadataConstants("", nil, nil)
			state.ApplyLoaderConstructionMutation("", test.source, constants)
			for name, want := range map[string]int{"USER_X": test.x, "USER_Y": test.y, "USER_OTHER": 0} {
				got, known, exact, fault := state.InitialValue("", name)
				if !known || !exact || fault != "" || got != want {
					t.Fatalf("%s = %d known=%v exact=%v fault=%q; want %d", name, got, known, exact, fault, want)
				}
			}
		})
	}
}

func TestConstructionUsesLocalConstantBeforeGlobalValue(t *testing.T) {
	state := constructionState("emuera-em", true)
	host := state.host.(*constructionTestHost)
	host.globals["USER_KEY"] = model.GlobalSymbol{Name: "USER_KEY", Known: true, Count: 1, Dimensions: []int{1}}
	state.RecordGlobal(GlobalDeclaration{Name: "USER_KEY", Declaration: model.ParseDeclaration("#DIM USER_KEY = 0"), Symbol: host.globals["USER_KEY"]})
	local := model.VariableSymbol{Name: "USER_KEY", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1, Constant: true}
	scope := host.addScope("F", map[string]model.VariableSymbol{"USER_KEY": local})
	state.RecordLocal(LocalDeclaration{Scope: scope, Name: "USER_KEY", Declaration: model.ParseDeclaration("#DIM CONST USER_KEY = 1"), Symbol: local})
	state.Resolve()
	constants := state.MetadataConstants("", nil, nil)
	for _, source := range []string{
		`GETNUM(ITEMPRICE,TOSTR(1/(USER_KEY-1)),++USER_X)`,
		`GETNUM(ITEMPRICE,TOSTR(1/(-USER_KEY+1)),++USER_X)`,
	} {
		state.ApplyLoaderConstructionMutation("F", source, constants)
		value, known, exact, _ := state.InitialValue("", "USER_X")
		if !known || !exact || value != 0 {
			t.Fatalf("argument executed after local constant fault: value=%d known=%v exact=%v", value, known, exact)
		}
	}
}

func TestConstructionMutationWideningKeepsUnrelatedFacts(t *testing.T) {
	for _, test := range []struct {
		name, engine string
		resolved     bool
		unknown      bool
	}{
		{"uncertain-builtin", "emuera-em", false, true},
		{"profile-difference", "common", true, true},
		{"legacy-invalid-arity", "emuera-1824", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := constructionState(test.engine, test.resolved)
			constants := state.MetadataConstants("", nil, nil)
			state.ApplyLoaderConstructionMutation("", `GETNUM(ITEMPRICE,"KEY",++USER_X)`, constants)
			value, known, exact, _ := state.InitialValue("", "USER_X")
			if !known || exact == test.unknown || !test.unknown && value != 0 {
				t.Fatalf("USER_X = %d known=%v exact=%v, unknown=%v", value, known, exact, test.unknown)
			}
			value, known, exact, _ = state.InitialValue("", "USER_OTHER")
			if !known || !exact || value != 0 {
				t.Fatalf("unrelated fact changed: %d known=%v exact=%v", value, known, exact)
			}
		})
	}
}
