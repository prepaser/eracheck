package initial

import (
	"maps"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func TestSelectedMetadataConstantsMatchFullView(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	key := host.addScope("F", map[string]model.VariableSymbol{"G": {Name: "G"}, "RAND": {Name: "RAND"}})
	state := NewState(host)
	state.facts.globalValues["G"] = scalarFact{value: 1, known: true, exact: true}
	state.facts.globalValues["H"] = scalarFact{value: 2, known: true, exact: true}
	state.facts.globalValues["RESULT"] = scalarFact{known: true}
	state.facts.localValues[key] = map[string]scalarFact{"G": {value: 3, known: true, exact: true}}
	constants := map[string]int{"G": 4, "H": 5, "RESULT": 6, "__INT_MAX__": 7, "OTHER": 8}
	loader := map[string]int{"G": 9, "H": 10, "RESULT": 11}
	names := map[string]struct{}{"G": {}, "H": {}, "RESULT": {}, "RAND": {}, "CHARANUM": {}, "__INT_MAX__": {}, "ABSENT": {}}
	for _, scope := range []string{"", "F"} {
		full := state.MetadataConstants(scope, constants, loader)
		for name := range full {
			if _, ok := names[name]; !ok {
				delete(full, name)
			}
		}
		selected := state.MetadataConstantsFor(scope, constants, loader, names)
		if !maps.Equal(full, selected) {
			t.Fatalf("scope %q: full %v, selected %v", scope, full, selected)
		}
	}
}

func TestSingleElementConstantArrayUsesScalarFact(t *testing.T) {
	host := newTestHost()
	host.globals["ONE"] = model.GlobalSymbol{Name: "ONE", Known: true, Count: 1, Constant: true, Dimensions: []int{1}}
	host.globals["MANY"] = model.GlobalSymbol{Name: "MANY", Known: true, Count: 1, Constant: true, Dimensions: []int{2}}
	host.globals["MUTABLE"] = model.GlobalSymbol{Name: "MUTABLE", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	for _, name := range []string{"ONE", "MANY", "MUTABLE"} {
		state.facts.globalValues[name] = scalarFact{value: 3, known: true, exact: true}
	}
	if value, known, exact, _ := state.InitialArrayElement("", "ONE", 0); !known || !exact || value != 3 {
		t.Fatalf("one[0]=%d known=%v exact=%v", value, known, exact)
	}
	for _, tc := range []struct {
		name  string
		index int
	}{{"ONE", 1}, {"MANY", 0}, {"MUTABLE", 0}} {
		if _, known, _, _ := state.InitialArrayElement("", tc.name, tc.index); known {
			t.Fatalf("unexpected scalar fallback for %s:%d", tc.name, tc.index)
		}
	}
	state.facts.globalArrays["ONE"] = arrayFact{unknown: true}
	if _, known, exact, _ := state.InitialArrayElement("", "ONE", 0); !known || exact {
		t.Fatalf("unknown array must override scalar fact: known=%v exact=%v", known, exact)
	}
}

func TestMetadataConstantsDropStaleMutableFacts(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.facts.globalValues["USER_X"] = scalarFact{known: true}
	stale := map[string]int{"USER_X": 1}
	names := map[string]struct{}{"USER_X": {}}
	for _, view := range []map[string]int{state.MetadataConstants("", stale, nil), state.MetadataConstantsFor("", stale, nil, names)} {
		if _, exists := view["USER_X"]; exists {
			t.Fatalf("stale value retained: %v", view)
		}
	}
	if value := state.MetadataConstantsFor("", stale, map[string]int{"USER_X": 2}, names)["USER_X"]; value != 2 {
		t.Fatalf("explicit loader overlay = %d, want 2", value)
	}
}

func TestWidenLoaderTargetDoesNotRestoreSystemDefault(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	state := NewState(host)
	constants := state.MetadataConstants("", nil, nil)
	if constants["TARGET"] != 1 {
		t.Fatal("missing initial TARGET")
	}
	state.WidenLoaderTarget("TARGET", constants)
	if _, exists := state.MetadataConstants("", nil, constants)["TARGET"]; exists {
		t.Fatal("widened TARGET recovered its startup value")
	}
}

func TestLoaderMutationReplayBudgetInvalidatesPartialFacts(t *testing.T) {
	host := newTestHost()
	host.globals["USER_DIM"] = model.GlobalSymbol{Name: "USER_DIM", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{
		Name: "USER_DIM",
		Declaration: model.DeclarationSyntax{
			Command: "#DIM", Name: "USER_DIM", HasInitializer: true,
			InitializerSource: "0", InitializerCount: 1, Recognized: true,
		},
		Symbol: host.globals["USER_DIM"],
	})
	state.Resolve()
	source := "(++USER_DIM)"
	for index := 0; index < maxLoaderMutationVisits; index++ {
		source = "(" + source + "+0)"
	}
	if _, id, ok := state.cachedExpression(source); !ok {
		t.Fatalf("deep replay source failed to parse: id=%d", id)
	}
	state.ApplyLoaderExpressionMutation("", source, map[string]int{})
	if _, known, exact, _ := state.InitialValue("", "USER_DIM"); !known || exact {
		t.Fatal("replay budget did not retain an initialized variable with an unknown value")
	}
}

func TestLoaderMutationReplayBudgetDoesNotRestoreSystemZero(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	state := NewState(host)
	constants := state.MetadataConstants("", nil, nil)
	source := "++RESULT"
	for range 20 {
		source = "-(" + source + ")"
	}
	state.ApplyLoaderExpressionMutation("", source, constants)
	if _, known := state.MetadataConstants("", nil, constants)["RESULT"]; known {
		t.Fatal("replay budget restored an unknown system value")
	}
}

func TestLoaderMutationReplayBudgetKeepsArrayValuesUnknown(t *testing.T) {
	host := newTestHost()
	host.globals["USER_VALUES"] = model.GlobalSymbol{Name: "USER_VALUES", Known: true, Count: 1, Dimensions: []int{2}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{
		Name: "USER_VALUES", Declaration: model.ParseDeclaration("#DIM USER_VALUES, 2"),
		Symbol: host.globals["USER_VALUES"],
	})
	state.Resolve()
	source := "++USER_VALUES:0"
	for range 20 {
		source = "-(" + source + ")"
	}
	state.ApplyLoaderExpressionMutation("", source, map[string]int{})
	state.ApplyLoaderExpressionMutation("", "++USER_VALUES:0", map[string]int{})
	if _, known, exact, _ := state.InitialArrayElement("", "USER_VALUES", 0); !known || exact {
		t.Fatal("later mutation fabricated an exact array value after the replay budget")
	}
}

type testHost struct {
	policy   symbols.Policy
	scopes   map[string]ScopeView
	globals  map[string]model.GlobalSymbol
	metadata bool
}

func newTestHost() *testHost {
	return &testHost{policy: symbols.NewPolicy(model.RuntimeSettings{Engine: "emuera-em"}), scopes: map[string]ScopeView{}, globals: map[string]model.GlobalSymbol{}}
}
func (h *testHost) Policy() symbols.Policy { return h.policy }
func (h *testHost) Scope(name string) (ScopeView, bool) {
	scope, ok := h.scopes[name]
	return scope, ok
}
func (h *testHost) Global(name string) (model.GlobalSymbol, bool) {
	value, ok := h.globals[h.policy.Variable(name)]
	return value, ok
}
func (h *testHost) ResolveLoaderInteger(string, []int) (int, bool)                   { return 0, false }
func (h *testHost) LoaderBuiltin(string) bool                                        { return false }
func (h *testHost) BuiltinResolved(string) bool                                      { return true }
func (h *testHost) NamedVariableCertain(string, string) bool                         { return true }
func (h *testHost) MetadataBuiltin(string) bool                                      { return false }
func (h *testHost) MetadataSystemVariable(string) bool                               { return h.metadata }
func (h *testHost) ReferenceVariable(string, string, expr.Reader, model.ExprID) bool { return false }
func (h *testHost) ResolveLoaderSelector(string, string, int, string, bool) (int, SelectorResolution) {
	return 0, SelectorUnknown
}

func (h *testHost) addScope(owner string, variables map[string]model.VariableSymbol) symbols.ScopeKey {
	key := symbols.ScopeKey{Owner: owner, Path: "TEST"}
	h.scopes[owner] = ScopeView{Key: key,
		RangeNames: func(visit func(string) bool) {
			for name := range variables {
				if !visit(name) {
					return
				}
			}
		},
		Variable: func(name string) (model.VariableSymbol, bool) {
			value, ok := variables[h.policy.Variable(name)]
			return value, ok
		},
	}
	return key
}

func TestMetadataConstantsPreserveCompiletimeSystemValues(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	state := NewState(host)
	max, min := int(^uint(0)>>1), -int(^uint(0)>>1)-1
	constants := map[string]int{"__INT_MAX__": max, "__INT_MIN__": min}
	got := state.MetadataConstants("", constants, nil)
	if got["__INT_MAX__"] != max || got["__INT_MIN__"] != min {
		t.Fatalf("compile-time system constants changed: %#v", got)
	}
	for _, name := range []string{"CHARANUM"} {
		if value, present := got[name]; !present || value != 0 {
			t.Fatalf("pseudo-variable default %s = %d, present=%v", name, value, present)
		}
	}
	for _, name := range []string{"RAND", "LINECOUNT", "ISTIMEOUT"} {
		if _, present := got[name]; present {
			t.Fatalf("ambient variable %s has an assumed value", name)
		}
	}
	for name, want := range map[string]int{"TARGET": 1, "ASSI": -1, "EJAC": 10000, "LASTLOAD_NO": -1, "LASTLOAD_VERSION": -1} {
		if value, present := got[name]; !present || value != want {
			t.Fatalf("%s = %d, present=%v; want %d", name, value, present, want)
		}
	}
}

func TestInitialFactsRespectGlobalFallbackAndLocalShadow(t *testing.T) {
	host := newTestHost()
	host.globals["G"] = model.GlobalSymbol{Name: "G", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["H"] = model.GlobalSymbol{Name: "H", Known: true, Count: 1, Dimensions: []int{1}}
	local := map[string]model.VariableSymbol{
		"L": {Name: "L", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1},
		"G": {Name: "G", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1},
	}
	key := host.addScope("F", local)
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "G", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "G", HasInitializer: true, InitializerSource: "7", InitializerCount: 1, Recognized: true}, Symbol: host.globals["G"]})
	state.RecordGlobal(GlobalDeclaration{Name: "H", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "H", HasInitializer: true, InitializerSource: "9", InitializerCount: 1, Recognized: true}, Symbol: host.globals["H"]})
	state.RecordLocal(LocalDeclaration{Scope: key, Name: "L", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "L", HasInitializer: true, InitializerSource: "2", InitializerCount: 1, Recognized: true}, Symbol: local["L"]})
	state.RecordLocal(LocalDeclaration{Scope: key, Name: "G", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "G", Recognized: true}, Symbol: local["G"]})
	state.Resolve()
	if value, known, exact, _ := state.InitialValue("F", "G"); !known || !exact || value != 0 {
		t.Fatalf("local shadow = (%d,%v,%v)", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("F", "UNKNOWN"); known || exact || value != 0 {
		t.Fatalf("unknown fallback = (%d,%v,%v)", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("F", "L"); !known || !exact || value != 2 {
		t.Fatalf("local value = (%d,%v,%v)", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("F", "H"); !known || !exact || value != 9 {
		t.Fatalf("global fallback = (%d,%v,%v)", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("", "G"); !known || !exact || value != 7 {
		t.Fatalf("global = (%d,%v,%v)", value, known, exact)
	}
}

func TestStringConstantsRespectLocalShadow(t *testing.T) {
	host := newTestHost()
	host.globals["S"] = model.GlobalSymbol{Name: "S", Known: true, Count: 1, Dimensions: []int{1}, String: true, Constant: true}
	local := map[string]model.VariableSymbol{"S": {Name: "S", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1}}
	key := host.addScope("F", local)
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "S", Declaration: model.DeclarationSyntax{Command: "#DIMS", Name: "S", Modifiers: model.DeclarationConst, HasInitializer: true, InitializerSource: `"global"`, InitializerCount: 1, Recognized: true}, Symbol: host.globals["S"]})
	state.RecordLocal(LocalDeclaration{Scope: key, Name: "S", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "S", Recognized: true}, Symbol: local["S"]})
	state.Resolve()
	if value, ok := state.StringConstants("F")["S"]; ok || value != "" {
		t.Fatalf("shadowed string constant = %q, %v", value, ok)
	}
}

func TestStringConstantReadsOneValueWithoutMergedScopeCopy(t *testing.T) {
	host := newTestHost()
	host.globals["S"] = model.GlobalSymbol{Name: "S", Known: true, Count: 1, Dimensions: []int{1}, String: true, Constant: true}
	locals := map[string]model.VariableSymbol{
		"S": {Name: "S", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1},
		"T": {Name: "T", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1},
	}
	key := host.addScope("F", locals)
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "S", Declaration: model.DeclarationSyntax{Command: "#DIMS", Name: "S", Modifiers: model.DeclarationConst, HasInitializer: true, InitializerSource: `"global"`, InitializerCount: 1, Recognized: true}, Symbol: host.globals["S"]})
	state.RecordLocal(LocalDeclaration{Scope: key, Name: "S", Declaration: model.DeclarationSyntax{Command: "#DIM", Name: "S", Recognized: true}, Symbol: locals["S"]})
	state.Resolve()
	if value, ok := state.StringConstant("", "S"); !ok || value != "global" {
		t.Fatalf("global constant = %q, %v", value, ok)
	}
	if value, ok := state.StringConstant("F", "S"); ok || value != "" {
		t.Fatalf("shadowed constant = %q, %v", value, ok)
	}
	if value, ok := state.StringConstant("F", "T"); ok || value != "" {
		t.Fatalf("non-constant local = %q, %v", value, ok)
	}
	if value, ok := state.ConstantStringExpression("F", `S`); ok || value != "" {
		t.Fatalf("shadowed constant expression = %q, %v", value, ok)
	}
}

func TestFoldStringMethodNativeBounds(t *testing.T) {
	for _, test := range []struct {
		name, text, want string
		values           []int
	}{
		{"CHARATU", "abc", "", []int{1 << 32}},
		{"CHARATU", "abc", "b", []int{1}},
		{"SUBSTRINGU", "abc", "abc", nil},
		{"SUBSTRINGU", "abc", "a", []int{-1, 1}},
		{"SUBSTRINGU", "abc", "bc", []int{1, 9}},
	} {
		if got, ok := foldStringMethod(test.name, test.text, test.values, "emuera-em"); !ok || got != test.want {
			t.Fatalf("%s(%q,%v) = %q, %v; want %q", test.name, test.text, test.values, got, ok, test.want)
		}
	}
}

func TestRepeatedGlobalStringConstant(t *testing.T) {
	host := newTestHost()
	state := NewState(host)
	symbol := model.GlobalSymbol{Name: "USER_S", Known: true, Count: 1, Dimensions: []int{1}, String: true, Constant: true}
	host.globals["USER_S"] = symbol
	state.RecordGlobal(GlobalDeclaration{
		Name: "USER_S", Symbol: symbol,
		Declaration: model.ParseDeclaration(`#DIMS CONST USER_S="K"*2`),
	})
	state.Resolve()
	if value, ok := state.StringConstant("", "USER_S"); !ok || value != "KK" {
		t.Fatalf("repeated constant = %q, %v", value, ok)
	}
}

func TestStringConstantDependenciesRefreshAfterGlobalChange(t *testing.T) {
	host := newTestHost()
	state := NewState(host)
	record := func(name, initializer string) {
		symbol := model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}, String: true, Constant: true}
		host.globals[name] = symbol
		state.RecordGlobal(GlobalDeclaration{
			Name: name, Symbol: symbol,
			Declaration: model.ParseDeclaration("#DIMS CONST " + name + " = " + initializer),
		})
	}
	record("USER_A", `USER_B + "a"`)
	record("USER_B", `USER_C + "b"`)
	record("USER_C", `"c"`)
	record("USER_X", "USER_Y")
	record("USER_Y", "USER_X")
	for _, expected := range []string{"cba", "dba"} {
		state.Resolve()
		if value, known := state.StringConstant("", "USER_A"); !known || value != expected {
			t.Fatalf("dependent constant = %q, %v; want %q", value, known, expected)
		}
		if value, known := state.StringConstant("", "USER_X"); known {
			t.Fatalf("cyclic constant unexpectedly resolved to %q", value)
		}
		record("USER_C", `"d"`)
	}
}

func TestStringConstantNumericFactsRefreshBetweenResolutions(t *testing.T) {
	host := newTestHost()
	state := NewState(host)
	text := model.GlobalSymbol{Name: "USER_TEXT", Known: true, Count: 1, Dimensions: []int{1}, String: true, Constant: true}
	host.globals[text.Name] = text
	state.RecordGlobal(GlobalDeclaration{Name: text.Name, Symbol: text, Declaration: model.ParseDeclaration("#DIMS CONST USER_TEXT = TOSTR(USER_N)")})
	number := model.GlobalSymbol{Name: "USER_N", Known: true, Count: 1, Dimensions: []int{1}, Constant: true}
	host.globals[number.Name] = number
	for _, value := range []string{"1", "2"} {
		state.RecordGlobal(GlobalDeclaration{Name: number.Name, Symbol: number, Declaration: model.ParseDeclaration("#DIM CONST USER_N = " + value)})
		state.Resolve()
		if got, known := state.StringConstant("", text.Name); !known || got != value {
			t.Fatalf("numeric-dependent string = %q, %v; want %q", got, known, value)
		}
	}
}
