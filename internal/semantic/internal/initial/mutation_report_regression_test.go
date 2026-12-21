package initial

import (
	"math"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestReportWidenResourcesForUncertainLogicalCreation(t *testing.T) {
	state := NewState(newTestHost())
	state.ApplyLoaderExpressionMutation("", `UNKNOWN && XML_DOCUMENT(0, "<root/>")`, nil)
	if !state.loaderResourcesUnknown {
		t.Fatal("uncertain logical resource creation remained absent")
	}
}

func TestReportWidenResourcesForUncertainConditionalCreation(t *testing.T) {
	state := NewState(newTestHost())
	state.ApplyLoaderExpressionMutation("", `UNKNOWN ? DT_CREATE("TABLE") # XML_DOCUMENT(0, "<root/>")`, nil)
	if !state.loaderResourcesUnknown {
		t.Fatal("uncertain conditional resource creation remained absent")
	}
}

func TestReportWidenResourcesForIncompleteFormattedSource(t *testing.T) {
	state := NewState(newTestHost())
	state.ApplyLoaderExpressionMutation("", `@"\@FLAG?{XML_DOCUMENT(0, TOSTR(1))#literal\@"`, nil)
	if !state.loaderResourcesUnknown {
		t.Fatal("incomplete formatted resource source remained absent")
	}
}

func TestReportWidenResourcesAfterReplayBudget(t *testing.T) {
	state := NewState(newTestHost())
	source := `XML_DOCUMENT(0, "<root/>")`
	for range maxLoaderMutationVisits {
		source = "(" + source + "+0)"
	}
	state.ApplyLoaderExpressionMutation("", source, nil)
	if !state.loaderResourcesUnknown {
		t.Fatal("replay budget did not widen resource state")
	}
	if strings.Count(source, "XML_DOCUMENT") != 1 {
		t.Fatal("resource replay fixture was malformed")
	}
}

func TestReportWidenResourcesForDeclarationInitializers(t *testing.T) {
	host := newTestHost()
	host.globals["USER_GLOBAL"] = model.GlobalSymbol{Name: "USER_GLOBAL", Known: true, Count: 1, Dimensions: []int{1}}
	local := map[string]model.VariableSymbol{
		"USER_LOCAL": {Name: "USER_LOCAL", Function: "F", TypeKnown: true, Count: 1, Dimensions: []int{1}},
	}
	scope := host.addScope("F", local)
	global := NewState(host)
	global.RecordGlobal(GlobalDeclaration{
		Name: "USER_GLOBAL", Symbol: host.globals["USER_GLOBAL"],
		Declaration: model.ParseDeclaration(`#DIM USER_GLOBAL = GETNUM(ITEMPRICE,"KEY",XML_DOCUMENT(0,"<root/>"))`),
	})
	if !global.loaderResourcesUnknown {
		t.Fatal("global declaration resource effects remained absent")
	}
	localState := NewState(host)
	localState.RecordLocal(LocalDeclaration{
		Scope: scope, Name: "USER_LOCAL", Symbol: local["USER_LOCAL"],
		Declaration: model.ParseDeclaration(`#DIM USER_LOCAL = GETNUM(ITEMPRICE,"KEY",DT_CREATE("TABLE"))`),
	})
	if !localState.loaderResourcesUnknown {
		t.Fatal("local declaration resource effects remained absent")
	}
}

func TestReportKeepsInitializedScalarAfterPossibleLoaderWrite(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_DIM", "USER_X"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_DIM", "USER_X"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", "USER_DIM++ && ++USER_X", map[string]int{})
	if _, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact {
		t.Fatalf("initialized scalar was discarded: known=%v exact=%v", known, exact)
	}
}

func TestReportKeepsUntouchedImplicitArrayElements(t *testing.T) {
	host := newTestHost()
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{2}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 2"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", "++USER_ARRAY:0", map[string]int{})
	if value, known, _, _ := state.InitialArrayElement("", "USER_ARRAY", 1); !known || value != 0 {
		t.Fatalf("untouched implicit element = %d, known=%v", value, known)
	}
	state.ApplyLoaderExpressionMutation("", "++USER_ARRAY:1", map[string]int{})
	if value, known, exact, _ := state.InitialArrayElement("", "USER_ARRAY", 1); !known || !exact || value != 1 {
		t.Fatalf("untouched implicit element could not be replayed: %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportReplaysFormattedLoaderMutation(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRCOUNT(@"{++USER_X}", ".")`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("formatted interpolation mutation = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportDoesNotApplySkippedFormattedLoaderMutation(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `0 && STRCOUNT(@"{++USER_X}", ".")`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("skipped interpolation state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportInvalidatesConditionalFormattedMutationConservatively(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `@"\@FLAG?{++USER_X}#literal\@"`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("conditional interpolation state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportInvalidatesUnicodePostfixFormattedMutation(t *testing.T) {
	host := newTestHost()
	host.globals["USER_Δ"] = model.GlobalSymbol{Name: "USER_Δ", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_Δ", Declaration: model.ParseDeclaration("#DIM USER_Δ = 0"), Symbol: host.globals["USER_Δ"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `@"{USER_Δ++}"`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_Δ"); !known || exact || value != 0 {
		t.Fatalf("unicode postfix interpolation state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportFormattedInvalidationDoesNotCrossLocalShadow(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	local := map[string]model.VariableSymbol{"USER_X": {Name: "USER_X", Function: "F", Dimensions: []int{1}, TypeKnown: true, Count: 1}}
	key := host.addScope("F", local)
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordLocal(LocalDeclaration{Scope: key, Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: local["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("F", `@"\@FLAG?{USER_X++}#literal\@"`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("shadowed global state = %d, known=%v exact=%v", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("F", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("local shadow state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportIncompleteFormattedInvalidationClearsSystemLoaderConstants(t *testing.T) {
	host := newTestHost()
	host.metadata = true
	state := NewState(host)
	constants := state.MetadataConstants("", nil, nil)
	if _, ok := constants["RESULT"]; !ok {
		t.Fatal("test setup did not create RESULT loader constant")
	}
	state.ApplyLoaderExpressionMutation("", `@"\@FLAG?{++RESULT}#literal\@"`, constants)
	if _, ok := constants["RESULT"]; ok {
		t.Fatal("incomplete formatted mutation restored mutable system constant")
	}
}

func TestReportFormattedOrderKeepsFollowingConditionConservative(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_A", "USER_B"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_A", "USER_B"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRCOUNT(@"{++USER_A}", TOSTR(USER_A ? ++USER_B # 0))`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_B"); !known || exact || value != 0 {
		t.Fatalf("following condition state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportReplaysLogicalConditionsOnce(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_Y"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_X", "USER_Y"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `((USER_Y ? 0 # ++USER_Y) || ++USER_X)`, map[string]int{"USER_X": 0, "USER_Y": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("logical short-circuit state = %d, known=%v, exact=%v", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("", "USER_Y"); !known || !exact || value != 1 {
		t.Fatalf("conditional state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReplaysNestedConditionalOnce(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_Y"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_X", "USER_Y"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `((USER_Y ? 0 # USER_X) || (++USER_X - USER_X)) ? ++USER_X # USER_Y`, map[string]int{"USER_X": 0, "USER_Y": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("nested conditional state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStopsAfterInvalidRegexArgument(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRCOUNT(TOSTR(++USER_X), "(")`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("invalid regex state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReplaysNonShortLogicalRightOperand(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `1 && ++USER_X`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("non-short logical state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStopsAfterInvalidRegexBeforeSibling(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRCOUNT(TOSTR(++USER_X), "(") + ++USER_X`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("invalid regex sibling state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStopsAfterLoaderDivisionFault(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `(1 / 0) + ++USER_X`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("division fault sibling state = %d, known=%v, exact=%v", value, known, exact)
	}
	state.ApplyLoaderExpressionMutation("", `++USER_X / 0`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("division fault numerator state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStopsNamedSelectorAfterLoaderDivisionFault(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `SETVAR("USER_ARRAY:(1 / 0 + ++USER_X)", 1)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("named division fault sibling state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReplaysRightOperandAfterUnknownLeft(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_Y"} {
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: []int{1}}
	}
	state := NewState(host)
	for _, name := range []string{"USER_X", "USER_Y"} {
		state.RecordGlobal(GlobalDeclaration{Name: name, Declaration: model.ParseDeclaration("#DIM " + name + " = 0"), Symbol: host.globals[name]})
	}
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `(RAND(2) + ++USER_X) ? 1 # 0`, map[string]int{"USER_X": 0, "USER_Y": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("unknown-left right operand state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportDoesNotCommitResourceAfterLoaderDivisionFault(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `(1 / 0) + MAP_CREATE("m")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `MAP_HAS("m", TOSTR(++USER_X))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("faulted resource state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportSkipsDataTableValueAfterEmptyCreate(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("table")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `DT_CELL_SET("table", 0, "missing", ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("empty table value state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportSkipsDataTableRowSetAfterEmptyCreate(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("table")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `DT_ROW_SET("table", 0, "missing", ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("empty table row-set state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportSkipsDataTableReferenceOutputSelector(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_OUTPUT"] = model.GlobalSymbol{Name: "USER_OUTPUT", Known: true, Count: 1, String: true, Dimensions: []int{2}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_OUTPUT", Declaration: model.ParseDeclaration(`#DIMS USER_OUTPUT, 2 = "", ""`), Symbol: host.globals["USER_OUTPUT"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("table")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `DT_COLUMN_NAMES("table", USER_OUTPUT:(++USER_X))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("reference output selector state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStopsAfterInvalidGraphicsID(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `GGETCOLOR(2147483648, ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("invalid graphics id state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReplaysGraphicsHeightWithUnknownDrawingMode(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `GCREATE(0, 0, ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("invalid graphics width state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportDoesNotTreatGetbitAsGraphics(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `GETBIT(2147483648, ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("GETBIT state = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportStaticFormattedAtStringDoesNotInvalidateState(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `@"a@b"`, map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("static formatted string state = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportLoaderBuiltinArgumentOrder(t *testing.T) {
	for name, want := range map[string][]int{
		"CONVERT":      {1, 0},
		"STRCOUNT":     {1, 0},
		"SUMARRAY":     {1, 2, 0},
		"INRANGEARRAY": {1, 2, 3, 4, 0},
		"MATCH":        {2, 3, 0, 1},
		"GETNUM":       {2, 1, 0},
	} {
		count := 4
		if name == "INRANGEARRAY" {
			count = 5
		}
		got := loaderBuiltinArgumentOrder(name, count)
		if len(got) != len(want) {
			t.Fatalf("%s order = %v, want %v", name, got, want)
		}
		for index := range want {
			if got[index] != want[index] {
				t.Fatalf("%s order = %v, want %v", name, got, want)
			}
		}
	}
}

func TestReportReplaysNamedLoaderWrites(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{2}}
	for _, expression := range []string{
		`SETVAR("USER_X",1)`,
		`VARSETEX("USER_X",1)`,
		`USER_ARRAY:(SETVAR("USER_X",1))`,
	} {
		t.Run(expression, func(t *testing.T) {
			state := NewState(host)
			state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
			state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 2 = 0, 1"), Symbol: host.globals["USER_ARRAY"]})
			state.Resolve()
			state.ApplyLoaderExpressionMutation("", expression, map[string]int{})
			if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
				t.Fatalf("named loader write = %d, known=%v exact=%v", value, known, exact)
			}
		})
	}
}

func TestReportReplaysNamedWriteSelectorAfterValue(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	constants := map[string]int{"USER_X": 0}
	state.ApplyLoaderExpressionMutation("", `SETVAR("USER_ARRAY:(++USER_X)", USER_X)`, constants)
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("selector mutation value = %d, known=%v, exact=%v", value, known, exact)
	}
	if value, known, exact, _ := state.InitialArrayElement("", "USER_ARRAY", 1); !known || !exact || value != 0 {
		t.Fatalf("selector target value = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReplaysNestedNamedWriteSelectors(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_OTHER", "USER_ARRAY"} {
		dimensions := []int{1}
		if name != "USER_X" {
			dimensions = []int{3}
		}
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: dimensions}
	}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_OTHER", Declaration: model.ParseDeclaration("#DIM USER_OTHER, 3 = 0, 0, 0"), Symbol: host.globals["USER_OTHER"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `SETVAR("USER_ARRAY:(++USER_OTHER:(++USER_X))", 1)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("nested selector mutation = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportSkipsNestedMissingResourceSelector(t *testing.T) {
	host := newTestHost()
	for _, name := range []string{"USER_X", "USER_ARRAY"} {
		dimensions := []int{1}
		if name == "USER_ARRAY" {
			dimensions = []int{3}
		}
		host.globals[name] = model.GlobalSymbol{Name: name, Known: true, Count: 1, Dimensions: dimensions}
	}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `SETVAR("USER_ARRAY:(MAP_HAS(\"missing\", TOSTR(++USER_X)) + 1)", 1)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("missing map selector mutation = %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportVarSetExRankOneSkipsSelector(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `VARSETEX("USER_ARRAY:(++USER_X)", 1)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("VARSETEX selector was evaluated: %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportReferenceOutputSelectorDependsOnArrayType(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_STR"] = model.GlobalSymbol{Name: "USER_STR", Known: true, Count: 1, String: true, Dimensions: []int{3}}
	host.globals["USER_NUM"] = model.GlobalSymbol{Name: "USER_NUM", Known: true, Count: 1, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_STR", Declaration: model.ParseDeclaration("#DIMS USER_STR, 3 = \"\", \"\", \"\""), Symbol: host.globals["USER_STR"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_NUM", Declaration: model.ParseDeclaration("#DIM USER_NUM, 3 = 0, 0, 0"), Symbol: host.globals["USER_NUM"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `XML_GET("<root/>", "/root", USER_STR:(++USER_X), 0)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("string output selector was evaluated: %d, known=%v, exact=%v", value, known, exact)
	}
	state.ApplyLoaderExpressionMutation("", `XML_GET("<root/>", "/root", USER_NUM:(++USER_X), 0)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("numeric output selector was skipped: %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportSkipsMapAndDataTableOutputSelectors(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_STR"] = model.GlobalSymbol{Name: "USER_STR", Known: true, Count: 1, String: true, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_STR", Declaration: model.ParseDeclaration("#DIMS USER_STR, 3 = \"\", \"\", \"\""), Symbol: host.globals["USER_STR"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `MAP_CREATE("m")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("t")`, map[string]int{"USER_X": 0})
	for _, resource := range []struct{ name, key string }{{"MAP_GETKEYS", "m"}, {"DT_TOXML", "t"}} {
		if present, known := state.LoaderResourcePresence(resource.name, resource.key); !known || !present {
			t.Fatalf("%s resource setup = %v, known=%v", resource.name, present, known)
		}
	}
	state.ApplyLoaderExpressionMutation("", `MAP_GETKEYS("m", USER_STR:(++USER_X), 1)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("MAP_GETKEYS output selector was evaluated: %d", value)
	}
	state.ApplyLoaderExpressionMutation("", `DT_TOXML("t", USER_STR:(++USER_X))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("DT_TOXML output selector was evaluated: %d", value)
	}
}

func TestReportReplaysDivisionDenominatorOnce(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_Y"] = model.GlobalSymbol{Name: "USER_Y", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_Y", Declaration: model.ParseDeclaration("#DIM USER_Y = 0"), Symbol: host.globals["USER_Y"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `++USER_Y/(USER_X ? 0 # ++USER_X)`, map[string]int{"USER_X": 0, "USER_Y": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("denominator selector value = %d, known=%v exact=%v", value, known, exact)
	}
	if value, known, exact, _ := state.InitialValue("", "USER_Y"); !known || !exact || value != 1 {
		t.Fatalf("numerator value = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportStopsAfterInvalidConvertBase(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRLENS(CONVERT(++USER_X, 3))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("invalid CONVERT base evaluated value = %d, known=%v exact=%v", value, known, exact)
	}
	state.ApplyLoaderExpressionMutation("", `STRLENS(CONVERT(++USER_X, 1+2))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 0 {
		t.Fatalf("invalid constant CONVERT base evaluated value = %d, known=%v exact=%v", value, known, exact)
	}
	state.ApplyLoaderExpressionMutation("", `STRLENS(CONVERT(++USER_X, RAND(2)))`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("dynamic CONVERT base was certified: value=%d known=%v exact=%v", value, known, exact)
	}
}

func TestReportUnknownRegexInvalidatesInputEffect(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `STRCOUNT(TOSTR(++USER_X), USER_PATTERN)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("dynamic regex input was certified: value=%d known=%v exact=%v", value, known, exact)
	}
}

func TestReportDefiniteDisposeRestoresAbsentResource(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 3 = 0, 0, 0"), Symbol: host.globals["USER_ARRAY"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `SETVAR("USER_ARRAY:(GCREATE(0,10,10)+USER_X)", 1)`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `GDISPOSE(0)`, map[string]int{"USER_X": 0})
	if present, known := state.LoaderResourcePresence("GLOAD", "0"); !known || present {
		t.Fatalf("disposed graphics presence = %v, known=%v", present, known)
	}
	state.ApplyLoaderExpressionMutation("", `GLOAD(0,++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("disposed graphics load value = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportConditionalDataTableRowMutationWidensShape(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `DT_CREATE("t")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `RAND(2) && DT_ROW_ADD("t")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `DT_CELL_SET("t", 0, "col", ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("conditional row shape value = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestReportUnknownResourceMutationDoesNotReuseAbsentFact(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `MAP_RELEASE("m")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `RAND(2) && MAP_CREATE("m")`, map[string]int{"USER_X": 0})
	state.ApplyLoaderExpressionMutation("", `MAP_HAS("m", ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("unknown map mutation reused absent fact: value=%d known=%v exact=%v", value, known, exact)
	}
}

func TestReportXMLPathDependentArgumentExecution(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_STR"] = model.GlobalSymbol{Name: "USER_STR", Known: true, Count: 1, String: true, Dimensions: []int{3}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_STR", Declaration: model.ParseDeclaration("#DIMS USER_STR, 3 = \"\", \"\", \"\""), Symbol: host.globals["USER_STR"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `XML_GET("<root/>", "/missing", USER_STR, ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("XML_GET style was skipped for empty selection: %d, known=%v, exact=%v", value, known, exact)
	}
	state.ApplyLoaderExpressionMutation("", `XML_REPLACE("<root/>", "/missing", "<x/>", ++USER_X)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("XML_REPLACE flag ran after empty selection: %d, known=%v, exact=%v", value, known, exact)
	}
}

func TestReportRegexAndMapOutputWritesWidenStaleFacts(t *testing.T) {
	host := newTestHost()
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	host.globals["USER_TEXT"] = model.GlobalSymbol{Name: "USER_TEXT", Known: true, Count: 1, String: true, Dimensions: []int{2}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_TEXT", Declaration: model.ParseDeclaration(`#DIMS USER_TEXT, 2`), Symbol: host.globals["USER_TEXT"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", `REGEXPMATCH("x", ".", USER_X, USER_TEXT)`, map[string]int{"USER_X": 0})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || exact || value != 0 {
		t.Fatalf("REGEXPMATCH output retained stale exact value: %d, known=%v exact=%v", value, known, exact)
	}
	mapHost := newTestHost()
	mapHost.metadata = true
	mapState := NewState(mapHost)
	constants := mapState.MetadataConstants("", nil, nil)
	if value, ok := constants["RESULT"]; !ok || value != 0 {
		t.Fatalf("initial system RESULT = %d, known=%v", value, ok)
	}
	mapState.ApplyLoaderExpressionMutation("", `MAP_CREATE("m")`, constants)
	mapState.ApplyLoaderExpressionMutation("", `MAP_GETKEYS("m", 1)`, constants)
	if value, ok := mapState.MetadataConstants("", nil, constants)["RESULT"]; ok {
		t.Fatalf("MAP_GETKEYS retained stale RESULT value: %d", value)
	}
}

func TestReportReplaysInRangeArrayTrailingMutation(t *testing.T) {
	host := newTestHost()
	host.globals["USER_ARRAY"] = model.GlobalSymbol{Name: "USER_ARRAY", Known: true, Count: 1, Dimensions: []int{2}}
	host.globals["USER_X"] = model.GlobalSymbol{Name: "USER_X", Known: true, Count: 1, Dimensions: []int{1}}
	state := NewState(host)
	state.RecordGlobal(GlobalDeclaration{Name: "USER_ARRAY", Declaration: model.ParseDeclaration("#DIM USER_ARRAY, 2"), Symbol: host.globals["USER_ARRAY"]})
	state.RecordGlobal(GlobalDeclaration{Name: "USER_X", Declaration: model.ParseDeclaration("#DIM USER_X = 0"), Symbol: host.globals["USER_X"]})
	state.Resolve()
	state.ApplyLoaderExpressionMutation("", "INRANGEARRAY(USER_ARRAY,0,2,++USER_X,2)", map[string]int{})
	if value, known, exact, _ := state.InitialValue("", "USER_X"); !known || !exact || value != 1 {
		t.Fatalf("INRANGEARRAY trailing mutation = %d, known=%v exact=%v", value, known, exact)
	}
}

func TestNamedSelectorDivisionFaults(t *testing.T) {
	for _, op := range []string{"/", "%"} {
		for _, tc := range []struct {
			name, numerator, denominator, reason string
			fault, possible                      bool
		}{
			{"overflow", "USER_MIN", "-1", "integer division or remainder overflow", true, false},
			{"zero", "USER_MIN", "0", "division or remainder by zero", true, false},
			{"safe", "0", "-1", "", false, false},
			{"unknown divisor", "0", "USER_UNKNOWN", "", false, true},
			{"unknown numerator", "USER_UNKNOWN", "-1", "", false, true},
		} {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				host := newTestHost()
				host.globals["USER_MIN"] = model.GlobalSymbol{Name: "USER_MIN", Known: true, Count: 1, Dimensions: []int{1}}
				state := NewState(host)
				state.RecordGlobal(GlobalDeclaration{Name: "USER_MIN", Declaration: model.ParseDeclaration("#DIM USER_MIN = -9223372036854775807-1"), Symbol: host.globals["USER_MIN"]})
				state.Resolve()
				store, id, ok := state.cachedExpression(tc.numerator + " " + op + " (" + tc.denominator + ")")
				if !ok {
					t.Fatal("expression parse failed")
				}
				fault, possible := state.replayNamedTargetSelector("", store, id, map[string]int{"USER_MIN": math.MinInt}, nil)
				if fault != tc.fault || possible != tc.possible || state.loaderFaultReason != tc.reason {
					t.Fatalf("fault=%t possible=%t reason=%q", fault, possible, state.loaderFaultReason)
				}
			})
		}
	}
}
