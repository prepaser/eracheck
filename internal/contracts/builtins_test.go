package contracts

import (
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

const mutableBuiltinMetadataMessage = "Builtin returned mutable registry metadata: %#v"

func TestDisabledReferenceKindsPreserveInventory(t *testing.T) {
	commands := map[string]bool{"FONTUNICODE": true, "HTML_CLEAR": true, "HTML_PRINTSL": true, "INPUTMOUSE": true}
	methods := map[string]bool{"CBGREMOVEMAPB": true, "CHKGLOBALDATA": true, "CHKVARDATA": true, "FIND_VARDATA": true, "GROTATE": true, "TR_CSTR": true}
	seen := make(map[string]bool, len(commands)+len(methods))
	for _, spec := range builtinSpecs {
		if DisabledReferenceCommand(spec.Name) != commands[spec.Name] || DisabledReferenceMethod(spec.Name) != methods[spec.Name] {
			t.Fatalf("disabled registration changed for %s", spec.Name)
		}
		seen[spec.Name] = true
	}
	for name := range commands {
		if !seen[name] {
			t.Errorf("missing disabled command %s", name)
		}
	}
	for name := range methods {
		if !seen[name] {
			t.Errorf("missing disabled method %s", name)
		}
	}
	for _, name := range []string{"fontunicode", "USER_FUNCTION"} {
		if DisabledReferenceCommand(name) || DisabledReferenceMethod(name) {
			t.Fatalf("unregistered spelling %q accepted", name)
		}
	}
}

func TestCallableBuiltinInventory(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range CallableBuiltins() {
		if !CallableBuiltin(name) {
			t.Fatalf("CallableBuiltin(%q) = false", name)
		}
		seen[name] = true
	}
	for _, name := range []string{"INPUT", "FORCE_BEGIN"} {
		if !seen[name] {
			t.Errorf("callable inventory omitted %s", name)
		}
	}
	if CallableBuiltin("USER_FUNCTION") {
		t.Fatal("user function classified as a callable builtin")
	}
}

func TestCallableBuiltinAvailabilityFollowsCommandRuntime(t *testing.T) {
	if !CallableBuiltinAvailable("FORCE_BEGIN", "emuera-em") {
		t.Fatal("FORCE_BEGIN must be callable on emuera-em")
	}
	if CallableBuiltinAvailable("FORCE_BEGIN", "emuera-1824") {
		t.Fatal("FORCE_BEGIN must not be callable on emuera-1824")
	}
	if !CallableBuiltinAvailable("FORCE_BEGIN", "common") {
		t.Fatal("FORCE_BEGIN must be callable in common mode")
	}
}

func TestBuiltinSemanticsAvailabilityUsesCommonIntersection(t *testing.T) {
	method, ok := Builtin("DT_CLEAR")
	if !ok {
		t.Fatal("DT_CLEAR missing from builtin registry")
	}
	if !BuiltinAvailable(method, "common") {
		t.Fatal("common recognition lost for an EM-only method")
	}
	if BuiltinSemanticsAvailable(method, "common") || BuiltinMethodSemanticsAvailable(method, "common") {
		t.Fatal("common semantics accepted a runtime-specific method")
	}
	if !BuiltinMethodSemanticsAvailable(method, "emuera-em") || BuiltinMethodSemanticsAvailable(method, "emuera-1824") {
		t.Fatal("selected runtime method semantics mismatch")
	}

	command, ok := Builtin("FORCE_BEGIN")
	if !ok {
		t.Fatal("FORCE_BEGIN missing from builtin registry")
	}
	if !BuiltinCommandSemanticsAvailable(command, "emuera-em") || BuiltinCommandSemanticsAvailable(command, "emuera-1824") {
		t.Fatal("selected runtime command semantics mismatch")
	}
}

func TestEngineSpecificCountContracts(t *testing.T) {
	spec, ok := Builtin("GCLEAR")
	if !ok {
		t.Fatal("GCLEAR is missing from the registry")
	}
	if got := spec.CountContractsForEngine("emuera-em"); len(got) != 2 || got[2] != 2 || got[6] != 6 {
		t.Fatalf("emuera-em GCLEAR counts = %#v", got)
	}
	if got := spec.CountContractsForEngine("emuera-1824"); len(got) != 1 || got[2] != 2 {
		t.Fatalf("emuera-1824 GCLEAR counts = %#v", got)
	}
	if got := spec.CountContractsForEngine("common"); len(got) != 2 || got[2] != 2 || got[6] != 6 {
		t.Fatalf("common GCLEAR counts = %#v", got)
	}
	if got := spec.CountContractsForSemantics("common"); len(got) != 1 || got[2] != 2 {
		t.Fatalf("common GCLEAR semantic counts = %#v", got)
	}
}

func TestBuiltinMetadataMatchesManifest(t *testing.T) {
	type argument struct {
		Type string `json:"type"`
	}
	type overload struct {
		Kind      string     `json:"kind"`
		Min       int        `json:"min"`
		Max       int        `json:"max"`
		Arguments []argument `json:"arguments"`
	}
	type entry struct {
		Name              string                                       `json:"name"`
		ActivationGuarded bool                                         `json:"activationGuarded"`
		CountedTypes      bool                                         `json:"countedTypes"`
		ResultVariants    []struct{ Min, Max, MinArity, MaxArity int } `json:"resultVariants"`
		Overload          []overload                                   `json:"overloads"`
	}
	var manifest struct {
		Entries []entry `json:"entries"`
	}
	data, err := os.ReadFile("data/builtin-contract-manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, entry := range manifest.Entries {
		spec, ok := BuiltinView(entry.Name)
		if !ok {
			t.Fatalf("missing builtin %s", entry.Name)
		}
		if BuiltinActivationGuarded(entry.Name) != entry.ActivationGuarded || entry.ActivationGuarded && (!spec.HasEagerPrefix || spec.EagerArguments != 0) {
			t.Errorf("activation guard drift for %s", entry.Name)
		}
		if len(spec.BoundedResultVariants) != len(entry.ResultVariants) {
			t.Fatalf("result variant count drift for %s", entry.Name)
		}
		for i, v := range entry.ResultVariants {
			want := BuiltinResultContract{ValueMin: v.Min, ValueMax: v.Max, MinArgs: v.MinArity, MaxArgs: v.MaxArity, Arity: BuiltinResultRangeArity}
			if spec.BoundedResultVariants[i] != want {
				t.Errorf("result variant drift for %s at %d", entry.Name, i)
			}
		}
		counted := len(spec.CountContracts)+len(spec.EmueraEMCountContracts)+len(spec.Emuera1824CountContracts) != 0
		if counted != entry.CountedTypes {
			t.Errorf("counted type policy drift for %s", entry.Name)
		}
		if !counted {
			continue
		}
		for _, overload := range entry.Overload {
			if overload.Kind != "method" {
				continue
			}
			max := overload.Max
			if max < 0 {
				max = len(overload.Arguments)
			}
			for count := overload.Min; count <= max; count++ {
				contract, ok := CountMethodContract(entry.Name, count)
				if !ok || len(contract.Strings) != count {
					t.Fatalf("count contract missing for %s/%d: %#v", entry.Name, count, overload)
				}
				for index := 0; index < count; index++ {
					argument := overload.Arguments[index]
					known := index < len(contract.TypeKnown) && contract.TypeKnown[index]
					wantKnown := argument.Type == "string" || argument.Type == "integer"
					if known != wantKnown || known && ((argument.Type == "string") != contract.Strings[index]) {
						t.Fatalf("count contract drift for %s/%d argument %d: manifest=%q contract=%#v", entry.Name, count, index+1, argument.Type, contract)
					}
				}
			}
		}
	}
	if _, ok := CountMethodContract("MAP_GET", 2); ok {
		t.Fatal("unlisted count contract unexpectedly has type metadata")
	}
}

func TestReadonlyBuiltinMetadata(t *testing.T) {
	for _, name := range []string{"RAND", "ITEMPRICE", "GAMEBASE_TITLE", "__FILE__"} {
		if !ReadonlyBuiltinVariable(name) {
			t.Errorf("%s must be read-only", name)
		}
	}
	if ReadonlyBuiltinVariable("LOCAL") {
		t.Fatal("LOCAL must remain mutable")
	}
}

func TestMutationTargetMetadata(t *testing.T) {
	tests := map[string][]int{
		"VARSET": {0}, "ARRAYCOPY": {1}, "PRINTDATA": {0}, "PRINTDATAW": {0},
		"SPLIT": {2, 3}, "HTML_TAGSPLIT": {1, 2}, "SWAP": {0, 1},
	}
	for command, want := range tests {
		got := MutationTargetArguments(command)
		if len(got) != len(want) {
			t.Fatalf("%s got %v, want %v", command, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s got %v, want %v", command, got, want)
			}
		}
	}
	if got := MutationTargetArguments("FOR"); got != nil {
		t.Fatalf("FOR is not an effect-summary mutation target: %v", got)
	}
	if got := MutationTargetArguments("PRINTDATAX"); got != nil {
		t.Fatalf("unknown PRINTDATA variant unexpectedly has a mutation target: %v", got)
	}
	if got := ReadonlyCommandTargetArguments("FOR"); len(got) != 1 || got[0] != 0 {
		t.Fatalf("FOR target metadata: %v", got)
	}
	if got := ReadonlyCommandTargetArguments("PRINTCPERLINE"); len(got) != 1 || got[0] != 0 {
		t.Fatalf("PRINTCPERLINE readonly target metadata: %v", got)
	}
	if got := MutationTargetArguments("PRINTCPERLINE"); got != nil {
		t.Fatalf("PRINTCPERLINE must remain readonly-only: %v", got)
	}
}

func TestTypedOperandInventoryIncludesLanguageCommands(t *testing.T) {
	commands := FlowTypedOperandCommands()
	for _, command := range []string{"CALL", "CALLFORM", "FOR", "METHOD", "DELCHARA"} {
		if !commands[command] {
			t.Errorf("%s is missing from the frontend typed-operand inventory", command)
		}
	}
}

func TestBuiltinMetadataDoesNotExposeRegistryOwnership(t *testing.T) {
	got, ok := Builtin("BARSTR")
	if !ok {
		t.Fatal("BARSTR is missing from the registry")
	}
	got.Contract.Strings[0] = !got.Contract.Strings[0]
	got.Contract.Optional[7] = true

	variant, ok := Builtin("ARRAYMSORT")
	if !ok {
		t.Fatal("ARRAYMSORT is missing from the registry")
	}
	variant.Emuera1824Contract.Min = 99

	counted, ok := Builtin("GCLEAR")
	if !ok {
		t.Fatal("GCLEAR is missing from the registry")
	}
	counted.CountContracts[2] = 99
	counted.GraphicsIDs[0] = 99
	counted.GraphicsColors[0] = 99

	variants, ok := Builtin("DT_ROW_SET")
	if !ok || len(variants.BoundedResultVariants) == 0 {
		t.Fatal("DT_ROW_SET variants are missing")
	}
	variants.BoundedResultVariants[0].ValueMin = -42
	check, _ := Builtin("DT_ROW_SET")
	if check.BoundedResultVariants[0].ValueMin != -2 {
		t.Fatal("result variants share registry storage")
	}

	all := BuiltinSpecs()
	allSpec := findBuiltinSpec(all, "BARSTR")
	allSpec.Contract.Strings[0] = !allSpec.Contract.Strings[0]
	allSpec.Contract.Optional[8] = true

	byName := BuiltinSpecMap()
	mapSpec := byName["BARSTR"]
	mapSpec.Contract.Strings[0] = !mapSpec.Contract.Strings[0]
	mapSpec.Contract.Optional[9] = true
	byName["BARSTR"] = mapSpec
	delete(byName, "ABS")

	want, _ := Builtin("BARSTR")
	if want.Contract.Strings[0] || len(want.Contract.Optional) != 0 {
		t.Fatalf(mutableBuiltinMetadataMessage, want)
	}
	want, _ = Builtin("ARRAYMSORT")
	if want.Emuera1824Contract.Min != 2 {
		t.Fatalf(mutableBuiltinMetadataMessage, want)
	}
	want, _ = Builtin("GCLEAR")
	if want.CountContracts[2] != 2 || want.GraphicsIDs[0] != 0 || want.GraphicsColors[0] != 1 {
		t.Fatalf(mutableBuiltinMetadataMessage, want)
	}
	if _, ok := BuiltinSpecMap()["ABS"]; !ok {
		t.Fatal("mutating a returned spec map changed the registry")
	}
}

func TestMutationTargetMetadataDoesNotExposeRegistryOwnership(t *testing.T) {
	got := MutationTargetArguments("SPLIT")
	got[0] = 99
	if want := MutationTargetArguments("SPLIT"); want[0] != 2 || want[1] != 3 {
		t.Fatalf("mutation target metadata was not copied: %v", want)
	}
	got = ReadonlyCommandTargetArguments("SWAP")
	got[0] = 99
	if want := ReadonlyCommandTargetArguments("SWAP"); want[0] != 0 || want[1] != 1 {
		t.Fatalf("readonly target metadata was not copied: %v", want)
	}
}

func TestMetadataGettersAreSorted(t *testing.T) {
	if got := CallableBuiltins(); !sort.StringsAreSorted(got) {
		t.Fatalf("CallableBuiltins is not sorted: %v", got)
	}
	if got := ReadonlyBuiltinVariables(); !sort.StringsAreSorted(got) {
		t.Fatalf("ReadonlyBuiltinVariables is not sorted: %v", got)
	}
}

func TestColorProfilesTrackRuntimeDifferences(t *testing.T) {
	for _, name := range []string{"AliceBlue", "ActiveBorder", "MenuHighlight", "RebeccaPurple", "gradientactivecaption"} {
		if !KnownColor(name) {
			t.Errorf("unknown runtime color %s", name)
		}
	}
	if KnownColor("Transparent") {
		t.Error("unexpected transparent color")
	}
	if LegacyKnownColor("RebeccaPurple") || !LegacyKnownColor("Red") {
		t.Fatal("legacy known-color table drifted")
	}
}

func TestExpressionPoliciesDistinguishRawMetadataFromEvaluation(t *testing.T) {
	policies := ExpressionPolicies()
	for name, want := range map[string]model.ExpressionPolicy{
		"PRINTV":           {Mode: model.ExpressionEvaluationTopLevel},
		"TIMES":            {Mode: model.ExpressionEvaluationFirst},
		"PRINTS":           {Mode: model.ExpressionEvaluationWhole},
		"PRINTFORM":        {Mode: model.ExpressionEvaluationFormatted},
		"GCLEAR":           {Mode: model.ExpressionEvaluationEagerPrefix, Eager: 1},
		"DRAWLINE":         {Mode: model.ExpressionEvaluationNone},
		"CALLEVENT":        {Mode: model.ExpressionEvaluationNone},
		"CUSTOMDRAWLINE":   {Mode: model.ExpressionEvaluationNone},
		"PRINT":            {Mode: model.ExpressionEvaluationNone},
		"PRINTC":           {Mode: model.ExpressionEvaluationNone},
		"PRINTN":           {Mode: model.ExpressionEvaluationNone},
		"SETBGCOLORBYNAME": {Mode: model.ExpressionEvaluationNone},
		"SETBGIMAGE":       {Mode: model.ExpressionEvaluationFormatted},
		"SETCOLORBYNAME":   {Mode: model.ExpressionEvaluationNone},
	} {
		got, ok := policies[name]
		if !ok {
			t.Fatalf("missing expression policy for %s", name)
		}
		if got != want {
			t.Errorf("%s expression policy = %#v, want %#v", name, got, want)
		}
	}
}

func findBuiltinSpec(specs []BuiltinSpec, name string) BuiltinSpec {
	for _, spec := range specs {
		if spec.Name == name {
			return spec
		}
	}
	panic("missing builtin spec: " + name)
}
