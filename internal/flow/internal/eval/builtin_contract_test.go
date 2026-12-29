package eval

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestBuiltinSemanticFamilies(t *testing.T) {
	tests := map[string]contracts.BuiltinSemantic{
		"ABS": contracts.BuiltinSemanticNumeric, "TOSTR": contracts.BuiltinSemanticString,
		"ISDEFINED": contracts.BuiltinSemanticSymbol, "MAP_CREATE": contracts.BuiltinSemanticResource,
		"GDRAWSPRITE": contracts.BuiltinSemanticGraphics, "SPRITEDISPOSE": contracts.BuiltinSemanticGraphics,
	}
	for name, want := range tests {
		spec, ok := contracts.Builtin(name)
		if !ok || spec.Semantic != want {
			t.Errorf("%s semantics = %+v, %v; want %v", name, spec, ok, want)
		}
	}
}

func TestBuiltinRegistryHasOneExecutableHandlerPerModeledKind(t *testing.T) {
	for _, spec := range contracts.BuiltinSpecs() {
		assertBuiltinExecutableMetadata(t, spec.Name, spec)
	}
}

func assertBuiltinExecutableMetadata(t *testing.T, name string, spec contracts.BuiltinSpec) {
	t.Helper()
	checks := []struct {
		invalid bool
		format  string
		args    []any
	}{
		{spec.Support == contracts.BuiltinModeled && spec.Unsupported != contracts.BuiltinUnsupportedNone, "modeled built-in %q has unsupported reason %v", []any{name, spec.Unsupported}},
		{spec.Support != contracts.BuiltinModeled && spec.Unsupported == contracts.BuiltinUnsupportedNone && name != "RESUMETEXTBOX", "non-modeled built-in %q has no unsupported reason", []any{name}},
		{spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && spec.ContractFamily == contracts.BuiltinContractNone, "modeled method %q has no executable semantic handler", []any{name}},
		{spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && (spec.Evaluator == contracts.BuiltinEvaluatorNone || abstractEvaluatorHandler(spec.Evaluator) == nil), "modeled method %q has no abstract evaluator", []any{name}},
		{spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && spec.ResultModel&contracts.BuiltinResultEvaluator == 0, "modeled method %q has no explicit result disposition", []any{name}},
		{spec.Kind&contracts.BuiltinCommand != 0 && spec.CommandSupport == contracts.BuiltinModeled && spec.CommandContract == contracts.BuiltinContractNone, "modeled command %q has no executable contract handler", []any{name}},
		{spec.MethodSupport != contracts.BuiltinModeled && hasExecutableMethodMetadata(spec), "non-modeled method %q has executable metadata", []any{name}},
		{spec.CommandSupport != contracts.BuiltinModeled && spec.CommandContract != contracts.BuiltinContractNone, "non-modeled command %q has an executable contract handler", []any{name}},
		{spec.MethodSupport != contracts.BuiltinModeled && spec.CommandSupport != contracts.BuiltinModeled && spec.Transfer != contracts.BuiltinTransferNone, "non-modeled built-in %q has transfer handler %v", []any{name, spec.Transfer}},
	}
	for _, check := range checks {
		if check.invalid {
			t.Errorf(check.format, check.args...)
		}
	}
	assertBuiltinEffectMetadata(t, name, spec)
}

func assertBuiltinEffectMetadata(t *testing.T, name string, spec contracts.BuiltinSpec) {
	t.Helper()
	expectedTransfer := expectedBuiltinTransferFamily(name)
	checks := []struct {
		invalid bool
		format  string
		args    []any
	}{
		{spec.Writes != 0 && spec.Effect != contracts.BuiltinEngineWrite && spec.Effect != contracts.BuiltinResourceWrite, "modeled built-in %q writes %#x with non-writing effect %v", []any{name, spec.Writes, spec.Effect}},
		{spec.Writes == 0 && (spec.Effect == contracts.BuiltinEngineWrite || spec.Effect == contracts.BuiltinResourceWrite), "modeled built-in %q has writing effect %v without a state mask", []any{name, spec.Effect}},
		{spec.Kind&contracts.BuiltinCommand != 0 && spec.CommandSupport == contracts.BuiltinModeled && spec.Transfer != expectedTransfer, "modeled command %q has divergent transfer family %v, want %v", []any{name, spec.Transfer, expectedTransfer}},
		{spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && spec.Transfer != expectedTransfer, "modeled method %q has divergent transfer family %v, want %v", []any{name, spec.Transfer, expectedTransfer}},
	}
	for _, check := range checks {
		if check.invalid {
			t.Errorf(check.format, check.args...)
		}
	}
}

func hasExecutableMethodMetadata(spec contracts.BuiltinSpec) bool {
	return spec.ContractFamily != contracts.BuiltinContractNone || spec.Evaluator != contracts.BuiltinEvaluatorNone || spec.ResultModel != 0 || spec.ExactResult.Arity != contracts.BuiltinResultNoArity || spec.BoundedResult.Arity != contracts.BuiltinResultNoArity || spec.ResourceFamily != contracts.BuiltinResourceNone || spec.ResourceOperation != contracts.BuiltinResourceOperationNone
}

func TestDisabledBuiltinRuntimeEvidence(t *testing.T) {
	want := map[string]contracts.BuiltinUnsupportedReason{
		"CBGREMOVEMAPB": contracts.BuiltinDocumentationConflict, "CHKGLOBALDATA": contracts.BuiltinRegistrationDisabled,
		"CHKVARDATA": contracts.BuiltinRegistrationDisabled, "FIND_VARDATA": contracts.BuiltinRegistrationDisabled,
		"FONTUNICODE": contracts.BuiltinNotRegistered, "GROTATE": contracts.BuiltinRegistrationDisabled,
		"HTML_CLEAR": contracts.BuiltinNotRegistered, "HTML_PRINTSL": contracts.BuiltinRegistrationDisabled,
		"INPUTMOUSE": contracts.BuiltinNotRegistered, "TR_CSTR": contracts.BuiltinNotRegistered,
	}
	for name, reason := range want {
		spec, ok := contracts.Builtin(name)
		if !ok || spec.Unsupported != reason || spec.EmueraEM || spec.Emuera1824 || spec.CommandEmueraEM || spec.CommandEmuera1824 {
			t.Errorf("%s = %+v, %v; want unavailable reason %v", name, spec, ok, reason)
		}
		if name == "CBGREMOVEMAPB" && spec.MethodSupport != contracts.BuiltinConflict {
			t.Errorf("%s support = %v, want conflict", name, spec.MethodSupport)
		}
	}
	count := 0
	for _, spec := range contracts.BuiltinSpecs() {
		if spec.Unsupported == contracts.BuiltinUnsupportedNone {
			continue
		}
		count++
		if _, ok := want[spec.Name]; !ok {
			t.Errorf("unsupported built-in %q is absent from the audited inventory", spec.Name)
		}
	}
	if count != len(want) {
		t.Errorf("unsupported inventory has %d entries, want %d", count, len(want))
	}
}

func TestBuiltinExecutionMetadataHasNoDuplicateDefinitions(t *testing.T) {
	assertBoundedBuiltinResults(t)
	assertExactBuiltinResults(t)
	assertBuiltinResourceDefinitions(t)
}

const boundedBuiltinNames = `ISNUMERIC EXISTCSV EXISTFILE EXISTSOUND ISACTIVE CURRENTREDRAW ISSKIP MESSKIP MOUSESKIP LINEISEMPTY MAP_CREATE MAP_EXIST MAP_FROMXML XML_DOCUMENT XML_EXIST XML_RELEASE DT_CREATE DT_EXIST DT_FROMXML DT_RELEASE CHKFONT SAVETEXT ARRAYMSORT ARRAYMSORTEX GCREATED GCREATE GCREATEFROMFILE GDISPOSE GCLEAR GFILLRECTANGLE GDRAWG GDRAWGWITHMASK GDRAWGWITHROTATE GDRAWLINE GDRAWSPRITE GDRAWTEXT GDASHSTYLE GSETBRUSH GSETCOLOR GSETFONT GSETPEN GSAVE GLOAD SPRITECREATED SPRITECREATE SPRITEDISPOSE SPRITEMOVE SPRITESETPOS SPRITEANIMECREATE SPRITEANIMEADDFRAME CBGSETBMAPG CBGSETBUTTONSPRITE CBGSETG CBGSETSPRITE CHKDATA CHKCHARADATA GETCOLOR GETBGCOLOR GETDEFCOLOR GETDEFBGCOLOR GETFOCUSCOLOR COLOR_FROMRGB COLOR_FROMNAME GETSTYLE GGETFONTSTYLE GGETPEN GGETBRUSH GGETCOLOR SPRITEGETCOLOR EXISTVAR MAP_SET MAP_HAS MAP_REMOVE MAP_CLEAR DT_CLEAR DT_NOCASE DT_COLUMN_ADD DT_COLUMN_REMOVE MAP_SIZE DT_COLUMN_LENGTH DT_COLUMN_NAMES DT_ROW_LENGTH DT_ROW_REMOVE DT_SELECT XML_GET XML_GET_BYNAME XML_SET XML_SET_BYNAME XML_ADDNODE XML_ADDNODE_BYNAME XML_ADDATTRIBUTE XML_ADDATTRIBUTE_BYNAME XML_REMOVENODE XML_REMOVENODE_BYNAME XML_REMOVEATTRIBUTE XML_REMOVEATTRIBUTE_BYNAME XML_REPLACE XML_REPLACE_BYNAME FINDCHARA FINDLASTCHARA FINDELEMENT FINDLASTELEMENT GETCHARA GETSPCHARA ENUMFILES STRFIND STRFINDU GETNUM GETNUMB FIND_CHARADATA ENUMFUNCBEGINSWITH ENUMFUNCENDSWITH ENUMFUNCWITH ENUMVARBEGINSWITH ENUMVARENDSWITH ENUMVARWITH ENUMMACROBEGINSWITH ENUMMACROENDSWITH ENUMMACROWITH MATCH CMATCH REGEXPMATCH STRCOUNT STRLENS STRLENSU HTML_STRINGLINES INRANGEARRAY INRANGECARRAY VARSIZE CLIENTWIDTH CLIENTHEIGHT GWIDTH GHEIGHT GGETFONTSIZE GGETTEXTSIZE GETMEMORYUSAGE DT_ROW_SET SPRITEWIDTH SPRITEHEIGHT SPRITEPOSX SPRITEPOSY MOUSEX MOUSEY PRINTCLENGTH PRINTCPERLINE SPRITEDISPOSEALL GETTIME GETMILLISECOND GETSECOND SAVENOS DT_COLUMN_EXIST DT_CELL_ISNULL DT_CELL_SET`

const exactBuiltinNames = `BITMAP_CACHE_ENABLE HOTKEY_STATE_INIT FLOWINPUT FLOWINPUTS HOTKEY_STATE CBGCLEAR CBGCLEARBUTTON CBGREMOVEBMAP CBGREMOVERANGE OUTPUTLOG MAP_RELEASE DT_RELEASE SETVAR VARSETEX SETANIMETIMER SETTEXTBOX MOVETEXTBOX`

type builtinResourceDefinition struct {
	name      string
	family    contracts.BuiltinResourceFamily
	operation contracts.BuiltinResourceOperation
}

var builtinResourceDefinitions = []builtinResourceDefinition{
	{"MAP_CREATE", contracts.BuiltinResourceMap, contracts.BuiltinResourceCreate},
	{"MAP_EXIST", contracts.BuiltinResourceMap, contracts.BuiltinResourceExist},
	{"MAP_RELEASE", contracts.BuiltinResourceMap, contracts.BuiltinResourceRelease},
	{"MAP_GET", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapGet},
	{"MAP_HAS", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapHas},
	{"MAP_SET", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapSet},
	{"MAP_REMOVE", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapRemove},
	{"MAP_SIZE", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapSize},
	{"MAP_CLEAR", contracts.BuiltinResourceMap, contracts.BuiltinResourceMapClear},
	{"XML_DOCUMENT", contracts.BuiltinResourceXML, contracts.BuiltinResourceCreate},
	{"XML_EXIST", contracts.BuiltinResourceXML, contracts.BuiltinResourceExist},
	{"XML_RELEASE", contracts.BuiltinResourceXML, contracts.BuiltinResourceRelease},
	{"DT_CREATE", contracts.BuiltinResourceDataTable, contracts.BuiltinResourceCreate},
	{"DT_EXIST", contracts.BuiltinResourceDataTable, contracts.BuiltinResourceExist},
	{"DT_RELEASE", contracts.BuiltinResourceDataTable, contracts.BuiltinResourceRelease},
	{"GCREATE", contracts.BuiltinResourceGraphics, contracts.BuiltinResourceCreate},
	{"GCREATED", contracts.BuiltinResourceGraphics, contracts.BuiltinResourceExist},
	{"GDISPOSE", contracts.BuiltinResourceGraphics, contracts.BuiltinResourceRelease},
	{"SPRITECREATED", contracts.BuiltinResourceSprite, contracts.BuiltinResourceExist},
	{"SPRITEDISPOSE", contracts.BuiltinResourceSprite, contracts.BuiltinResourceRelease},
}

func assertBoundedBuiltinResults(t *testing.T) {
	seen := map[string]bool{}
	for name := range strings.FieldsSeq(boundedBuiltinNames) {
		if seen[name] {
			t.Errorf("duplicate bounded result for %q", name)
		}
		seen[name] = true
		spec, ok := contracts.Builtin(name)
		if !ok || spec.BoundedResult.Arity == contracts.BuiltinResultNoArity || spec.ResultModel&contracts.BuiltinResultBounded == 0 {
			t.Errorf("bounded result for %q is absent from registry", name)
		}
	}
}

func assertExactBuiltinResults(t *testing.T) {
	seen := map[string]bool{}
	for name := range strings.FieldsSeq(exactBuiltinNames) {
		if seen[name] {
			t.Errorf("duplicate exact result for %q", name)
		}
		seen[name] = true
		spec, ok := contracts.Builtin(name)
		if !ok || spec.ExactResult.Arity == contracts.BuiltinResultNoArity || spec.ResultModel&contracts.BuiltinResultExact == 0 {
			t.Errorf("exact result for %q is absent from registry", name)
		}
	}
}

func assertBuiltinResourceDefinitions(t *testing.T) {
	seen := map[string]bool{}
	for _, resource := range builtinResourceDefinitions {
		if seen[resource.name] {
			t.Errorf("duplicate resource operation for %q", resource.name)
		}
		seen[resource.name] = true
		spec, ok := contracts.Builtin(resource.name)
		if !ok || spec.ResourceFamily != resource.family || spec.ResourceOperation != resource.operation {
			t.Errorf("resource operation for %q diverged from registry", resource.name)
		}
	}
}

func TestConflictingBuiltinContractStaysSilent(t *testing.T) {
	spec, ok := contracts.Builtin("RESUMETEXTBOX")
	if !ok || spec.Support != contracts.BuiltinConflict || spec.MethodSupport != contracts.BuiltinConflict {
		t.Fatalf("reference conflict produced executable metadata: %+v", spec)
	}
}

func TestBuiltinRegistryDocumentsConflicts(t *testing.T) {
	for _, name := range []string{"RESUMETEXTBOX", "CBGREMOVEMAPB"} {
		spec, ok := contracts.Builtin(name)
		if !ok || spec.Support != contracts.BuiltinConflict {
			t.Errorf("conflict %q = %+v, %v", name, spec, ok)
		}
	}
	for _, spec := range contracts.BuiltinSpecs() {
		if spec.Kind != contracts.BuiltinCommand|contracts.BuiltinMethod {
			continue
		}
		if got, ok := contracts.Builtin(spec.Name); !ok || got.Kind != contracts.BuiltinCommand|contracts.BuiltinMethod {
			t.Errorf("instruction/method collision %q = %+v, %v", spec.Name, got, ok)
		}
	}
}

func TestCommandArgumentPolicyUsesCommandMetadata(t *testing.T) {
	for _, spec := range contracts.BuiltinSpecs() {
		if spec.Kind&contracts.BuiltinCommand == 0 {
			continue
		}
		if got := flowir.CommandArgumentPolicy(spec.Name); got != spec.CommandArguments {
			t.Errorf("command %q argument policy = %v, want %v", spec.Name, got, spec.CommandArguments)
		}
	}
}

func TestBuiltinEngineAvailability(t *testing.T) {
	tests := []struct {
		name                   string
		emuera1824, em, common bool
	}{
		{"MAP_CREATE", false, true, true},
		{"ABS", true, true, true},
	}
	for _, test := range tests {
		spec, ok := contracts.Builtin(test.name)
		if !ok || flowir.BuiltinAvailableForKind(spec, "emuera-1824", spec.Kind) != test.emuera1824 || flowir.BuiltinAvailableForKind(spec, "emuera-em", spec.Kind) != test.em || flowir.BuiltinAvailableForKind(spec, "common", spec.Kind) != test.common {
			t.Fatalf("%s availability = %+v", test.name, spec)
		}
	}
}
