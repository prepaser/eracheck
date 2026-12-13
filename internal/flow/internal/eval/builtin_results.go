package eval

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"

	"github.com/prepaser/eracheck/internal/contracts"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func validBuiltinResultContractForEngine(c contracts.BuiltinResultContract, name string, count int, engine string) bool {
	switch c.Arity {
	case contracts.BuiltinResultContractArity:
		return validBuiltinMethodCallCountForEngine(name, count, engine)
	case contracts.BuiltinResultRangeArity:
		return count >= c.MinArgs && (c.MaxArgs < 0 || count <= c.MaxArgs)
	default:
		return false
	}
}

type builtinResultGroup struct {
	names string
	value flowvalue.Value
}

var boundedBuiltinResultGroups = []builtinResultGroup{
	{`ISNUMERIC EXISTCSV EXISTFILE EXISTSOUND ISACTIVE CURRENTREDRAW ISSKIP MESSKIP MOUSESKIP LINEISEMPTY
		MAP_CREATE MAP_EXIST MAP_FROMXML XML_DOCUMENT XML_EXIST XML_RELEASE DT_CREATE DT_EXIST DT_FROMXML
		DT_RELEASE CHKFONT SAVETEXT ARRAYMSORT ARRAYMSORTEX GCREATED GCREATE GCREATEFROMFILE GDISPOSE GCLEAR
		GFILLRECTANGLE GDRAWG GDRAWGWITHMASK GDRAWGWITHROTATE GDRAWLINE GDRAWSPRITE GDRAWTEXT GDASHSTYLE
		GSETBRUSH GSETCOLOR GSETFONT GSETPEN GSAVE GLOAD SPRITECREATED SPRITECREATE SPRITEDISPOSE SPRITEMOVE
		SPRITESETPOS SPRITEANIMECREATE SPRITEANIMEADDFRAME CBGSETBMAPG CBGSETBUTTONSPRITE CBGSETG CBGSETSPRITE`,
		flowvalue.Interval(0, 1)},
	{`CHKDATA CHKCHARADATA`, flowvalue.Interval(0, 4)},
	{`GETCOLOR GETBGCOLOR GETDEFCOLOR GETDEFBGCOLOR GETFOCUSCOLOR COLOR_FROMRGB`, flowvalue.Interval(0, 0xffffff)},
	{`COLOR_FROMNAME`, flowvalue.Interval(-1, 0xffffff)},
	{`GETSTYLE GGETFONTSTYLE`, flowvalue.Interval(0, 15)},
	{`GGETPEN GGETBRUSH`, flowvalue.Interval(0, 0xffffffff)},
	{`GGETCOLOR SPRITEGETCOLOR`, flowvalue.Interval(-1, 0xffffffff)},
	{`EXISTVAR`, flowvalue.Interval(0, 31)},
	{`MAP_SET MAP_HAS MAP_REMOVE MAP_CLEAR DT_CLEAR DT_NOCASE DT_COLUMN_ADD DT_COLUMN_REMOVE`, flowvalue.Interval(-1, 1)},
	{`MAP_SIZE DT_COLUMN_LENGTH DT_COLUMN_NAMES DT_ROW_LENGTH DT_ROW_REMOVE DT_SELECT XML_GET XML_GET_BYNAME
		XML_SET XML_SET_BYNAME XML_ADDNODE XML_ADDNODE_BYNAME XML_ADDATTRIBUTE XML_ADDATTRIBUTE_BYNAME
		XML_REMOVENODE XML_REMOVENODE_BYNAME XML_REMOVEATTRIBUTE XML_REMOVEATTRIBUTE_BYNAME XML_REPLACE
		XML_REPLACE_BYNAME FINDCHARA FINDLASTCHARA FINDELEMENT FINDLASTELEMENT GETCHARA GETSPCHARA ENUMFILES
		STRFIND STRFINDU GETNUM GETNUMB`,
		flowvalue.Interval(-1, flowir.IntMax())},
	{`FIND_CHARADATA ENUMFUNCBEGINSWITH ENUMFUNCENDSWITH ENUMFUNCWITH ENUMVARBEGINSWITH ENUMVARENDSWITH
		ENUMVARWITH ENUMMACROBEGINSWITH ENUMMACROENDSWITH ENUMMACROWITH MATCH CMATCH REGEXPMATCH STRCOUNT
		STRLENS STRLENSU HTML_STRINGLINES INRANGEARRAY INRANGECARRAY VARSIZE CLIENTWIDTH
		CLIENTHEIGHT GWIDTH GHEIGHT GGETFONTSIZE GGETTEXTSIZE GETMEMORYUSAGE`,
		flowvalue.Interval(0, flowir.IntMax())},
	{`DT_ROW_SET`, flowvalue.Interval(math.MinInt, flowir.IntMax())},
	{`SPRITEWIDTH SPRITEHEIGHT SPRITEPOSX SPRITEPOSY MOUSEX MOUSEY PRINTCLENGTH PRINTCPERLINE SPRITEDISPOSEALL`, flowvalue.Interval(math.MinInt32, math.MaxInt32)},
	{`GETTIME`, flowvalue.Interval(10101000000000, 99991231235959999)},
	{`GETMILLISECOND`, flowvalue.Interval(0, 315537897599999)},
	{`GETSECOND`, flowvalue.Interval(0, 315537897599)},
	{`SAVENOS`, flowvalue.Interval(20, 80)},
	{`DT_COLUMN_EXIST`, flowvalue.Interval(-1, flowir.IntMax())},
	{`DT_CELL_ISNULL`, flowvalue.Interval(-2, 1)},
	{`DT_CELL_SET`, flowvalue.Interval(-3, 1)},
}

type exactBuiltinResultDefinition struct {
	names    string
	value    flowvalue.Value
	min, max int
	contract bool
}

var exactBuiltinResultGroups = []exactBuiltinResultDefinition{
	{names: `BITMAP_CACHE_ENABLE HOTKEY_STATE_INIT`, value: flowvalue.Constant(0), min: 0, max: 1},
	{names: `FLOWINPUT`, value: flowvalue.Constant(0), min: 1, max: 4},
	{names: `FLOWINPUTS HOTKEY_STATE`, value: flowvalue.Constant(0), min: 1, max: 2},
	{names: `CBGCLEAR CBGCLEARBUTTON CBGREMOVEBMAP`, value: flowvalue.Constant(1), min: 0, max: 0},
	{names: `CBGREMOVERANGE`, value: flowvalue.Constant(1), min: 2, max: 2},
	{names: `OUTPUTLOG`, value: flowvalue.Constant(1), min: 0, max: 2},
	{names: `MAP_RELEASE DT_RELEASE SETVAR VARSETEX SETANIMETIMER SETTEXTBOX MOVETEXTBOX`, value: flowvalue.Constant(1), contract: true},
}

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

func exactMethodResultForEngine(name string, count int, engine string) (flowvalue.Value, bool) {
	if name == "SETVAR" || name == "VARSETEX" {
		return flowvalue.Unknown(), false
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || !validBuiltinResultContractForEngine(spec.ExactResult, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	return flowvalue.Interval(spec.ExactResult.ValueMin, spec.ExactResult.ValueMax), true
}

func exactMethodResultForState(name string, count int, state flowstate.Reader) (flowvalue.Value, bool) {
	if !BuiltinAvailableInState(name, state) {
		return flowvalue.Unknown(), false
	}
	return exactMethodResultForEngine(name, count, stateBuiltinEngine(state))
}

func boundedBuiltinResultForEngine(name string, count int, engine string) (flowvalue.Value, bool) {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || !validBuiltinResultContractForEngine(spec.BoundedResult, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	result := spec.BoundedResultForArity(count)
	if !validBuiltinResultContractForEngine(result, spec.Name, count, engine) {
		return flowvalue.Unknown(), false
	}
	return flowvalue.Interval(result.ValueMin, result.ValueMax), true
}

func boundedBuiltinResultForState(name string, count int, state flowstate.Reader) (flowvalue.Value, bool) {
	if !BuiltinAvailableInState(name, state) {
		return flowvalue.Unknown(), false
	}
	return boundedBuiltinResultForEngine(name, count, stateBuiltinEngine(state))
}

func stateBuiltinEngine(state flowstate.Reader) string {
	switch flowcertificate.KernelProofProfile(state) {
	case pkvalue.EngineEmueraEM:
		return "emuera-em"
	case pkvalue.EngineEmuera1824:
		return "emuera-1824"
	default:
		return "common"
	}
}

func BuiltinAvailableInState(name string, state flowstate.Reader) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return false
	}
	if state != nil {
		if disabled, present := state.LookupFact(flowstate.NewFactKey(flowvalue.AbstractDisabledPrefix + flowir.Key(name))); present && disabled.IsConstant() {
			return false
		}
	}
	return flowir.BuiltinSemanticsAvailableForKind(spec, stateBuiltinEngine(state), contracts.BuiltinMethod)
}

func abstractEvaluatorHandler(family contracts.BuiltinEvaluatorFamily) builtinAbstractEvaluator {
	switch family {
	case contracts.BuiltinEvaluatorSymbol:
		return evalAbstractSymbolBuiltin
	case contracts.BuiltinEvaluatorConversion:
		return evalAbstractConversionBuiltinHandler
	case contracts.BuiltinEvaluatorString:
		return evalAbstractStringBuiltinHandler
	case contracts.BuiltinEvaluatorNumeric:
		return evalAbstractNumericBuiltinHandler
	default:
		return nil
	}
}

func evalAbstractSymbolBuiltin(name string, args []flowvalue.Value, values flowstate.Reader, bounded flowvalue.Value, hasBound bool) flowvalue.Value {
	if result, handled := evalSymbolBuiltin(name, args, values); handled {
		return result
	}
	return evalAbstractNumericBuiltin(name, args, bounded, hasBound)
}

func evalAbstractConversionBuiltinHandler(name string, args []flowvalue.Value, values flowstate.Reader, _ flowvalue.Value, _ bool) flowvalue.Value {
	return evalAbstractConversionBuiltin(name, args, values)
}

func evalAbstractStringBuiltinHandler(name string, args []flowvalue.Value, values flowstate.Reader, _ flowvalue.Value, _ bool) flowvalue.Value {
	return evalAbstractStringBuiltin(name, args, values)
}

func evalAbstractNumericBuiltinHandler(name string, args []flowvalue.Value, _ flowstate.Reader, bounded flowvalue.Value, hasBound bool) flowvalue.Value {
	return evalAbstractNumericBuiltin(name, args, bounded, hasBound)
}
