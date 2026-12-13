package contracts

import (
	"maps"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type BuiltinKind uint8

const (
	BuiltinCommand BuiltinKind = 1 << iota
	BuiltinMethod
)

type BuiltinReturn uint8

const (
	BuiltinNumeric BuiltinReturn = iota
	BuiltinString
	BuiltinVoid
)

type BuiltinSupport uint8

const (
	BuiltinModeled BuiltinSupport = iota
	BuiltinConservative
	BuiltinConflict
)

type BuiltinUnsupportedReason uint8

const (
	BuiltinUnsupportedNone BuiltinUnsupportedReason = iota
	BuiltinNotRegistered
	BuiltinRegistrationDisabled
	BuiltinDocumentationConflict
)

type BuiltinEffect uint8

const (
	BuiltinPure BuiltinEffect = iota
	BuiltinEngineRead
	BuiltinEngineWrite
	BuiltinResourceWrite
)

type EffectMask uint16

const (
	EffectEngine EffectMask = 1 << iota
	EffectCharacter
	EffectMap
	EffectXML
	EffectDataTable
	EffectGraphics
	EffectSprite
)

const EffectResources = EffectMap | EffectXML | EffectDataTable | EffectGraphics | EffectSprite
const EffectAll = EffectEngine | EffectCharacter | EffectResources

type BuiltinSemantic uint8

const (
	BuiltinSemanticNumeric BuiltinSemantic = iota
	BuiltinSemanticString
	BuiltinSemanticSymbol
	BuiltinSemanticResource
	BuiltinSemanticGraphics
)

type BuiltinContractFamily uint8

const (
	BuiltinContractNone BuiltinContractFamily = iota
	BuiltinContractSimple
	BuiltinContractArray
	BuiltinContractCharacter
	BuiltinContractSave
	BuiltinContractFlow
	BuiltinContractNumeric
	BuiltinContractString
	BuiltinContractResource
	BuiltinContractGraphics
	BuiltinContractSymbol
	BuiltinContractStatement
	BuiltinContractDisplay
)

type BuiltinArgumentPolicy uint8

const (
	BuiltinArgumentsDefault BuiltinArgumentPolicy = iota
	BuiltinArgumentsRaw
	BuiltinArgumentsEagerPrefix
	BuiltinArgumentsDebugOnly
)

type BuiltinEvaluatorFamily uint8

const (
	BuiltinEvaluatorNone BuiltinEvaluatorFamily = iota
	BuiltinEvaluatorNumeric
	BuiltinEvaluatorString
	BuiltinEvaluatorConversion
	BuiltinEvaluatorSymbol
)

type BuiltinTransferFamily uint8

const (
	BuiltinTransferNone BuiltinTransferFamily = iota
	BuiltinTransferKillFirst
	BuiltinTransferKillWholeFirst
	BuiltinTransferResult
	BuiltinTransferResults
	BuiltinTransferBothResults
	BuiltinTransferResultOrKillFirst
	BuiltinTransferSkipDisp
	BuiltinTransferArrayCopy
	BuiltinTransferSplit
	BuiltinTransferHTMLTagSplit
	BuiltinTransferVarSet
	BuiltinTransferBits
	BuiltinTransferSwap
	BuiltinTransferBroad
	BuiltinTransferMethodResult
	BuiltinTransferMapGetKeys
)

type BuiltinResourceFamily uint8

const (
	BuiltinResourceNone BuiltinResourceFamily = iota
	BuiltinResourceMap
	BuiltinResourceXML
	BuiltinResourceDataTable
	BuiltinResourceGraphics
	BuiltinResourceSprite
)

type BuiltinResourceOperation uint8

const (
	BuiltinResourceOperationNone BuiltinResourceOperation = iota
	BuiltinResourceCreate
	BuiltinResourceExist
	BuiltinResourceRelease
	BuiltinResourceMapGet
	BuiltinResourceMapHas
	BuiltinResourceMapSet
	BuiltinResourceMapRemove
	BuiltinResourceMapSize
	BuiltinResourceMapClear
)

type BuiltinResultModel uint8

const (
	BuiltinResultEvaluator BuiltinResultModel = 1 << iota
	BuiltinResultBounded
	BuiltinResultExact
)

type BuiltinResultArity uint8

const (
	BuiltinResultNoArity BuiltinResultArity = iota
	BuiltinResultContractArity
	BuiltinResultRangeArity
)

type BuiltinResultContract struct {
	ValueMin, ValueMax int
	MinArgs, MaxArgs   int
	Arity              BuiltinResultArity
}

type MethodContract struct {
	Min, Max  int
	Strings   []bool
	TypeKnown []bool
	Variadic  bool
	Optional  map[int]bool
}

type BuiltinSpec struct {
	Name                     string
	Kind                     BuiltinKind
	Return                   BuiltinReturn
	Contract                 *MethodContract
	EmueraEMContract         *MethodContract
	Emuera1824Contract       *MethodContract
	ContractFamily           BuiltinContractFamily
	CommandContract          BuiltinContractFamily
	ArgumentPolicy           BuiltinArgumentPolicy
	CommandArguments         BuiltinArgumentPolicy
	Evaluator                BuiltinEvaluatorFamily
	Transfer                 BuiltinTransferFamily
	CountContracts           map[int]int
	EmueraEMCountContracts   map[int]int
	Emuera1824CountContracts map[int]int
	Foldable                 bool
	Support                  BuiltinSupport
	MethodSupport            BuiltinSupport
	CommandSupport           BuiltinSupport
	Effect                   BuiltinEffect
	Writes                   EffectMask
	Semantic                 BuiltinSemantic
	EagerArguments           int
	HasEagerPrefix           bool
	GraphicsIDs              []int
	GraphicsColors           []int
	EmueraEM                 bool
	Emuera1824               bool
	CommandEmueraEM          bool
	CommandEmuera1824        bool
	Reference                string
	Unsupported              BuiltinUnsupportedReason
	ResultModel              BuiltinResultModel
	ExactResult              BuiltinResultContract
	BoundedResult            BuiltinResultContract
	BoundedResultVariants    []BuiltinResultContract
	ResourceFamily           BuiltinResourceFamily
	ResourceOperation        BuiltinResourceOperation
}

func (spec BuiltinSpec) BoundedResultForArity(count int) BuiltinResultContract {
	for _, variant := range spec.BoundedResultVariants {
		if count >= variant.MinArgs && (variant.MaxArgs < 0 || count <= variant.MaxArgs) {
			return variant
		}
	}
	return spec.BoundedResult
}

func (spec BuiltinSpec) MethodContractForEngine(engine string) *MethodContract {
	if strings.EqualFold(strings.TrimSpace(engine), "EMUERA-EM") && spec.EmueraEMContract != nil {
		return spec.EmueraEMContract
	}
	if strings.EqualFold(strings.TrimSpace(engine), "EMUERA-1824") && spec.Emuera1824Contract != nil {
		return spec.Emuera1824Contract
	}
	return spec.Contract
}

func (spec BuiltinSpec) CountContractsForEngine(engine string) map[int]int {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "EMUERA-EM":
		if spec.EmueraEMCountContracts != nil {
			return spec.EmueraEMCountContracts
		}
	case "EMUERA-1824":
		if spec.Emuera1824CountContracts != nil {
			return spec.Emuera1824CountContracts
		}
	}
	return spec.CountContracts
}

// CountContractsForSemantics returns arities whose contract is stable across
// every runtime in a profile. Common-mode callers may still accept the union
// from CountContractsForEngine, but abstract evaluation must use this set.
func (spec BuiltinSpec) CountContractsForSemantics(engine string) map[int]int {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "EMUERA-EM":
		return spec.CountContractsForEngine("emuera-em")
	case "EMUERA-1824":
		return spec.CountContractsForEngine("emuera-1824")
	case "", "COMMON":
		em := spec.CountContractsForEngine("emuera-em")
		ee := spec.CountContractsForEngine("emuera-1824")
		if spec.EmueraEMCountContracts == nil && spec.Emuera1824CountContracts == nil {
			return spec.CountContracts
		}
		common := make(map[int]int)
		for count, value := range em {
			if eeValue, ok := ee[count]; ok && value == eeValue {
				common[count] = value
			}
		}
		return common
	default:
		return nil
	}
}

type runtimeCommandAvailability struct {
	emueraEM, emuera1824 bool
}

func InputCommandAvailable(name, engine string) bool {
	availability, ok := inputCommands[strings.ToUpper(name)]
	if !ok {
		return false
	}
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "", "COMMON":
		return availability.emueraEM || availability.emuera1824
	case "EMUERA-EM":
		return availability.emueraEM
	case "EMUERA-1824":
		return availability.emuera1824
	default:
		return false
	}
}

var builtinSpecIndex = func() map[string]int {
	index := make(map[string]int, len(builtinSpecs))
	for i := range builtinSpecs {
		index[builtinSpecs[i].Name] = i
	}
	return index
}()

func Builtin(name string) (BuiltinSpec, bool) {
	spec, ok := BuiltinView(name)
	if !ok {
		return BuiltinSpec{}, false
	}
	return portableBuiltinSpec(spec), true
}

// BuiltinView returns immutable registry data for internal analysis stages.
// Callers must not mutate nested contract data.
func BuiltinView(name string) (BuiltinSpec, bool) {
	i, ok := builtinSpecIndex[name]
	if !ok {
		return BuiltinSpec{}, false
	}
	return builtinSpecs[i], true
}

func BuiltinSpecs() []BuiltinSpec {
	result := append([]BuiltinSpec(nil), builtinSpecs...)
	for i := range result {
		result[i] = portableBuiltinSpec(result[i])
	}
	return result
}

func BuiltinSpecMap() map[string]BuiltinSpec {
	result := make(map[string]BuiltinSpec, len(builtinSpecs))
	for _, spec := range builtinSpecs {
		result[spec.Name] = portableBuiltinSpec(spec)
	}
	return result
}

func portableBuiltinSpec(spec BuiltinSpec) BuiltinSpec {
	spec.Reference = "Emuera built-in runtime contract"
	spec.Contract = cloneMethodContract(spec.Contract)
	spec.EmueraEMContract = cloneMethodContract(spec.EmueraEMContract)
	spec.Emuera1824Contract = cloneMethodContract(spec.Emuera1824Contract)
	spec.CountContracts = maps.Clone(spec.CountContracts)
	spec.EmueraEMCountContracts = maps.Clone(spec.EmueraEMCountContracts)
	spec.Emuera1824CountContracts = maps.Clone(spec.Emuera1824CountContracts)
	spec.GraphicsIDs = cloneInts(spec.GraphicsIDs)
	spec.GraphicsColors = cloneInts(spec.GraphicsColors)
	return spec
}

func cloneMethodContract(contract *MethodContract) *MethodContract {
	if contract == nil {
		return nil
	}
	clone := *contract
	clone.Strings = cloneBools(contract.Strings)
	clone.TypeKnown = cloneBools(contract.TypeKnown)
	clone.Optional = maps.Clone(contract.Optional)
	return &clone
}

func cloneBools(values []bool) []bool {
	if values == nil {
		return nil
	}
	return append([]bool(nil), values...)
}

func cloneInts(values []int) []int {
	if values == nil {
		return nil
	}
	return append([]int(nil), values...)
}

func DisabledReferenceCommand(name string) bool {
	spec, ok := BuiltinView(name)
	return ok && spec.Kind&BuiltinCommand != 0 && spec.CommandSupport != BuiltinModeled &&
		spec.Unsupported != BuiltinUnsupportedNone && !spec.CommandEmueraEM && !spec.CommandEmuera1824
}

func DisabledReferenceMethod(name string) bool {
	spec, ok := BuiltinView(name)
	return ok && spec.Kind&BuiltinMethod != 0 && spec.MethodSupport != BuiltinModeled &&
		spec.Unsupported != BuiltinUnsupportedNone && !spec.EmueraEM && !spec.Emuera1824
}

func BuiltinAvailable(spec BuiltinSpec, engine string) bool {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "", "COMMON":
		return spec.EmueraEM || spec.Emuera1824
	case "EMUERA-EM":
		return spec.EmueraEM
	case "EMUERA-1824":
		return spec.Emuera1824
	default:
		return false
	}
}

// BuiltinSemanticsAvailable reports whether a builtin has one stable contract
// across the selected runtime profile. Common mode is deliberately the
// intersection: recognition may use either runtime, but abstract facts must
// be valid for both.
func BuiltinSemanticsAvailable(spec BuiltinSpec, engine string) bool {
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "", "COMMON":
		return spec.EmueraEM && spec.Emuera1824
	case "EMUERA-EM":
		return spec.EmueraEM
	case "EMUERA-1824":
		return spec.Emuera1824
	default:
		return false
	}
}

func BuiltinMethodSemanticsAvailable(spec BuiltinSpec, engine string) bool {
	return spec.Kind&BuiltinMethod != 0 && BuiltinSemanticsAvailable(spec, engine)
}

func BuiltinCommandSemanticsAvailable(spec BuiltinSpec, engine string) bool {
	return BuiltinSemanticsAvailableForCommand(spec, engine)
}

func BuiltinSemanticsAvailableForCommand(spec BuiltinSpec, engine string) bool {
	em := spec.CommandEmueraEM || spec.Kind&BuiltinMethod != 0 && spec.EmueraEM
	old := spec.CommandEmuera1824 || spec.Kind&BuiltinMethod != 0 && spec.Emuera1824
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "", "COMMON":
		return em && old && spec.CommandEmueraEM == spec.CommandEmuera1824
	case "EMUERA-EM":
		return em
	case "EMUERA-1824":
		return old
	default:
		return false
	}
}

func BuiltinCommandAvailable(spec BuiltinSpec, engine string) bool {
	em := spec.CommandEmueraEM || spec.Kind&BuiltinMethod != 0 && spec.EmueraEM
	old := spec.CommandEmuera1824 || spec.Kind&BuiltinMethod != 0 && spec.Emuera1824
	switch strings.ToUpper(strings.TrimSpace(engine)) {
	case "", "COMMON":
		return em || old
	case "EMUERA-EM":
		return em
	case "EMUERA-1824":
		return old
	default:
		return false
	}
}

func CallableBuiltinAvailable(name, engine string) bool {
	if !CallableBuiltin(name) {
		return false
	}
	spec, ok := BuiltinView(strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())))
	return ok && spec.Kind&BuiltinCommand != 0 && BuiltinCommandAvailable(spec, engine)
}

func CallableBuiltinsForEngine(engine string) []string {
	result := make([]string, 0, len(callableBuiltins))
	for name := range callableBuiltins {
		if CallableBuiltinAvailable(name, engine) {
			result = append(result, name)
		}
	}
	sort.Strings(result)
	return result
}

var stringBuiltinVariables = func() map[string]struct{} {
	values := strings.Fields(`
		STR TSTR SAVESTR RESULTS GLOBALS SAVEDATA_TEXT
		NAME CALLNAME NICKNAME MASTERNAME CSTR
		ABLNAME EXPNAME TALENTNAME PALAMNAME TRAINNAME MARKNAME ITEMNAME BASENAME SOURCENAME EXNAME
		EQUIPNAME TEQUIPNAME FLAGNAME TFLAGNAME CFLAGNAME TCVARNAME CSTRNAME STAINNAME
		CDFLAGNAME1 CDFLAGNAME2 STRNAME TSTRNAME SAVESTRNAME GLOBALNAME GLOBALSNAME
		DAYNAME TIMENAME MONEYNAME
		GAMEBASE_AUTHER GAMEBASE_AUTHOR GAMEBASE_INFO GAMEBASE_YEAR GAMEBASE_TITLE
		GAMEBASE_URL GAMEBASE_VERSIONNAME GAMEBASE_ALLOWVERSION
		MONEYLABEL DRAWLINESTR EMUERA_VERSION LASTLOAD_TEXT __FILE__ __FUNCTION__`)
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}()

func BuiltinVariableString(name string) bool {
	_, ok := stringBuiltinVariables[strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))]
	return ok
}

var numericConfigValues = stringSet(`
	AUTOSAVE MONEYFIRST WINDOWX PRINTCPERLINE PRINTCLENGTH FONTSIZE LINEHEIGHT SAVEDATANOS
	MAXSHOPITEM COMABLEDEFAULT FORECOLOR BACKCOLOR FOCUSCOLOR LOGCOLOR PBANDDEF RELATIONDEF`)

var stringConfigValues = stringSet(`
	FONTNAME MONEYLABEL LOADLABEL DRAWLINESTRING TITLEMENUSTRING0 TITLEMENUSTRING1 TIMEUPLABEL
	BARCHAR1 BARCHAR2 TEXTDRAWINGMODE`)

func NumericConfigValue(name string) bool {
	_, ok := numericConfigValues[strings.ToUpper(name)]
	return ok
}
func StringConfigValue(name string) bool {
	_, ok := stringConfigValues[strings.ToUpper(name)]
	return ok
}

func stringSet(values string) map[string]struct{} {
	result := make(map[string]struct{})
	for _, value := range strings.Fields(values) {
		result[value] = struct{}{}
	}
	return result
}

func ExpressionPolicies() map[string]model.ExpressionPolicy {
	result := make(map[string]model.ExpressionPolicy, len(builtinSpecs))
	for _, spec := range builtinSpecs {
		execution := ExecutionFor(spec.Name)
		policy := model.ExpressionPolicy{DebugOnly: execution.DebugOnly}
		switch {
		case execution.Operation == OpRawLine:
			policy.Mode = model.ExpressionEvaluationNone
		case execution.Order == OrderFirst || execution.Operation == OpSortCharacter:
			policy.Mode = model.ExpressionEvaluationFirst
		case execution.Order == OrderFormat:
			policy.Mode = model.ExpressionEvaluationFormatted
		case spec.ArgumentPolicy == BuiltinArgumentsEagerPrefix:
			policy.Mode, policy.Eager = model.ExpressionEvaluationEagerPrefix, uint8(spec.EagerArguments)
		case spec.CommandArguments == BuiltinArgumentsRaw:
			policy.Mode = execution.RawArgumentMode()
		default:
			policy.Mode = model.ExpressionEvaluationTopLevel
		}
		result[spec.Name] = policy
	}
	return result
}

func (e Execution) RawArgumentMode() model.ExpressionEvaluation {
	switch e.Operation {
	case OpPrintValue, OpPrintSpecial, OpPrintImage, OpCondition, OpWhile, OpRepeat, OpLoop, OpAssert, OpSkipDisplay, OpNumeric:
		return model.ExpressionEvaluationTopLevel
	case OpPrintString, OpPrintForms:
		return model.ExpressionEvaluationWhole
	case OpReturnForm:
		return model.ExpressionEvaluationFormatted
	}
	return model.ExpressionEvaluationNone
}

func FormattedArguments(command string) bool {
	return ExecutionFor(command).Order == OrderFormat
}

var readonlyBuiltinVariables = func() map[string]struct{} {
	names := [...]string{
		"ITEMPRICE", "RAND", "CHARANUM", "ABLNAME", "EXPNAME", "TALENTNAME", "PALAMNAME", "TRAINNAME", "MARKNAME", "ITEMNAME", "BASENAME", "SOURCENAME", "EXNAME",
		"EQUIPNAME", "TEQUIPNAME", "FLAGNAME", "TFLAGNAME", "CFLAGNAME", "TCVARNAME", "CSTRNAME", "STAINNAME", "CDFLAGNAME1", "CDFLAGNAME2", "STRNAME", "TSTRNAME", "SAVESTRNAME", "GLOBALNAME", "GLOBALSNAME",
		"DAYNAME", "TIMENAME", "MONEYNAME", "GAMEBASE_AUTHER", "GAMEBASE_AUTHOR", "GAMEBASE_INFO", "GAMEBASE_YEAR", "GAMEBASE_TITLE", "GAMEBASE_URL", "GAMEBASE_VERSIONNAME", "GAMEBASE_GAMECODE", "GAMEBASE_VERSION",
		"GAMEBASE_ALLOWVERSION", "GAMEBASE_DEFAULTCHARA", "GAMEBASE_NOITEM", "__FILE__", "__FUNCTION__", "__LINE__", "__INT_MAX__", "__INT_MIN__", "MONEYLABEL", "DRAWLINESTR", "EMUERA_VERSION", "LASTLOAD_TEXT", "LASTLOAD_VERSION", "LASTLOAD_NO",
		"LINECOUNT", "ISTIMEOUT",
	}
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[name] = struct{}{}
	}
	return out
}()

func ReadonlyBuiltinVariable(name string) bool {
	_, ok := readonlyBuiltinVariables[name]
	return ok
}

func ReadonlyBuiltinVariables() []string {
	out := make([]string, 0, len(readonlyBuiltinVariables))
	for name := range readonlyBuiltinVariables {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var callableBuiltins = func() map[string]struct{} {
	names := [...]string{
		"INPUT", "INPUTS", "TINPUTS", "WAIT", "VARSET", "SETBIT", "CLEARBIT", "SWAP",
		"LOADGLOBAL", "SAVEGLOBAL", "RESETDATA", "RESTART", "BEGIN", "FORCE_BEGIN",
	}
	out := make(map[string]struct{}, len(names))
	for _, name := range names {
		out[name] = struct{}{}
	}
	return out
}()

func CallableBuiltin(name string) bool {
	_, ok := callableBuiltins[name]
	return ok
}

func CallableBuiltins() []string {
	out := make([]string, 0, len(callableBuiltins))
	for name := range callableBuiltins {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

var (
	mutationFirst = []int{0}
	mutationSplit = []int{2, 3}
	mutationHTML  = []int{1, 2}
	mutationBoth  = []int{0, 1}
)

func MutationTargetArguments(command string) []int {
	return cloneInts(mutationTargetArguments[command])
}

var languageTypedOperandCommands = map[string]bool{
	"CALL": true, "CALLF": true, "JUMP": true, "TRYCALL": true, "TRYCALLF": true,
	"TRYJUMP": true, "TRYCCALL": true, "TRYCJUMP": true,
	"CALLFORM": true, "CALLFORMF": true, "JUMPFORM": true, "TRYCALLFORM": true,
	"TRYCALLFORMF": true, "TRYJUMPFORM": true, "TRYCCALLFORM": true,
	"TRYCCALLFORMF": true, "TRYCJUMPFORM": true, "FOR": true, "METHOD": true,
	"DELALLCHARA": true, "ADDVOIDCHARA": true, "ADDDEFCHARA": true, "ADDCOPYCHARA": true,
	"ADDCHARA": true, "ADDSPCHARA": true, "DELCHARA": true,
	"COPYCHARA": true, "SWAPCHARA": true, "PICKUPCHARA": true,
	"MATCH": true, "CMATCH": true, "FINDELEMENT": true, "FINDLASTELEMENT": true,
	"SORTCHARA": true,
}

func NeedsTypedOperands(command string) bool {
	if languageTypedOperandCommands[command] {
		return true
	}
	spec, ok := Builtin(command)
	return ok && (spec.Kind&BuiltinMethod != 0 && spec.Kind&BuiltinCommand == 0 || spec.Writes&EffectCharacter != 0 || len(MutationTargetArguments(command)) > 0 ||
		spec.Kind&BuiltinMethod != 0 && spec.HasEagerPrefix ||
		spec.ResourceFamily != BuiltinResourceNone || spec.Transfer != BuiltinTransferNone ||
		spec.ExactResult.Arity != BuiltinResultNoArity)
}

func TypedOperandCommands() map[string]bool {
	commands := make(map[string]bool)
	for _, spec := range builtinSpecs {
		if NeedsTypedOperands(spec.Name) {
			commands[spec.Name] = true
		}
	}
	return commands
}

func FlowTypedOperandCommands() map[string]bool {
	commands := maps.Clone(languageTypedOperandCommands)
	for _, spec := range builtinSpecs {
		if NeedsTypedOperands(spec.Name) {
			commands[spec.Name] = true
		}
	}
	return commands
}

func ReadonlyCommandTargetArguments(command string) []int {
	if len(command) >= len("PRINTDATA") && command[:len("PRINTDATA")] == "PRINTDATA" {
		return cloneInts(mutationFirst)
	}
	switch command {
	case "FOR", "POWER", "TIMES", "STRDATA", "PRINTCPERLINE", "SAVENOS",
		"ARRAYSORT", "ARRAYREMOVE", "ARRAYSHIFT", "VARSET", "CVARSET",
		"SETBIT", "CLEARBIT", "INVERTBIT":
		return cloneInts(mutationFirst)
	case "SPLIT":
		return cloneInts(mutationSplit)
	case "HTML_TAGSPLIT":
		return cloneInts(mutationHTML)
	case "SWAP":
		return cloneInts(mutationBoth)
	default:
		return nil
	}
}
