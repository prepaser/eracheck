package check

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinHomogeneous(ref model.ExpressionReference) {
	if len(ref.Arguments) == 0 || !ref.Arguments[0].ValueKnown {
		return
	}
	stringValue := ref.Arguments[0].ValueString
	for i := 1; i < len(ref.Arguments); i++ {
		argument := ref.Arguments[i]
		if argument.ValueKnown && argument.ValueString != stringValue {
			a.methodIssue(ref, "ERA178", fmt.Sprintf(
				"argument %d for built-in method %q does not match the first argument type", i+1, ref.Target,
			))
		}
	}
}

func (a *Checker) checkBuiltinSortReferences(ref model.ExpressionReference, name string) {
	if name == "ARRAYMSORT" {
		a.checkArrayMSort(ref)
		return
	}
	a.checkArrayMSortEx(ref)
}

func (a *Checker) checkArrayMSort(ref model.ExpressionReference) {
	for i, argument := range ref.Arguments {
		argument, pseudo := a.builtinArrayArgument(ref.Owner, argument)
		if pseudo || a.namedSystemScalar(ref.Owner, argument.Actual.Name) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q must be an array variable", i+1, ref.Target))
		} else if argument.Declared {
			a.checkArrayMSortDeclaration(ref, argument.Declaration, i)
		} else if !methodVariable(argument) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q must be an array variable", i+1, ref.Target))
		}
	}
}

func (a *Checker) checkArrayMSortDeclaration(ref model.ExpressionReference, declaration model.ValueDeclaration, index int) {
	if declaration.Constant || index == 0 && len(declaration.Dimensions) > 1 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is not a mutable compatible array", index+1, ref.Target))
	}
}

func (a *Checker) checkArrayMSortEx(ref model.ExpressionReference) {
	if len(ref.Arguments) < 2 {
		return
	}
	skipNamedFirst := false
	if len(ref.Arguments) >= 4 {
		if fixedLength, known := methodInteger(ref, 3); known && fixedLength == 0 {
			skipNamedFirst = true
		}
	}
	a.checkArrayMSortExFirst(ref, ref.Arguments[0], skipNamedFirst)
	a.checkArrayMSortExSecond(ref, ref.Arguments[1])
}

func (a *Checker) checkArrayMSortExFirst(ref model.ExpressionReference, first model.Argument, skipNamed bool) {
	if first.FormattedDynamic {
		return
	}
	var pseudo bool
	first, pseudo = a.builtinArrayArgument(ref.Owner, first)
	if pseudo || a.namedSystemNumericScalar(ref.Owner, first.Actual.Name) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be an array variable or string name", ref.Target))
	} else if first.ValueKnown && !first.ValueString {
		if !methodVariable(first) || a.namedSystemScalar(ref.Owner, first.Actual.Name) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be an array variable or string name", ref.Target))
		} else if first.Declared && (first.Declaration.Constant || first.Declaration.String || first.Declaration.Character || semanticRank(first.Declaration.Dimensions) != 1) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be a mutable one-dimensional numeric array", ref.Target))
		}
	} else if first.ValueKnown {
		if skipNamed && first.ValueString {
			return
		}
		name, literal := literalNamedBuiltinVariable(first.Source)
		if literal && (a.namedSystemScalar(ref.Owner, name) || a.systemVariablePseudo(ref.Owner, name)) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q names an incompatible key array", ref.Target))
			return
		}
		target, known := a.literalNamedVariable(ref.Owner, first.Source)
		if !known && literal {
			target, known = a.availableSystemDeclaration(ref.Owner, name)
		}
		if !known && literal {
			target, known = a.literalNamedVariableDeclaration(ref.Owner, first.Source)
		}
		if known && (target.Constant || target.Character || semanticRank(target.Dimensions) != 1) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q names an incompatible key array", ref.Target))
		}
	}
}

func (a *Checker) checkArrayMSortExSecond(ref model.ExpressionReference, second model.Argument) {
	var pseudo bool
	second, pseudo = a.builtinArrayArgument(ref.Owner, second)
	if pseudo || !methodVariable(second) || a.namedSystemScalar(ref.Owner, second.Actual.Name) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q must be a string-array variable", ref.Target))
	} else if second.Declared {
		declaration := second.Declaration
		if declaration.Constant || !declaration.String || declaration.Character || len(declaration.Dimensions) > 1 {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q must be a mutable one-dimensional string array", ref.Target))
		}
	}
}

func (a *Checker) checkBuiltinGeneralArrayReference(ref model.ExpressionReference, name string) {
	if len(ref.Arguments) == 0 {
		return
	}
	first, pseudo := a.builtinArrayArgument(ref.Owner, ref.Arguments[0])
	if pseudo || !methodVariable(first) || a.namedSystemScalar(ref.Owner, first.Actual.Name) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be an array variable", ref.Target))
		return
	}
	if !a.compatibleGeneralArray(ref, first, name) {
		return
	}
	start, end := generalArrayRange(name)
	a.checkBuiltinArrayRange(ref, first.Declaration, start, end, false)
}

func (a *Checker) namedSystemScalar(owner, name string) bool {
	spec, known := a.availableSystemVariable(owner, name)
	return known && spec.Rank == 0
}

func (a *Checker) namedSystemCharacterScalar(owner, name string) bool {
	spec, known := a.availableSystemVariable(owner, name)
	return known && spec.Rank == 0 && spec.Storage == contracts.VariableCharacter
}

func (a *Checker) namedSystemNumericScalar(owner, name string) bool {
	spec, known := a.availableSystemVariable(owner, name)
	return known && spec.Rank == 0 && spec.Value == contracts.VariableInteger
}

func (a *Checker) availableSystemVariable(owner, name string) (contracts.SystemVariableSpec, bool) {
	name = a.names.Variable(name)
	spec, known := contracts.SystemVariable(name)
	if !known {
		return contracts.SystemVariableSpec{}, false
	}
	available, availableKnown := runtimeSystemVariableAvailable(name, a.config.Engine)
	if !availableKnown || !available {
		return contracts.SystemVariableSpec{}, false
	}
	_, status := a.lookupNamedVariable(owner, name)
	if status != namedVariableAbsent {
		return contracts.SystemVariableSpec{}, false
	}
	return spec, true
}

func (a *Checker) systemVariablePseudo(owner, name string) bool {
	name = a.names.Variable(name)
	if name != "RAND" {
		return false
	}
	_, known := a.availableSystemVariable(owner, name)
	return known
}

func (a *Checker) builtinArrayArgument(owner string, argument model.Argument) (model.Argument, bool) {
	if !methodVariable(argument) || argument.Declared {
		return argument, false
	}
	if a.systemVariablePseudo(owner, argument.Actual.Name) {
		return argument, true
	}
	spec, known := a.availableSystemVariable(owner, argument.Actual.Name)
	if !known || spec.Rank == 0 {
		return argument, false
	}
	declaration, declared := a.availableSystemDeclaration(owner, argument.Actual.Name)
	if !declared {
		return argument, false
	}
	argument.Declared = true
	argument.Declaration = declaration
	argument.ValueKnown = true
	argument.ValueString = declaration.String
	return argument, false
}

func (a *Checker) availableSystemDeclaration(owner, name string) (model.ValueDeclaration, bool) {
	_, known := a.availableSystemVariable(owner, name)
	if !known {
		return model.ValueDeclaration{}, false
	}
	declaration, _, declared := contracts.SystemVariableDeclaration(a.names.Variable(name))
	declaration.UnknownArray = declared && len(declaration.Dimensions) > 0
	return declaration, declared
}

func (a *Checker) compatibleGeneralArray(ref model.ExpressionReference, first model.Argument, name string) bool {
	if name == "SUMARRAY" && first.Declared && first.Declaration.Constant {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot reference a CONST array", ref.Target))
		return false
	}
	if first.Declared && incompatibleGeneralDeclaration(first, name) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is not a compatible array", ref.Target))
		return false
	}
	if generalArrayNeedsValue(name) && len(ref.Arguments) > 1 && first.ValueKnown && ref.Arguments[1].ValueKnown && first.ValueString != ref.Arguments[1].ValueString {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q does not match the array value type", ref.Target))
		return false
	}
	return true
}

func incompatibleGeneralDeclaration(argument model.Argument, name string) bool {
	numericOnly := !generalArrayNeedsValue(name)
	oneDimensional := name != "SUMARRAY"
	return numericOnly && argument.Declaration.String || oneDimensional && len(argument.Declaration.Dimensions) > 1
}

func generalArrayNeedsValue(name string) bool {
	return name == "MATCH" || name == "FINDELEMENT" || name == "FINDLASTELEMENT"
}

func generalArrayRange(name string) (int, int) {
	switch name {
	case "MATCH", "FINDELEMENT", "FINDLASTELEMENT", "STRJOIN":
		return 2, 3
	case "INRANGEARRAY":
		return 3, 4
	}
	return 1, 2
}

func (a *Checker) checkBuiltinCharacterArrayReference(ref model.ExpressionReference, name string) {
	if len(ref.Arguments) == 0 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be a character-data array", ref.Target))
		return
	}
	first, pseudo := a.builtinArrayArgument(ref.Owner, ref.Arguments[0])
	numericOnly := name != "CMATCH" && name != "FINDCHARA" && name != "FINDLASTCHARA"
	modernAny := name == "CMATCH" && strings.EqualFold(strings.TrimSpace(a.config.Engine), "emuera-em")
	legacyScalarSum := name == "SUMCARRAY" && strings.EqualFold(strings.TrimSpace(a.config.Engine), "emuera-1824")
	systemScalar := a.namedSystemScalar(ref.Owner, first.Actual.Name)
	systemCharacterScalar := a.namedSystemCharacterScalar(ref.Owner, first.Actual.Name)
	if pseudo || !methodVariable(first) || systemScalar && (!systemCharacterScalar || numericOnly && !legacyScalarSum) && !modernAny ||
		first.Declared && !modernAny && !first.Declaration.Character ||
		first.Declared && numericOnly && (first.Declaration.String || len(first.Declaration.Dimensions) == 0 && !legacyScalarSum || (name == "MAXCARRAY" || name == "MINCARRAY") && len(first.Declaration.Dimensions) > 1) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be a character-data array", ref.Target))
		return
	}
	if !numericOnly && len(ref.Arguments) > 1 {
		second := ref.Arguments[1]
		if first.ValueKnown && second.ValueKnown && first.ValueString != second.ValueString {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q does not match the first argument value type", ref.Target))
			return
		}
	}
	start, end := 1, 2
	switch name {
	case "CMATCH", "FINDCHARA", "FINDLASTCHARA":
		start, end = 2, 3
	case "INRANGECARRAY":
		start, end = 3, 4
	}
	for _, index := range []int{start, end} {
		if index >= len(ref.Arguments) || model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) == "" {
			continue
		}
		if value, known := methodInteger(ref, index); known {
			switch {
			case value < 0:
				a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q cannot be a negative character range bound", index+1, ref.Target))
				return
			case index == start && value >= math.MaxInt32 || index == end && value > math.MaxInt32:
				a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q cannot fit a character range", index+1, ref.Target))
				return
			}
		}
	}
}

func (a *Checker) checkBuiltinStateReferences(ref model.ExpressionReference, name string) {
	switch name {
	case "MOUSESKIP":
		a.methodIssue(ref, "ERA195", "MOUSESKIP is deprecated; use MESSKIP")
	case "DT_CELL_SET":
		if value, known := methodString(ref, 2); known && strings.EqualFold(value, "id") {
			a.methodIssue(ref, "ERA212", "DT_CELL_SET cannot modify the reserved id column")
		}
	case "DT_COLUMN_REMOVE":
		if value, known := methodString(ref, 1); known && strings.EqualFold(value, "id") {
			a.methodIssue(ref, "ERA212", "DT_COLUMN_REMOVE cannot remove the reserved id column")
		}
	case "XML_SET", "XML_ADDNODE", "XML_ADDATTRIBUTE", "XML_REMOVENODE", "XML_REMOVEATTRIBUTE", "XML_REPLACE":
		a.checkXMLReference(ref, name)
	case "REPLACE":
		a.checkReplaceReference(ref)
	default:
		a.checkEnumReference(ref, name)
	}
}

func (a *Checker) checkXMLReference(ref model.ExpressionReference, name string) {
	if name == "XML_REPLACE" && len(ref.Arguments) == 2 {
		return
	}
	if len(ref.Arguments) == 0 {
		return
	}
	argument := ref.Arguments[0]
	if argument.ValueKnown && argument.ValueString && !methodVariable(argument) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be a variable when it contains inline XML", ref.Target))
		return
	}
	if argument.ValueKnown && !argument.ValueString {
		return
	}
	if !methodVariable(argument) {
		return
	}
	declaration, known, usable := builtinReferenceDeclaration(argument, true, a.names.Variable)
	if !known || !usable {
		return
	}
	if declaration.Constant {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot reference a CONST string", ref.Target))
	}
}

func (a *Checker) checkReplaceReference(ref model.ExpressionReference) {
	if len(ref.Arguments) != 4 {
		return
	}
	mode, known := methodInteger(ref, 3)
	if !known || nativeReplaceMode(mode) != 1 {
		return
	}
	previous := a.validationPhase
	a.validationPhase = contracts.ValidationExecute
	defer func() { a.validationPhase = previous }()
	argument := ref.Arguments[2]
	if !methodVariable(argument) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q must be a mutable one-dimensional string array in mode 1", ref.Target))
		return
	}
	declaration, declared, usable := builtinReferenceDeclaration(argument, true, a.names.Variable)
	if !declared || !usable {
		return
	}
	if declaration.Constant || !declaration.String || declaration.Character || semanticRank(declaration.Dimensions) != 1 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q must be a mutable one-dimensional string array in mode 1", ref.Target))
	}
}

func (a *Checker) checkEnumReference(ref model.ExpressionReference, name string) {
	text := true
	if strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMMACRO") || strings.HasPrefix(name, "ENUMVAR") {
		if len(ref.Arguments) == 2 {
			a.checkBuiltinRefArgumentPolicy(ref, 1, &text, false, 1)
		}
	} else if name == "ENUMFILES" && len(ref.Arguments) == 4 {
		a.checkBuiltinRefArgumentPolicy(ref, 3, &text, false, 1)
	}
}
func (a *Checker) checkBuiltinRefArgument(ref model.ExpressionReference, index int, stringValue *bool, ranks ...int) {
	a.checkBuiltinRefArgumentPolicy(ref, index, stringValue, true, ranks...)
}

func (a *Checker) checkBuiltinRefArgumentPolicy(ref model.ExpressionReference, index int, stringValue *bool, allowConst bool, ranks ...int) {
	if index < 0 || index >= len(ref.Arguments) {
		return
	}
	argument := ref.Arguments[index]
	if !methodVariable(argument) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q must be a variable reference", index+1, ref.Target))
		return
	}
	if a.unknownConditionalVariable(argument.Actual.Name) {
		return
	}
	declaration, known, usable := builtinReferenceDeclaration(argument, stringValue != nil || len(ranks) != 0, a.names.Variable)
	if !known {
		return
	}
	if !usable && index == 0 && Key(ref.Target) == "STRJOIN" {
		spec, system := contracts.SystemVariable(a.names.Variable(argument.Actual.Name))
		usable = system && spec.Rank > 0 && systemCompiletimeConstant(spec)
	}
	if !usable {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q has an incompatible reference type", index+1, ref.Target))
		return
	}
	if !allowConst && declaration.Constant {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q cannot reference a CONST array", index+1, ref.Target))
		return
	}
	if stringValue != nil && declaration.String != *stringValue {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q has an incompatible reference type", index+1, ref.Target))
		return
	}
	if len(ranks) == 0 {
		return
	}
	rank := semanticRank(declaration.Dimensions)
	for _, allowed := range ranks {
		if allowed < 0 || rank == allowed {
			return
		}
	}
	a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q has an incompatible array rank", index+1, ref.Target))
}

func builtinReferenceDeclaration(argument model.Argument, typed bool, normalize func(string) string) (model.ValueDeclaration, bool, bool) {
	if argument.Declared {
		return argument.Declaration, true, true
	}
	declaration, storage, known := contracts.SystemVariableDeclaration(normalize(argument.Actual.Name))
	if !known {
		return model.ValueDeclaration{}, false, false
	}
	if typed && storage == contracts.VariableEngine {
		return model.ValueDeclaration{}, true, false
	}
	return declaration, true, true
}

func (a *Checker) checkBuiltinArrayRange(
	ref model.ExpressionReference,
	declaration model.ValueDeclaration,
	startIndex, endIndex int,
	endIsCount bool,
) {
	start, startKnown := methodRangeValue(ref, startIndex, 0, true)
	end, endKnown, endProvided := methodRangeEnd(ref, endIndex)
	if negativeRangeValue(start, startKnown) {
		message := fmt.Sprintf("argument %d for built-in method %q cannot be negative", startIndex+1, ref.Target)
		if name := Key(ref.Target); name == "MAXARRAY" || name == "MINARRAY" {
			size := -1
			if usableArrayRange(ref, declaration) {
				size = limit(declaration.Dimensions)
			}
			ready := arraySearchLiteralSelectorReady(ref, size) && (!endProvided || endKnown)
			a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardArrayStart, model.GuardOperands{Index: endIndex}, size, ready)
		} else {
			a.arraySearchRangeIssue(ref, declaration, message)
		}
		return
	}
	if endProvided && negativeRangeValue(end, endKnown) {
		a.arraySearchRangeIssue(ref, declaration, fmt.Sprintf("argument %d for built-in method %q cannot be negative", endIndex+1, ref.Target))
		return
	}
	if !usableArrayRange(ref, declaration) {
		return
	}
	if name := Key(ref.Target); name == "FINDELEMENT" || name == "FINDLASTELEMENT" {
		size := limit(declaration.Dimensions)
		if !startKnown {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside array range 0..%d", startIndex+1, ref.Target, size),
				model.ArgumentGuardArrayDynamicRange, model.GuardOperands{Index: startIndex}, size, false)
		}
		if endProvided && !endKnown {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is outside array range 0..%d", endIndex+1, ref.Target, size),
				model.ArgumentGuardArrayDynamicRange, model.GuardOperands{Index: endIndex}, size, false)
		}
	}
	a.checkKnownArrayRange(ref, arrayRangeCheck{
		limit: limit(declaration.Dimensions), startIndex: startIndex, endIndex: endIndex, endIsCount: endIsCount,
		start: start, startKnown: startKnown, end: end, endKnown: endKnown, endProvided: endProvided,
	})
}

func (a *Checker) arraySearchRangeIssue(ref model.ExpressionReference, declaration model.ValueDeclaration, message string) {
	name := Key(ref.Target)
	switch name {
	case "FINDELEMENT", "FINDLASTELEMENT", "MATCH", "INRANGEARRAY", "STRJOIN", "SUMARRAY", "MAXARRAY", "MINARRAY":
	default:
		a.methodIssue(ref, "ERA178", message)
		return
	}
	size := -1
	if usableArrayRange(ref, declaration) {
		size = limit(declaration.Dimensions)
	}
	ready := arraySearchLiteralSelectorReady(ref, size)
	startIndex, _ := generalArrayRange(name)
	for index := startIndex; ready && index < len(ref.Arguments); index++ {
		source := model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy())
		if source != "" {
			_, ready = methodInteger(ref, index)
		}
	}
	a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardArraySelector, model.GuardOperands{Count: startIndex}, size, ready)
}

func arraySearchLiteralSelectorReady(ref model.ExpressionReference, size int) bool {
	if len(ref.Arguments) == 0 {
		return false
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, ref.Arguments[0].Source)
	node, found := store.Expr(id)
	if !ok || !found {
		return false
	}
	if node.Kind == model.ExprName {
		return true
	}
	if node.Kind != model.ExprArray {
		return false
	}
	for axis, index := range store.ExprArgs(node) {
		bound := size
		if dimensions := ref.Arguments[0].Declaration.Dimensions; len(dimensions) == int(node.Count) {
			bound = dimensions[axis]
		}
		term, ok := store.Expr(index)
		if !ok || term.Kind != model.ExprInteger || term.Integer() < 0 || term.Integer() >= bound {
			return false
		}
	}
	return true
}

func limit(dimensions []int) int { return dimensions[len(dimensions)-1] }

func methodRangeValue(ref model.ExpressionReference, index, fallback int, fallbackKnown bool) (int, bool) {
	if index >= len(ref.Arguments) || model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) == "" {
		return fallback, fallbackKnown
	}
	return methodInteger(ref, index)
}

func methodRangeEnd(ref model.ExpressionReference, index int) (int, bool, bool) {
	if index >= len(ref.Arguments) || model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) == "" {
		return 0, false, false
	}
	value, known := methodInteger(ref, index)
	return value, known, true
}

func negativeRangeValue(value int, known bool) bool { return known && value < 0 }

func usableArrayRange(ref model.ExpressionReference, declaration model.ValueDeclaration) bool {
	return ref.Arguments[0].Declared && !declaration.Ref && !declaration.UnknownArray && len(declaration.Dimensions) > 0
}

type arrayRangeCheck struct {
	limit, startIndex, endIndex, start, end       int
	endIsCount, startKnown, endKnown, endProvided bool
}

func (a *Checker) checkKnownArrayRange(ref model.ExpressionReference, check arrayRangeCheck) {
	name := Key(ref.Target)
	readsStart := name == "MAXARRAY" || name == "MINARRAY"
	if check.startKnown && check.start > check.limit {
		message := fmt.Sprintf("argument %d for built-in method %q is outside array range 0..%d", check.startIndex+1, ref.Target, check.limit)
		if readsStart {
			ready := (len(ref.Arguments) == 0 || arraySearchLiteralSelectorReady(ref, check.limit)) && (!check.endProvided || check.endKnown)
			a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardArrayStart, model.GuardOperands{Index: check.endIndex}, check.limit, ready)
		} else {
			a.knownArrayRangeIssue(ref, message)
		}
		return
	}
	if !check.endProvided {
		check.end, check.endKnown = check.limit, true
	}
	if check.endKnown && check.endIsCount {
		if check.startKnown && check.start <= check.limit && check.end > check.limit-check.start {
			a.knownArrayRangeIssue(ref, fmt.Sprintf("arguments %d and %d for built-in method %q exceed array size %d", check.startIndex+1, check.endIndex+1, ref.Target, check.limit))
		}
	} else if check.endKnown && check.end > check.limit {
		a.knownArrayRangeIssue(ref, fmt.Sprintf("argument %d for built-in method %q is outside array range 0..%d", check.endIndex+1, ref.Target, check.limit))
		return
	}
	if readsStart && check.startKnown && check.start == check.limit {
		ready := check.endKnown && check.end >= 0 && check.end <= check.limit && (len(ref.Arguments) == 0 || arraySearchLiteralSelectorReady(ref, check.limit))
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q must be below array size %d", check.startIndex+1, ref.Target, check.limit), model.ArgumentGuardArrayExtrema, model.GuardOperands{Index: check.endIndex}, check.limit, ready)
	}
}

func (a *Checker) knownArrayRangeIssue(ref model.ExpressionReference, message string) {
	if len(ref.Arguments) == 0 {
		a.methodIssue(ref, "ERA178", message)
		return
	}
	a.arraySearchRangeIssue(ref, ref.Arguments[0].Declaration, message)
}

func (a *Checker) literalNamedVariable(owner, source string) (model.ValueDeclaration, bool) {
	value, literal := semanticStringLiteral(source)
	if !literal {
		return model.ValueDeclaration{}, false
	}
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, value)
	if !parsed {
		return model.ValueDeclaration{}, false
	}
	node, _ := store.Node(id)
	if node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return model.ValueDeclaration{}, false
	}
	actual := model.ActualOperand{Kind: model.ActualName, Name: model.TrimSyntaxSpace(store.Symbol(node.Symbol()), model.DefaultSyntaxPolicy()), Exact: true}
	if node.Kind == model.ExprArray {
		actual.Kind = model.ActualElement
		actual.Suffix, actual.Exact = semanticArraySuffix(&store, node, nil)
	}
	declaration, known := a.namedVariable(owner, actual.Name)
	if !known || namedActualRange(actual, declaration) != namedActualRangeValid {
		return model.ValueDeclaration{}, false
	}
	return declaration, true
}

func (a *Checker) literalNamedVariableDeclaration(owner, source string) (model.ValueDeclaration, bool) {
	actual, literal := literalNamedBuiltinActual(source)
	if !literal {
		return model.ValueDeclaration{}, false
	}
	declaration, known := a.namedVariable(owner, actual.Name)
	if !known {
		declaration, known = a.availableSystemDeclaration(owner, actual.Name)
	}
	return declaration, known
}

type namedActualRangeStatus uint8

const (
	namedActualRangeInvalid namedActualRangeStatus = iota
	namedActualRangeValid
	namedActualRangeUnknown
)

func namedActualRange(actual model.ActualOperand, declaration model.ValueDeclaration) namedActualRangeStatus {
	if actual.Kind != model.ActualElement {
		return namedActualRangeValid
	}
	if !actual.Exact || len(declaration.Dimensions) == 0 {
		return namedActualRangeUnknown
	}
	parts := strings.Split(strings.TrimPrefix(actual.Suffix, ":"), ":")
	offset := 0
	if declaration.Character {
		if len(parts) == len(declaration.Dimensions)+1 {
			offset = 1
		} else if len(parts) != len(declaration.Dimensions) {
			return namedActualRangeInvalid
		}
	}
	if len(parts) != len(declaration.Dimensions)+offset {
		return namedActualRangeInvalid
	}
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil {
			return namedActualRangeUnknown
		}
		if value < 0 {
			return namedActualRangeInvalid
		}
		if declaration.Character && i == 0 {
			continue
		}
		if declaration.UnknownArray {
			continue
		}
		if value >= declaration.Dimensions[i-offset] {
			return namedActualRangeInvalid
		}
	}
	if declaration.UnknownArray || declaration.Character {
		return namedActualRangeUnknown
	}
	return namedActualRangeValid
}

func namedCharacterRange(actual model.ActualOperand, declaration model.ValueDeclaration, noTarget model.TriState) namedActualRangeStatus {
	if actual.Kind != model.ActualElement {
		return namedActualRangeValid
	}
	if !actual.Exact || len(declaration.Dimensions) == 0 {
		return namedActualRangeUnknown
	}
	parts := strings.Split(strings.TrimPrefix(actual.Suffix, ":"), ":")
	rank := len(declaration.Dimensions)
	offset := 1
	if rank == 1 && len(parts) == 1 {
		switch noTarget {
		case model.TriEnabled:
			return namedActualRangeInvalid
		case model.TriUnknown:
			return namedActualRangeUnknown
		default:
			offset = 0
		}
	}
	if len(parts) != rank+offset {
		return namedActualRangeInvalid
	}
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil {
			return namedActualRangeUnknown
		}
		if value < 0 {
			return namedActualRangeInvalid
		}
		if offset == 1 && i == 0 {
			continue
		}
		if declaration.UnknownArray {
			continue
		}
		if value >= declaration.Dimensions[i-offset] {
			return namedActualRangeInvalid
		}
	}
	return namedActualRangeUnknown
}

func methodVariable(argument model.Argument) bool {
	return argument.Parsed && (argument.Actual.Kind == model.ActualName ||
		argument.Actual.Kind == model.ActualElement || argument.Actual.Kind == model.ActualWholeArray)
}
