package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinMethodReferences(ref model.ExpressionReference) {
	name := Key(ref.Target)
	a.checkBuiltinReferenceValueTypes(ref, name)
	a.checkCharacterTemplateMethod(ref, name)
	switch name {
	case "GETVAR", "GETVARS", "SETVAR", "VARSETEX":
		before := len(a.result.Candidates)
		a.checkBuiltinNamedVariable(ref, name)
		if name == "SETVAR" || name == "VARSETEX" {
			a.recordNamedMutationEffect(ref, before)
		}
	case "ALLSAMES", "GROUPMATCH", "NOSAMES":
		a.checkBuiltinHomogeneous(ref)
	case "ARRAYMSORT", "ARRAYMSORTEX":
		a.checkBuiltinSortReferences(ref, name)
	case "ERDNAME", "GETMETH", "GETMETHS":
		a.checkBuiltinCallableReference(ref, name)
	case "GETNUM", "STRJOIN", "REGEXPMATCH", "XML_GET", "XML_GET_BYNAME", "DT_COLUMN_NAMES",
		"DT_SELECT", "DT_TOXML", "MAP_GETKEYS", "DT_ROW_REMOVE", "GDRAWG", "GDRAWSPRITE":
		a.checkBuiltinOutputReferences(ref, name)
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "INRANGEARRAY", "MATCH", "FINDELEMENT", "FINDLASTELEMENT":
		a.checkBuiltinGeneralArrayReference(ref, name)
	case "SUMCARRAY", "MAXCARRAY", "MINCARRAY", "INRANGECARRAY", "CMATCH", "FINDCHARA", "FINDLASTCHARA":
		a.checkBuiltinCharacterArrayReference(ref, name)
	default:
		a.checkBuiltinStateReferences(ref, name)
	}
}

func (a *Checker) checkBuiltinReferenceValueTypes(ref model.ExpressionReference, name string) {
	spec, known := contracts.BuiltinView(name)
	if !known || spec.MethodSupport != contracts.BuiltinModeled {
		return
	}
	contract := spec.MethodContractForEngine(a.config.Engine)
	if contract != nil && len(contract.Strings) != 0 {
		return
	}
	var indices []int
	switch {
	case name == "GETNUM":
		indices = []int{1}
	case name == "ENUMFILES":
		indices = []int{0, 1, 2}
	case strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMMACRO") || strings.HasPrefix(name, "ENUMVAR"):
		indices = []int{0}
	default:
		return
	}
	for _, index := range indices {
		if index >= len(ref.Arguments) || model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) == "" || !ref.Arguments[index].ValueKnown {
			continue
		}
		wantString := !(name == "ENUMFILES" && index == 2)
		if ref.Arguments[index].ValueString == wantString {
			continue
		}
		a.methodIssueReason(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q has the wrong value type", index+1, ref.Target), model.DiagnosticMethodType)
	}
}

func (a *Checker) recordNamedMutationEffect(ref model.ExpressionReference, candidateStart int) {
	status := model.RuntimeEffectUnknown
	target := model.ActualOperand{}
	if len(ref.Arguments) != 0 {
		if actual, literal := literalNamedBuiltinActual(ref.Arguments[0].Source); literal {
			target = actual
			if actual.Exact {
				if declaration, known := a.namedVariable(ref.Owner, actual.Name); known &&
					a.namedActualRangeStatus(actual, declaration) == namedActualRangeValid {
					status = model.RuntimeEffectCertified
				}
			}
		}
	}
	if len(a.result.Candidates) != candidateStart {
		status = model.RuntimeEffectRejected
	}
	operation := model.RuntimeEffectNamedSetVar
	if Key(ref.Target) == "VARSETEX" {
		operation = model.RuntimeEffectNamedVarSetEx
	}
	effect := model.RuntimeEffect{Statement: ref.Statement, Site: ref.Site, Family: model.RuntimeEffectNamedVariable,
		Operation: operation, Status: status, Target: target}
	if len(ref.Arguments) >= 2 && ref.Arguments[1].ValueKnown {
		effect.ValueTypeKnown, effect.ValueString = true, ref.Arguments[1].ValueString
	}
	a.result.RuntimeEffects = append(a.result.RuntimeEffects, effect)
}

func (a *Checker) checkBuiltinNamedVariable(ref model.ExpressionReference, name string) {
	if len(ref.Arguments) == 0 {
		return
	}
	if ref.Arguments[0].FormattedDynamic {
		return
	}
	if actual, literal := literalNamedBuiltinActual(ref.Arguments[0].Source); literal && actual.Exact {
		if declaration, known := a.namedVariable(ref.Owner, actual.Name); known &&
			a.namedActualRangeStatus(actual, declaration) == namedActualRangeInvalid {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q names an array element outside its declaration", ref.Target))
			return
		}
	}
	target, known := a.literalNamedVariable(ref.Owner, ref.Arguments[0].Source)
	if !known {
		a.checkReadonlyNamedBuiltinMutation(ref, name)
		return
	}
	expectedString := name == "GETVARS"
	if name != "SETVAR" && name != "VARSETEX" {
		if target.String != expectedString {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q names a global variable of the wrong type", ref.Target))
		}
		return
	}
	if target.Constant {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot modify the named constant", ref.Target))
		return
	}
	if len(ref.Arguments) < 2 {
		return
	}
	argument := ref.Arguments[1]
	if argument.ValueKnown && argument.ValueString != target.String {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q does not match the named global variable type", ref.Target))
	} else if name == "VARSETEX" {
		a.checkNamedVarSetRange(ref, target)
	}
}

func (a *Checker) namedActualRangeStatus(actual model.ActualOperand, declaration model.ValueDeclaration) namedActualRangeStatus {
	if declaration.Character {
		return namedCharacterRange(actual, declaration, a.loader.Runtime.SystemNoTarget)
	}
	return namedActualRange(actual, declaration)
}

func (a *Checker) checkReadonlyNamedBuiltinMutation(ref model.ExpressionReference, method string) {
	if method != "SETVAR" && method != "VARSETEX" {
		return
	}
	name, literal := literalNamedBuiltinVariable(ref.Arguments[0].Source)
	if !literal {
		return
	}
	declaration, status := a.lookupNamedVariable(ref.Owner, name)
	if status == namedVariableKnown {
		variable := declaration
		if variable.Constant {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot modify the named constant", ref.Target))
		}
		return
	}
	if status != namedVariableAbsent {
		return
	}
	if contracts.ReadonlyBuiltinVariable(a.names.Variable(name)) {
		a.methodIssue(ref, "ERA216", fmt.Sprintf("built-in method %q cannot modify read-only built-in variable %q", ref.Target, name))
	}
}

type namedVariableStatus uint8

const (
	namedVariableAbsent namedVariableStatus = iota
	namedVariableKnown
	namedVariableUnknown
)

func (a *Checker) lookupNamedVariable(owner, name string) (model.ValueDeclaration, namedVariableStatus) {
	name, owner = scopedVariable(name, owner)
	name = a.names.Variable(name)
	owner = a.names.Function(owner)
	if a.host == nil {
		return model.ValueDeclaration{}, namedVariableAbsent
	}
	value := a.host.Variable(owner, name)
	switch value.Status {
	case LookupKnown:
		return value.Declaration, namedVariableKnown
	case LookupUnknown:
		return model.ValueDeclaration{}, namedVariableUnknown
	default:
		return model.ValueDeclaration{}, namedVariableAbsent
	}
}

func literalNamedBuiltinVariable(source string) (string, bool) {
	value, literal := semanticStringLiteral(source)
	if !literal {
		return "", false
	}
	actual, ok := literalNamedBuiltinActualValue(value)
	return actual.Name, ok && actual.Exact
}

func literalNamedBuiltinActual(source string) (model.ActualOperand, bool) {
	value, literal := semanticStringLiteral(source)
	if !literal {
		return model.ActualOperand{}, false
	}
	return literalNamedBuiltinActualValue(value)
}

func literalNamedBuiltinActualValue(value string) (model.ActualOperand, bool) {
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, value)
	if !parsed {
		return model.ActualOperand{}, false
	}
	node, _ := store.Node(id)
	if node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return model.ActualOperand{}, false
	}
	actual := model.ActualOperand{Kind: model.ActualName, Name: model.TrimSyntaxSpace(store.Symbol(node.Symbol()), model.DefaultSyntaxPolicy()), Exact: true}
	if node.Kind == model.ExprArray {
		actual.Kind = model.ActualElement
		actual.Suffix, actual.Exact = semanticArraySuffix(&store, node, nil)
	}
	return actual, actual.Name != ""
}

func (a *Checker) namedVariable(owner, name string) (model.ValueDeclaration, bool) {
	declaration, status := a.lookupNamedVariable(owner, name)
	return declaration, status == namedVariableKnown
}

func scopedVariable(name, owner string) (string, string) {
	if at := strings.LastIndexByte(name, '@'); at > 0 && at+1 < len(name) {
		return name[:at], name[at+1:]
	}
	return name, owner
}

func (a *Checker) checkNamedVarSetRange(ref model.ExpressionReference, target model.ValueDeclaration) {
	if len(ref.Arguments) < 4 || target.UnknownArray || len(target.Dimensions) == 0 {
		return
	}
	start, known := methodInteger(ref, 3)
	if !known {
		return
	}
	start = int(int32(start))
	end := target.Dimensions[len(target.Dimensions)-1]
	if len(ref.Arguments) == 5 {
		var endKnown bool
		end, endKnown = methodInteger(ref, 4)
		if !endKnown {
			return
		}
		end = int(int32(end))
	} else if len(target.Dimensions) == 3 {
		return
	}
	limit := target.Dimensions[len(target.Dimensions)-1]
	if start < end && (start < 0 || end > limit) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has a proven out-of-range named-array slice", ref.Target))
	}
}
