package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowproof "github.com/prepaser/eracheck/internal/flow/internal/proof"

	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func functionsFromSemantic(result model.SemanticResult) map[string]flowir.Function {
	return functionsFromSemanticWithPolicy(result, pkpolicy.NamePolicy{})
}

func functionsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) map[string]flowir.Function {
	labels := make(map[model.StatementID]map[string]flowir.Location)
	for _, label := range result.Labels {
		if label.Duplicate {
			continue
		}
		if labels[label.Body] == nil {
			labels[label.Body] = map[string]flowir.Location{}
		}
		if name, ok := policy.Normalize(pkpolicy.NameLabels, label.Name); ok {
			labels[label.Body][name] = flowir.Location{
				File: label.At.File, Line: label.At.Line, Column: label.At.Column,
			}
		}
	}
	functions := make(map[string]flowir.Function, len(result.Functions))
	for _, symbol := range result.Functions {
		value := flowir.Function{
			Name:   symbol.Name,
			At:     flowir.Location{File: symbol.At.File, Line: symbol.At.Line, Column: symbol.At.Column},
			Labels: labels[symbol.Range.Start], Expression: symbol.Expression,
			StringReturn: symbol.StringReturn, HasReturnF: symbol.HasReturnF,
			Definite: symbol.Definite, Ambiguous: symbol.Ambiguous, Duplicate: symbol.Duplicate,
		}
		if value.Labels == nil {
			value.Labels = map[string]flowir.Location{}
		}
		flowproof.ApplyFunctionHeader(&value, symbol.Header, policy)
		value.ParamCount = len(value.ParamNames)
		value.ParamRefs = make([]bool, value.ParamCount)
		value.ParamDims = make([][]int, value.ParamCount)
		value.ParamPrivate = make([]bool, value.ParamCount)
		value.ParamConst = make([]bool, value.ParamCount)
		for i, parameter := range symbol.Header.Parameters {
			value.ParamDims[i] = flowir.CloneInts(parameter.Dimensions)
			value.ParamStrings[i], value.ParamTypeKnown[i] = parameter.String, parameter.TypeKnown
			value.ParamRefs[i], value.ParamOptional[i] = parameter.Ref, parameter.Optional
			value.ParamPrivate[i] = parameter.Private
			value.ParamConst[i] = parameter.Constant
		}
		if name, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, symbol.Name); ok {
			functions[name] = value
		}
	}
	return functions
}

func declarationValidityFromSemantic(result model.SemanticResult) map[model.StatementID]bool {
	validity := make(map[model.StatementID]bool, len(result.Declarations))
	for _, declaration := range result.Declarations {
		validity[declaration.Statement] = declaration.Valid
	}
	return validity
}

func declarationBindingsFromSemantic(result model.SemanticResult) map[model.StatementID]model.VariableSymbol {
	bindings := make(map[model.StatementID]model.VariableSymbol, len(result.Declarations))
	for _, declaration := range result.Declarations {
		if declaration.Variable < 0 || int(declaration.Variable) >= len(result.Variables) {
			continue
		}
		bindings[declaration.Statement] = result.Variables[declaration.Variable]
	}
	return bindings
}

func globalsFromSemantic(result model.SemanticResult) map[string]flowir.GlobalDecl {
	return globalsFromSemanticWithPolicy(result, pkpolicy.NamePolicy{})
}

func functionLocalDeclarationsFromSemantic(result model.SemanticResult, policy pkpolicy.NamePolicy) map[string]map[string]flowir.LocalDecl {
	selected := make(map[string]string, len(result.Functions))
	for _, function := range result.Functions {
		if !function.Definite || function.Ambiguous {
			continue
		}
		owner, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, function.Name)
		if ok {
			selected[owner] = model.NormalizeLazyPath("", function.At.File)
		}
	}
	out := map[string]map[string]flowir.LocalDecl{}
	for _, variable := range result.Variables {
		if variable.Scope != model.VariableLocal && variable.Scope != model.VariableParameter || variable.Function == "" {
			continue
		}
		owner, ownerOK := policy.NormalizeDefinition(pkpolicy.NameFunctions, variable.Function)
		name, nameOK := policy.Normalize(pkpolicy.NameVariables, variable.Name)
		if !ownerOK || !nameOK {
			continue
		}
		if selectedPath, known := selected[owner]; !known || selectedPath != "" && model.NormalizeLazyPath("", variable.At.File) != selectedPath {
			continue
		}
		decl := flowir.LocalDecl{
			Dims: flowir.CloneInts(variable.Dimensions), String: variable.String, TypeKnown: variable.TypeKnown,
			Character: variable.Character, Ref: variable.Ref, Constant: variable.Constant,
			UnknownArray: variable.UnknownArray,
		}
		if out[owner] == nil {
			out[owner] = map[string]flowir.LocalDecl{}
		}
		if old, exists := out[owner][name]; exists {
			if !old.TypeKnown || !decl.TypeKnown || old.String != decl.String || old.Character != decl.Character {
				old.TypeKnown = false
				old.String = false
				old.Character = false
				out[owner][name] = old
			}
			continue
		}
		out[owner][name] = decl
	}
	return out
}

func globalsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) map[string]flowir.GlobalDecl {
	globals := make(map[string]flowir.GlobalDecl, len(result.Globals))
	for _, symbol := range result.Globals {
		evidence := make([]flowir.GlobalDeclEvidence, len(symbol.Evidence))
		for i, item := range symbol.Evidence {
			evidence[i] = flowir.GlobalDeclEvidence{
				At:     flowir.Location{File: item.At.File, Line: item.At.Line, Column: item.At.Column},
				Source: item.Source,
			}
		}
		name, ok := policy.Normalize(pkpolicy.NameVariables, symbol.Name)
		if !ok {
			continue
		}
		globals[name] = flowir.GlobalDecl{
			Decl: flowir.LocalDecl{
				Dims: flowir.CloneInts(symbol.Dimensions), String: symbol.String, Character: symbol.Character,
				Constant: symbol.Constant, UnknownArray: symbol.UnknownArray,
			},
			Count: symbol.Count, Known: symbol.Known, SaveVar: symbol.SaveData,
			ConstValue: symbol.ConstValue, ConstKnown: symbol.ConstKnown, Evidence: evidence,
		}
	}
	return globals
}

func expressionsFromSemantic(result model.SemanticResult) []flowcall.ExprRef {
	return expressionsFromSemanticWithPolicy(result, pkpolicy.NamePolicy{})
}

func expressionsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) []flowcall.ExprRef {
	return expressionRefsWithPolicy(result, policy, false)
}

func expressionRefsWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy, cycles bool) []flowcall.ExprRef {
	var refs []flowcall.ExprRef
	if !cycles {
		refs = make([]flowcall.ExprRef, 0, len(result.Expressions))
	}
	for _, reference := range result.Expressions {
		if cycles && !reference.CycleFlow || !cycles && !reference.Flow {
			continue
		}
		owner, ownerOK := policy.NormalizeDefinition(pkpolicy.NameFunctions, reference.Owner)
		target := flowir.FunctionReferenceName(policy, reference.Target)
		if !ownerOK || target == "" {
			continue
		}
		value := flowcall.ExprRef{
			Target: target, Fn: owner, Certain: reference.FlowCertain,
			Statement: reference.Statement, Site: reference.Site,
			Source: true, BuiltinFallback: reference.BuiltinFallback,
			At: flowir.Location{File: reference.At.File, Line: reference.At.Line, Column: reference.At.Column},
		}
		if cycles {
			refs = append(refs, value)
			continue
		}
		count := len(reference.Arguments)
		value.Args = make([]string, count)
		value.Actuals = make([]flowir.ActualIR, count)
		value.ArgStrings = make([]bool, count)
		value.ArgKnown = make([]bool, count)
		value.ArgValues = make([]int, count)
		value.ArgValueKnown = make([]bool, count)
		value.ArgDecls = make([]flowir.LocalDecl, count)
		value.ArgLocal = make([]bool, count)
		for i, argument := range reference.Arguments {
			value.Args[i] = argument.Source
			value.ArgStrings[i], value.ArgKnown[i] = argument.ValueString, argument.ValueKnown
			value.ArgValues[i], value.ArgValueKnown[i] = argument.Integer, argument.IntegerKnown
			value.ArgDecls[i] = flowir.LocalDecl{
				Dims: flowir.CloneInts(argument.Declaration.Dimensions), String: argument.Declaration.String,
				Character: argument.Declaration.Character,
				Ref:       argument.Declaration.Ref, Constant: argument.Declaration.Constant,
				UnknownArray: argument.Declaration.UnknownArray,
			}
			value.ArgLocal[i] = argument.Local
			actual, policyOK := normalizeActual(policy, argument.Actual)
			actual.Parsed = actual.Parsed && argument.Parsed && policyOK
			actual.ArrayRank = len(argument.Declaration.Dimensions)
			value.Actuals[i] = actual
		}
		refs = append(refs, value)
	}
	return refs
}

func callsFromSemantic(result model.SemanticResult) []flowcall.Call {
	return callsFromSemanticWithPolicy(result, pkpolicy.NamePolicy{})
}

// Local analysis only needs to exclude calls already checked by the semantic pass.
func checkedCallIdentities(result model.SemanticResult, policy pkpolicy.NamePolicy) map[string]struct{} {
	checked := make(map[string]struct{}, len(result.Calls))
	var args []string
	for _, reference := range result.Calls {
		call, valid := sourceCall(reference, policy)
		if !valid {
			continue
		}
		args = args[:0]
		for _, argument := range reference.Arguments {
			args = append(args, argument.Source)
		}
		call.Args = args
		checked[sourceCallIdentity(call)] = struct{}{}
	}
	return checked
}

func sourceCall(reference model.CallReference, policy pkpolicy.NamePolicy) (flowcall.Call, bool) {
	target := flowir.FunctionReferenceName(policy, reference.Target)
	owner, ownerOK := policy.NormalizeDefinition(pkpolicy.NameFunctions, reference.Owner)
	if target == "" || !ownerOK {
		return flowcall.Call{}, false
	}
	value := flowcall.Call{
		Target: target, Fn: owner, Op: reference.Op, Optional: reference.Optional,
		TargetDefined: reference.TargetDefined, TargetDefinite: reference.TargetDefinite,
		TargetAmbiguous: reference.TargetAmbiguous,
		Source:          true,
		At:              flowir.Location{File: reference.At.File, Line: reference.At.Line, Column: reference.At.Column},
	}

	return value, true
}

func callsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) []flowcall.Call {
	calls := make([]flowcall.Call, 0, len(result.Calls))
	for _, reference := range result.Calls {
		value, valid := sourceCall(reference, policy)
		if !valid {
			continue
		}
		count := len(reference.Arguments)
		value.Args = make([]string, count)
		value.Actuals = make([]flowir.ActualIR, count)
		value.ArgStrings = make([]bool, count)
		value.ArgKnown = make([]bool, count)
		value.ArgDecls = make([]flowir.LocalDecl, count)
		value.ArgLocal = make([]bool, count)
		for i, argument := range reference.Arguments {
			value.Args[i] = argument.Source
			value.ArgStrings[i], value.ArgKnown[i] = argument.ValueString, argument.ValueKnown
			value.ArgDecls[i] = flowir.LocalDecl{
				Dims: flowir.CloneInts(argument.Declaration.Dimensions), String: argument.Declaration.String,
				Character: argument.Declaration.Character,
				Ref:       argument.Declaration.Ref, Constant: argument.Declaration.Constant,
				UnknownArray: argument.Declaration.UnknownArray,
			}
			value.ArgLocal[i] = argument.Local
			actual, policyOK := normalizeActual(policy, argument.Actual)
			actual.Parsed = actual.Parsed && argument.Parsed && policyOK
			actual.ArrayRank = len(argument.Declaration.Dimensions)
			value.Actuals[i] = actual
		}
		calls = append(calls, value)
	}
	return calls
}

func mergeSourceCalls(static, form []flowcall.Call) []flowcall.Call {
	out := make([]flowcall.Call, 0, len(static)+len(form))
	seen := make(map[string]int, len(static)+len(form))
	appendUnique := func(values []flowcall.Call) {
		for _, current := range values {
			identity := sourceCallIdentity(current)
			if index, ok := seen[identity]; ok {
				mergeCallMetadata(&out[index], current)
				continue
			}
			seen[identity] = len(out)
			out = append(out, current)
		}
	}
	appendUnique(static)
	appendUnique(form)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].At.File != out[j].At.File {
			return out[i].At.File < out[j].At.File
		}
		if out[i].At.Line != out[j].At.Line {
			return out[i].At.Line < out[j].At.Line
		}
		return out[i].At.Column < out[j].At.Column
	})
	return out
}

func mergeCallMetadata(dst *flowcall.Call, src flowcall.Call) bool {
	if dst == nil {
		return false
	}
	changed := false
	if dst.FormSeed == nil && src.FormSeed != nil {
		dst.FormSeed = src.FormSeed
		changed = true
	}
	if !dst.Source && src.Source {
		dst.Source = true
		changed = true
	}
	if !dst.TargetDefined && src.TargetDefined {
		dst.TargetDefined = true
		changed = true
	}
	if !dst.TargetDefinite && src.TargetDefinite {
		dst.TargetDefinite = true
		changed = true
	}
	if !dst.TargetAmbiguous && src.TargetAmbiguous {
		dst.TargetAmbiguous = true
		changed = true
	}
	if len(dst.Args) == 0 && len(src.Args) != 0 {
		dst.Args = append([]string(nil), src.Args...)
		changed = true
	}
	if len(dst.Actuals) == 0 && len(src.Actuals) != 0 {
		dst.Actuals = append([]flowir.ActualIR(nil), src.Actuals...)
		changed = true
	}
	return changed
}

func sourceCallIdentity(value flowcall.Call) string {
	return value.At.File + "\x00" + strconv.Itoa(value.At.Line) + "\x00" + strconv.Itoa(value.At.Column) +
		"\x00" + value.Fn + "\x00" + sourceCallOperation(value.Op) + "\x00" + value.Target + "\x00" +
		strings.Join(value.Args, "\x00") + "\x00" + strconv.FormatBool(value.Optional)
}

func sourceCallOperation(operation string) string {
	switch operation {
	case "CALLFORM":
		return "CALL"
	case "CALLFORMF":
		return "CALLF"
	case "JUMPFORM":
		return "JUMP"
	case "TRYCALLFORM", "TRYCCALLFORM":
		return "TRYCALL"
	case "TRYCALLFORMF", "TRYCCALLFORMF":
		return "TRYCALLF"
	case "TRYJUMPFORM", "TRYCJUMPFORM":
		return "TRYJUMP"
	default:
		return operation
	}
}

func formsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) []flowcall.FormRef {
	forms := make([]flowcall.FormRef, len(result.Forms))
	for i, ref := range result.Forms {
		owner, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, ref.Owner)
		if !ok {
			continue
		}
		forms[i] = flowcall.FormRef{Prefix: ref.Prefix, Fn: owner, At: flowir.Location{File: ref.At.File, Line: ref.At.Line, Column: ref.At.Column}}
	}
	return forms
}

func eventCallsFromSemanticWithPolicy(result model.SemanticResult, policy pkpolicy.NamePolicy) []flowcall.CallEventRef {
	refs := make([]flowcall.CallEventRef, len(result.EventCalls))
	for i, ref := range result.EventCalls {
		name, ok := policy.NormalizeDefinition(pkpolicy.NameFunctions, ref.Owner)
		if ok {
			refs[i] = flowcall.CallEventRef{Fn: name, At: flowir.Location{File: ref.At.File, Line: ref.At.Line, Column: ref.At.Column}}
		}
	}
	return refs
}

func normalizeActual(policy pkpolicy.NamePolicy, actual model.ActualOperand) (flowir.ActualIR, bool) {
	if actual.Kind == model.ActualInvalid || actual.Kind == model.ActualUnknown {
		return flowir.ActualIR{Value: actual, Parsed: false}, true
	}
	name, ok := policy.Normalize(pkpolicy.NameVariables, actual.Name)
	if !ok {
		return flowir.ActualIR{}, false
	}
	actual.Name = name
	return flowir.ActualIR{Value: actual, Parsed: true}, true
}
