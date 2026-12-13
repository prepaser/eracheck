package analysis

import (
	"fmt"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

type Issue = model.DiagnosticCandidate

type FormReference = model.FormReference
type JumpReference = model.JumpReference

func CheckFormReferences[T any](
	references []FormReference,
	functions map[string]T,
	builtins map[string]bool,
	closedWorld bool,
) []Issue {
	return checkFormReferences(references, functions, builtins, closedWorld, Key, nil)
}

func CheckFormReferencesWithLabels[T any](
	references []FormReference,
	functions map[string]T,
	builtins map[string]bool,
	labels map[string]map[string]bool,
	closedWorld bool,
) []Issue {
	labelNames := make(map[string][]string, len(labels))
	for owner, entries := range labels {
		for name := range entries {
			labelNames[owner] = append(labelNames[owner], name)
		}
		sort.Strings(labelNames[owner])
	}
	return checkFormReferences(references, functions, builtins, closedWorld, Key, func(_ int, reference FormReference) bool {
		names := labelNames[Key(reference.Owner)]
		prefix := Key(reference.Prefix)
		at := sort.SearchStrings(names, prefix)
		return at < len(names) && strings.HasPrefix(names[at], prefix)
	})
}

func checkFormReferences[T any](
	references []FormReference,
	functions map[string]T,
	builtins map[string]bool,
	closedWorld bool,
	normalize func(string) string,
	labelInBody func(int, FormReference) bool,
) []Issue {
	if !closedWorld {
		return nil
	}
	functionNames := make([]string, 0, len(functions)+len(builtins))
	for name := range functions {
		functionNames = append(functionNames, name)
	}
	for name := range builtins {
		functionNames = append(functionNames, name)
	}
	sort.Strings(functionNames)
	var issues []Issue
	for index, reference := range references {
		prefix := normalize(reference.Prefix)
		if reference.Operation == model.FormOperationGoto {
			if labelInBody != nil && labelInBody(index, reference) {
				continue
			}
			issues = append(issues, Issue{At: reference.At, Code: "ERA204", Message: fmt.Sprintf("no local label matches dynamic Form-jump prefix %q", reference.Prefix)})
			continue
		}
		if at := sort.SearchStrings(functionNames, prefix); at < len(functionNames) && strings.HasPrefix(functionNames[at], prefix) {
			continue
		}
		issues = append(issues, Issue{At: reference.At, Code: "ERA204", Message: fmt.Sprintf("no function matches dynamic Form-call prefix %q", reference.Prefix)})
	}
	return issues
}

func CheckJumps(references []JumpReference) []Issue {
	var issues []Issue
	for _, reference := range references {
		if reference.Known || reference.Ambiguous {
			continue
		}
		issue := Issue{At: reference.At, Code: "ERA101"}
		issue.Message = fmt.Sprintf("undefined label %q in %s", reference.Target, reference.Function)
		if reference.Optional {
			issue.Code = "ERA206"
			issue.Message = fmt.Sprintf("optional label %q is not defined in %s", reference.Target, reference.Function)
		}
		issues = append(issues, issue)
	}
	return issues
}

func Key(value string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
}

func (a *projectAnalyzer) reference(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	if statement.Command == "FUNC" {
		a.tryListReference(source, record, at)
	}
	if isStaticCall(statement.Command) {
		a.staticCallReference(source.IR, record, statement, at)
	}
	if isFormCall(statement.Command) {
		a.formCallReference(source.IR, record, statement.Command, at)
	}
	if isStaticJump(statement.Command) {
		if statement.Target == "" {
			return
		}
		a.result.Jumps = append(a.result.Jumps, model.JumpReference{
			At: at, Function: a.function, Target: statement.Target,
			Optional: strings.HasPrefix(statement.Command, "TRY"),
		})
		a.jumpBodies = append(a.jumpBodies, a.currentBody())
	}
	if isFormJump(statement.Command) {
		form, typed := statementFormTarget(source.IR, record)
		if target, ok := a.resolveTypedFormTarget(source.IR, form); typed && ok {
			a.result.Jumps = append(a.result.Jumps, model.JumpReference{
				At: at, Function: a.function, Target: target,
				Optional: strings.HasPrefix(statement.Command, "TRY"),
			})
			a.jumpBodies = append(a.jumpBodies, a.currentBody())
		}
	}
}

func (a *projectAnalyzer) staticCallReference(reader model.IRReader, record model.StatementRecord, statement model.Statement, at model.Location) {
	if model.TrimSyntaxSpace(statement.Target, model.DefaultSyntaxPolicy()) == "" {
		return
	}
	var arguments []string
	operands := model.OperandRange{}
	if detail, ok := reader.StatementDetail(record.Detail); ok {
		operands = detail.CallArguments
		if operands.Count > 0 {
			for _, operand := range reader.Operands(operands) {
				arguments = append(arguments, reader.Text(operand.Text))
			}
		}
	}
	if operands.Count == 0 {
		arguments = callArguments(statement.Target, statement.Operands)
	}
	typed := make([]model.Argument, len(arguments))
	for i, source := range arguments {
		typed[i] = a.argument(source)
	}
	a.result.Calls = append(a.result.Calls, model.CallReference{
		At: at, Owner: a.function, Op: statement.Command, Target: statement.Target,
		Operands: operands, ArgumentCount: len(arguments), Arguments: typed, Optional: strings.HasPrefix(statement.Command, "TRY"),
		TargetExpression: strings.HasSuffix(statement.Command, "F"),
	})
}

func (a *projectAnalyzer) formCallReference(reader model.IRReader, record model.StatementRecord, command string, at model.Location) {
	target, ok := statementFormTarget(reader, record)
	if !ok {
		return
	}
	name, exact := a.resolveTypedFormTarget(reader, target)
	if target.Ambiguous {
		return
	}
	if exact {
		operands := reader.Operands(target.Arguments)
		arguments := make([]model.Argument, len(operands))
		for i, operand := range operands {
			arguments[i] = a.argument(reader.Text(operand.Text))
		}
		a.result.Calls = append(a.result.Calls, model.CallReference{
			At: at, Owner: a.function, Op: command, Target: name,
			Operands: target.Arguments, ArgumentCount: len(arguments), Arguments: arguments,
			Optional: target.Optional, TargetExpression: target.Operation == model.FormOperationCallF,
		})
	}
	if prefix := formTargetPrefix(reader, target); prefix != "" {
		if _, exact := a.resolveTypedFormTarget(reader, target); !exact {
			a.addFormReference(model.FormReference{At: at, Owner: a.function, Prefix: prefix, Operation: target.Operation})
		}
	}
}

func (a *projectAnalyzer) addFormReference(reference model.FormReference) {
	a.result.Forms = append(a.result.Forms, reference)
	a.formBodies = append(a.formBodies, a.currentBody())
}

func (a *projectAnalyzer) tryListReference(source model.SourceFile, record model.StatementRecord, at model.Location) {
	target, ok := statementFormTarget(source.IR, record)
	if !ok {
		return
	}
	name, exact := a.resolveTypedFormTarget(source.IR, target)
	if target.Ambiguous {
		return
	}
	if !exact {
		if prefix := formTargetPrefix(source.IR, target); prefix != "" {
			a.addFormReference(model.FormReference{At: at, Owner: a.function, Prefix: prefix, Operation: target.Operation})
		}
		return
	}
	if target.Operation == model.FormOperationGoto {
		a.result.Jumps = append(a.result.Jumps, model.JumpReference{
			At: at, Function: a.function, Target: name, Optional: target.Optional,
		})
		a.jumpBodies = append(a.jumpBodies, a.currentBody())
		return
	}
	op := ""
	switch target.Operation {
	case model.FormOperationCall:
		op = "TRYCALL"
	case model.FormOperationJump:
		op = "TRYJUMP"
	default:
		return
	}
	operands := source.IR.Operands(target.Arguments)
	arguments := make([]model.Argument, len(operands))
	for i, operand := range operands {
		arguments[i] = a.argument(source.IR.Text(operand.Text))
	}
	a.result.Calls = append(a.result.Calls, model.CallReference{
		At: at, Owner: a.function, Op: op, Target: name, Operands: target.Arguments,
		ArgumentCount: len(arguments), Arguments: arguments, Optional: true,
	})
}

func (a *projectAnalyzer) resolveReferences() {
	for i := range a.result.Calls {
		a.resolveCallReference(&a.result.Calls[i])
	}
	for i := range a.result.Jumps {
		jump := &a.result.Jumps[i]
		body := model.StatementID(0)
		if i < len(a.jumpBodies) {
			body = a.jumpBodies[i]
		}
		_, status := a.symbols.LabelStatus(body, jump.Target)
		jump.Known = status == symbols.LookupKnown
		jump.Ambiguous = status == symbols.LookupUnknown
	}
	a.checkEventCallTargets()
}

func (a *projectAnalyzer) checkEventCallTargets() {
	for _, call := range a.result.Calls {
		if !ordinaryEventCall(call.Op) || !call.TargetDefinite || call.TargetAmbiguous ||
			a.loader.Runtime.CompatiCallEvent != model.TriDisabled || !a.names.EventFunctionKnown(call.Target) ||
			!a.names.EventFunction(call.Target) {
			continue
		}
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: call.At, Code: "ERA156", Message: fmt.Sprintf("%s cannot call event function %q", call.Op, call.Target),
		})
	}
	for _, call := range a.result.EventCalls {
		if call.Target == "" {
			continue
		}
		index, ok := a.functionIndex(call.Target)
		if !ok {
			continue
		}
		function := a.result.Functions[index]
		if !function.Definite || function.Ambiguous || !a.names.EventFunctionKnown(call.Target) || a.names.EventFunction(call.Target) {
			continue
		}
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: call.At, Code: "ERA156", Message: fmt.Sprintf("CALLEVENT target %q is not an event function", call.Target),
		})
	}
}

func ordinaryEventCall(command string) bool {
	switch command {
	case "CALL", "JUMP", "TRYCALL", "TRYJUMP", "TRYCCALL", "TRYCJUMP", "CALLFORM", "JUMPFORM", "TRYCALLFORM", "TRYJUMPFORM", "TRYCCALLFORM", "TRYCJUMPFORM":
		return true
	default:
		return false
	}
}

func (a *projectAnalyzer) currentBody() model.StatementID {
	if a.current == nil {
		return 0
	}
	return a.current.Range.Start
}

func (a *projectAnalyzer) resolveCallReference(call *model.CallReference) {
	call.TargetDefined, call.TargetDefinite, call.TargetAmbiguous = false, false, false
	call.ParameterCount, call.HasSignature = 0, false
	a.resolveCallOwner(call)
	index, ok := a.functionIndex(call.Target)
	if !ok {
		call.TargetAmbiguous = a.unresolvedTargetMayExist(call.Target)
		return
	}
	function := a.result.Functions[index]
	call.TargetDefined, call.TargetDefinite, call.TargetAmbiguous = true, function.Definite, function.Ambiguous
	call.ParameterCount, call.HasSignature, call.TargetExpression = len(function.Header.Parameters), function.Header.HasSignature, function.Expression
	if !function.Ambiguous && function.Definite {
		a.checkResolvedCall(call, functionSignature(function.Header))
	}
}

// Uncertain case folding prevents binding, but absence still follows if
// none of the possible keys occurs in the project or runtime.
func (a *projectAnalyzer) unresolvedTargetMayExist(target string) bool {
	if !a.names.LegacyCultureAmbiguous(target) {
		return a.functionNameAmbiguous(target)
	}
	keys, _ := a.names.NameVariants(model.NameFunctions, target)
	if len(keys) == 0 {
		return true
	}
	for _, key := range keys {
		if _, declared := a.functionNames[key]; declared || a.symbols.IsAmbiguous(key) || a.config.Builtins[key] || availableCallableBuiltin(key, a.config.Engine) {
			return true
		}
	}
	return false
}

func (a *projectAnalyzer) resolveCallOwner(call *model.CallReference) {
	call.OwnerResolved = false
	if call.Owner == "" {
		call.OwnerResolved = true
	} else if index, ok := a.functionIndex(call.Owner); ok {
		owner := a.result.Functions[index]
		call.OwnerResolved = owner.Definite && !owner.Ambiguous
	}
}

func (a *projectAnalyzer) functionIndex(name string) (int, bool) {
	a.syncSymbolResult()
	if a.names.LegacyCultureAmbiguous(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())) {
		return 0, false
	}
	if a.names.FunctionKnown() {
		if a.symbols.IsAmbiguous(name) {
			return 0, false
		}
		return a.symbols.FunctionIndex(name)
	}
	name = model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
	if name == "" {
		return 0, false
	}
	if a.functionNameAmbiguous(name) {
		return 0, false
	}
	normalized := a.names.Function(name)
	index, folded := -1, -1
	for i, function := range a.result.Functions {
		candidate := model.TrimSyntaxSpace(function.Name, model.DefaultSyntaxPolicy())
		if a.names.Function(candidate) == normalized {
			if folded >= 0 {
				return 0, false
			}
			folded = i
		}
		if candidate == name {
			if index >= 0 {
				return 0, false
			}
			index = i
		}
	}
	if index < 0 || folded != index {
		return 0, false
	}
	return index, true
}

func (a *projectAnalyzer) literalFunctionIndex(name string) (int, bool) {
	if name != model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()) {
		return 0, false
	}
	return a.functionIndex(name)
}

func (a *projectAnalyzer) normalizedFunctionIndex(name string) (int, bool) {
	if a.functionNameAmbiguous(name) {
		return 0, false
	}
	return a.symbols.FunctionIndex(name)
}

func (a *projectAnalyzer) functionNameAmbiguous(name string) bool {
	if a.names.LegacyCultureAmbiguous(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())) {
		return true
	}
	normalized := model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
	if normalized != "" {
		key := a.names.Function(normalized)
		if a.symbols.IsAmbiguous(key) || a.symbols.IsAmbiguous(strings.ToUpper(key)) {
			return true
		}
	}
	if a.names.FunctionKnown() {
		return false
	}
	if normalized == "" {
		return false
	}
	if a.symbols.IsAmbiguous(normalized) || a.symbols.IsAmbiguous(strings.ToUpper(normalized)) {
		return true
	}
	count := 0
	for _, function := range a.result.Functions {
		if strings.EqualFold(model.TrimSyntaxSpace(function.Name, model.DefaultSyntaxPolicy()), normalized) {
			count++
		}
	}
	return count > 1
}

func (a *projectAnalyzer) checkResolvedCall(call *model.CallReference, signature model.FunctionSignature) {
	a.resolveArgumentTypes(call.Arguments)
	a.result.Candidates = append(a.result.Candidates, contracts.CheckRequiredArguments(call.At, call.Target, call.Arguments, signature, a.allowOmittedArguments())...)
	a.result.Candidates = append(a.result.Candidates, contracts.CheckRefArguments(call.At, call.Target, call.Arguments, signature)...)
	a.result.Candidates = append(a.result.Candidates, contracts.CheckArgumentTypes(call.At, call.Target, call.Arguments, signature, a.autoConvertArguments(), false)...)
}
