package lineage

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type RuntimeNestedIncrementWitness struct {
	Statement  RuntimeStatementPreservationWitness
	SourceCFG  *CFGCertificate
	SourceNode int
	DataTable  *evidence.DataTableColumnProof
}

func verifyRuntimeNestedIncrement(w RuntimeFactWitness) bool {
	if w.NestedIncrement == nil || !w.Previous.Constant() || !w.Value.Constant() {
		return false
	}
	statement := w.NestedIncrement.Statement
	if statement.Source != w.Source || statement.Fact != w.Fact ||
		statement.NamePolicy.Revision() != w.NamePolicy.Revision() || statement.SyntaxPolicy.Revision() != w.SyntaxPolicy.Revision() ||
		statement.Authority == nil || !statement.Authority.Valid() || statement.Authority.Profile() != statement.Profile ||
		statement.Authority.PolicyRevision() != w.NamePolicy.Revision() || !statement.Authority.SyntaxMatches(w.SyntaxPolicy) ||
		statement.FunctionShadowAuthority == nil ||
		!engine.ProofFunctionShadowCompatible(CFGCertificate{Authority: statement.Authority, NamePolicy: w.NamePolicy}, statement.FunctionShadowAuthority) {
		return false
	}
	if matched, verified := verifyRuntimeFormattedIncrement(w, statement); matched {
		return verified
	}
	if matched, verified := verifyRuntimePrintFormsIncrement(w, statement); matched {
		return verified
	}
	if w.copyInput != nil && w.copyInput.effect && w.copyInput.validFor(w) && w.copyInput.before == w.Previous && w.copyInput.value == w.Value {
		return true
	}
	if verifyRuntimeOrderedIncrement(w, statement) {
		return true
	}
	if verifyRuntimeCompoundSelfIncrement(w, statement) {
		return true
	}
	if verifyRuntimeCompoundIndexIncrement(w, statement) {
		return true
	}
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if valueOutput(command) {
		if withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			return expression.node().kind == sourceUnary
		}) {
			if !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
				return false
			}
			function, ok := nestedIncrementSourceAuthenticated(w, "")
			if !ok || nestedIncrementSkipState(w, function) != runtimeSkipOff {
				return false
			}
			return withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
				return verifySimpleIncrementExpression(expression, w)
			})
		}
	}
	if command == "WHILE" || command == "LOOP" || command == "SIF" {
		if !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
			return false
		}
		if _, ok := nestedIncrementSourceAuthenticated(w, ""); !ok {
			return false
		}
		return withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			return verifySimpleIncrementExpression(expression, w)
		})
	}
	left, right, operator, assigned := summarySourceAssignmentParts(w.Source)
	if assigned && operator == "=" && verifyAssignmentIndexIncrement(w, statement, left, right) {
		return true
	}
	var destination string
	method := "TOSTR"
	if assigned {
		if operator != "'=" || !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			if expression.node().kind != sourceIdentifier {
				return false
			}
			destination = expression.symbol()
			return true
		}) || !simpleNestedDeclaration(destination, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, true) || w.NamePolicy.Equal(NameVariables, destination, w.Target) {
			return false
		}
	} else {
		commandContract, ok := verifierContractForCall(command, VerifierCommandKind, statement.Profile, 1)
		if !valueOutput(command) || !ok || commandContract.Disposition != "modeled" || commandContract.Effect != "engine" || commandContract.Transfer != "none" || len(commandContract.MutationTargets) != 0 {
			return false
		}
		right, method = operands, "ABS"
	}
	if statement.FunctionShadowAuthority.Shadows(method, w.NamePolicy) || !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return false
	}
	contract, ok := verifierContractForCall(method, VerifierMethodKind, statement.Profile, 1)
	if !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
		return false
	}
	function, authenticated := nestedIncrementSourceAuthenticated(w, destination)
	if !authenticated {
		return false
	}
	if !assigned && nestedIncrementSkipState(w, function) != runtimeSkipOff {
		return false
	}
	return withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceCall || node.count != 1 || !w.NamePolicy.Equal(NameFunctions, expression.symbol(), method) {
			return false
		}
		argument := expression.arg(0)
		if !argument.valid() {
			return false
		}
		argumentValue := w.Value
		if strings.HasSuffix(argument.symbol(), "post") {
			argumentValue = w.Previous
		}
		return (method != "ABS" || argumentValue.Min != math.MinInt) && verifySimpleIncrementExpression(argument, w)
	})
}

func verifyRuntimeCompoundSelfIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) bool {
	left, right, operator, ok := syntax.StatementAssignmentParts(w.Source, w.SyntaxPolicy)
	plan := contracts.AssignmentFor(operator)
	if !ok || !plan.Valid || plan.Binary == "" ||
		!w.NamePolicy.Equal(NameVariables, strings.TrimSpace(left), w.Target) ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) ||
		!simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
		return false
	}
	if _, authenticated := nestedIncrementSourceAuthenticated(w, ""); !authenticated {
		return false
	}
	return withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		delta, post, valid := simpleRuntimeIncrement(expression, w.Target, w.NamePolicy)
		if !valid {
			return false
		}
		incremented := binary("+", w.Previous, Constant(delta))
		if !incremented.Constant() {
			return false
		}
		rhs := incremented
		if post {
			rhs = w.Previous
		}
		left := w.Previous
		if contracts.BinaryFor(plan.Binary).DivisorFirst {
			left = incremented
		}
		result := binary(plan.Binary, left, rhs)
		return result.Constant() && result == w.Value
	})
}

func simpleRuntimeIncrement(expression summaryExprRef, target string, policy NamePolicy) (int, bool, bool) {
	if !expression.valid() || expression.node().kind != sourceUnary {
		return 0, false, false
	}
	operator := expression.symbol()
	if operator != "++" && operator != "--" && operator != "++post" && operator != "--post" {
		return 0, false, false
	}
	operand := expression.child(expression.node().left)
	if !operand.valid() || operand.node().kind != sourceIdentifier || !policy.Equal(NameVariables, operand.symbol(), target) {
		return 0, false, false
	}
	delta := 1
	if strings.HasPrefix(operator, "--") {
		delta = -1
	}
	return delta, strings.HasSuffix(operator, "post"), true
}

func verifyRuntimeCompoundIndexIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) bool {
	left, right, operator, ok := syntax.StatementAssignmentParts(w.Source, w.SyntaxPolicy)
	plan := contracts.AssignmentFor(operator)
	if !ok || !plan.Valid || plan.Binary == "" ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) ||
		!simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
		return false
	}
	if !withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceInteger &&
			(!contracts.BinaryFor(plan.Binary).DivisorFirst || expression.node().value != 0)
	}) {
		return false
	}
	var destination string
	var first, second Value
	if !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceArray || expression.node().count != 1 || w.NamePolicy.Equal(NameVariables, expression.symbol(), w.Target) {
			return false
		}
		destination = expression.symbol()
		delta, post, valid := simpleRuntimeIncrement(expression.arg(0), w.Target, w.NamePolicy)
		if !valid {
			return false
		}
		middle := binary("+", w.Previous, Constant(delta))
		if !middle.Constant() {
			return false
		}
		// Constant += and -= use the runtime's single-selector update.
		if plan.Binary == "+" || plan.Binary == "-" {
			first = middle
			if post {
				first = w.Previous
			}
			second = first
			return middle == w.Value
		}
		end := binary("+", middle, Constant(delta))
		if !end.Constant() || end != w.Value {
			return false
		}
		first, second = middle, end
		if post {
			first, second = w.Previous, middle
		}
		return true
	}) {
		return false
	}
	info, known := runtimeMutationDeclarationWithPolicy(destination, statement.Declarations, w.NamePolicy)
	if !known || info.constant || info.stringValue || info.rank != 1 {
		return false
	}
	for _, declaration := range statement.Declarations {
		if !w.NamePolicy.Equal(NameVariables, declaration.Name, destination) {
			continue
		}
		name, dimensions, isString, valid := proofsource.ArrayDeclarationWithEvidenceType(declaration.Source, nil, w.NamePolicy)
		if !valid || isString || !w.NamePolicy.Equal(NameVariables, name, destination) || len(dimensions) != 1 ||
			first.Min < 0 || first.Min >= dimensions[0] || second.Min < 0 || second.Min >= dimensions[0] {
			return false
		}
		_, authenticated := nestedIncrementSourceAuthenticated(w, destination)
		return authenticated
	}
	return false
}

func nestedIncrementSkipState(w RuntimeFactWitness, function engine.SummaryFunction) runtimeSkipState {
	if cfg := w.NestedIncrement.SourceCFG; cfg != nil {
		return sourceSkipStateForOccurrence(*cfg, w.NestedIncrement.SourceNode, w.Source)
	}
	return runtimeSourceSkipStateForFunction(function, w.Source, w.NamePolicy, w.SyntaxPolicy)
}

func verifySimpleIncrementExpression(expression summaryExprRef, w RuntimeFactWitness) bool {
	if !expression.valid() || expression.node().kind != sourceUnary {
		return false
	}
	delta := 0
	switch expression.symbol() {
	case "++", "++post":
		delta = 1
	case "--", "--post":
		delta = -1
	default:
		return false
	}
	target := expression.child(expression.node().left)
	return target.valid() && target.node().kind == sourceIdentifier && w.NamePolicy.Equal(NameVariables, target.symbol(), w.Target) && binary("+", w.Previous, Constant(delta)) == w.Value
}

func nestedIncrementSourceAuthenticated(w RuntimeFactWitness, destination string) (engine.SummaryFunction, bool) {
	statement := w.NestedIncrement.Statement
	if w.FunctionOwner == "" || w.FunctionIdentity == "" {
		return engine.SummaryFunction{}, false
	}
	function, ok := engine.CurrentSourceFunction(statement.Authority, w.FunctionOwner)
	if !ok {
		function, ok = engine.CurrentSourceEvent(statement.Authority, w.FunctionOwner, w.FunctionIdentity)
	}
	if !ok || function.CFG.FunctionIdentity != w.FunctionIdentity {
		return engine.SummaryFunction{}, false
	}
	boundOccurrence := false
	if cfg := w.NestedIncrement.SourceCFG; cfg != nil {
		boundOccurrence = cfg.Authority == statement.Authority && cfg.Profile == statement.Profile &&
			cfg.FunctionIdentity == w.FunctionIdentity && cfg.NamePolicy.Revision() == w.NamePolicy.Revision() &&
			cfg.SyntaxPolicy.Revision() == w.SyntaxPolicy.Revision() && w.NestedIncrement.SourceNode >= 0 &&
			w.NestedIncrement.SourceNode < len(cfg.Nodes) && runtimeCFGSourceMatches(*cfg) &&
			runtimeCFGStatementMatches(*cfg, w.NestedIncrement.SourceNode) &&
			strings.TrimSpace(cfg.Nodes[w.NestedIncrement.SourceNode].Source) == strings.TrimSpace(w.Source)
		if !boundOccurrence {
			return engine.SummaryFunction{}, false
		}
	}
	names := []string{w.Target}
	if destination != "" {
		names = append(names, destination)
	}
	matched := make([]bool, len(names))
	seen := make([]bool, len(names))
	statementFound := false
	executable := false
	for _, line := range function.SourceLines {
		if line.Ambiguous && !executable {
			return engine.SummaryFunction{}, false
		}
		if !line.Active {
			continue
		}
		source := strings.TrimSpace(line.Source)
		if source == strings.TrimSpace(w.Source) {
			if line.Ambiguous || statementFound && !boundOccurrence {
				return engine.SummaryFunction{}, false
			}
			statementFound = true
		}
		if source == "" || strings.HasPrefix(source, ";") {
			continue
		}
		if !strings.HasPrefix(source, "#") {
			executable = true
			continue
		}
		if executable {
			continue
		}
		declared, parsed := sourceDeclarationName(source)
		if !parsed {
			continue
		}
		for index, name := range names {
			if !w.NamePolicy.Equal(NameVariables, declared, name) {
				continue
			}
			if seen[index] || line.Ambiguous {
				return engine.SummaryFunction{}, false
			}
			seen[index] = true
			for _, declaration := range statement.Declarations {
				if w.NamePolicy.Equal(NameVariables, declaration.Name, name) && strings.TrimSpace(declaration.Source) == source {
					matched[index] = true
				}
			}
		}
	}
	if !statementFound {
		return engine.SummaryFunction{}, false
	}
	catalog := statement.Authority.Context().SourceCatalog()
	if catalog == nil {
		return engine.SummaryFunction{}, false
	}
	for index, name := range names {
		if seen[index] {
			if !matched[index] {
				return engine.SummaryFunction{}, false
			}
			for _, global := range function.GlobalDeclarations {
				declared, ok := sourceDeclarationName(global.Source)
				if ok && w.NamePolicy.Equal(NameVariables, declared, name) {
					return engine.SummaryFunction{}, false
				}
			}
			declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, w.FunctionOwner, name)
			if len(declarations) != 1 || declarations[0].Ambiguous ||
				len(catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)) != 0 {
				return engine.SummaryFunction{}, false
			}
			for _, sourceDeclaration := range statement.Declarations {
				if w.NamePolicy.Equal(NameVariables, sourceDeclaration.Name, name) && strings.TrimSpace(sourceDeclaration.Source) != strings.TrimSpace(declarations[0].Source) {
					return engine.SummaryFunction{}, false
				}
			}
			continue
		}
		globals := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
		if len(globals) != 1 || globals[0].Ambiguous {
			return engine.SummaryFunction{}, false
		}
		for _, declaration := range function.GlobalDeclarations {
			info, declared, parsed := runtimeMutationParseDeclaration(declaration.Source)
			if !parsed || info.constant || !w.NamePolicy.Equal(NameVariables, declared, name) {
				continue
			}
			authority, valid := catalog.IssueGlobalDeclaration(declaration)
			if !valid || !authority.Valid(declaration) {
				continue
			}
			for _, sourceDeclaration := range statement.Declarations {
				if w.NamePolicy.Equal(NameVariables, sourceDeclaration.Name, name) && strings.TrimSpace(sourceDeclaration.Source) == strings.TrimSpace(declaration.Source) {
					matched[index] = true
				}
			}
		}
		if !matched[index] {
			return engine.SummaryFunction{}, false
		}
	}
	return function, true
}

func simpleNestedDeclaration(name string, declarations []MutationDeclaration, policy NamePolicy, syntax SyntaxPolicy, stringValue bool) bool {
	if strings.ContainsAny(name, ":@") {
		return false
	}
	info, ok := runtimeMutationDeclarationWithPolicy(name, declarations, policy)
	if !ok || info.constant || info.stringValue != stringValue || info.rank > 1 {
		return false
	}
	if _, system := runtimeMutationSystemContractWithPolicy(name, policy); system {
		return false
	}
	for _, declaration := range declarations {
		if !policy.Equal(NameVariables, declaration.Name, name) {
			continue
		}
		if !runtimeFactSourceFullWidthAllowed(declaration.Source, syntax.Effective().AllowFullWidthSpace) {
			return false
		}
		_, rest := sourceCommand(declaration.Source)
		before, _, _ := strings.Cut(rest, ",")
		before, _, _ = strings.Cut(before, "=")
		fields := sourceSyntaxFields(before)
		return len(fields) == 1 && policy.Equal(NameVariables, fields[0], name)
	}
	return false
}

func verifyAssignmentIndexIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness, left, right string) bool {
	if !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return false
	}
	var destination string
	var argumentValue Value
	batch := false
	parts, split := syntax.SplitTopLevel(right)
	if split && len(parts) == 2 {
		batch = true
	}
	valid := withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceArray || expression.node().count != 1 || w.NamePolicy.Equal(NameVariables, expression.symbol(), w.Target) {
			return false
		}
		destination = expression.symbol()
		index := expression.arg(0)
		if batch {
			argumentValue = w.Value
			return index.valid() && index.node().kind == sourceIdentifier && w.NamePolicy.Equal(NameVariables, index.symbol(), w.Target)
		}
		argumentValue = w.Value
		if strings.HasSuffix(index.symbol(), "post") {
			argumentValue = w.Previous
		}
		return verifySimpleIncrementExpression(index, w)
	})
	if !valid {
		return false
	}
	info, known := runtimeMutationDeclarationWithPolicy(destination, statement.Declarations, w.NamePolicy)
	if !known || info.constant || info.stringValue || info.rank != 1 {
		return false
	}
	if batch {
		if !withSourceExpressionNamePolicy(parts[0], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			return verifySimpleIncrementExpression(expression, w)
		}) || !withSourceExpressionNamePolicy(parts[1], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			return expression.node().kind == sourceInteger
		}) {
			return false
		}
	} else if !withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		return expression.node().kind == sourceInteger
	}) {
		return false
	}
	var size int
	for _, declaration := range statement.Declarations {
		if !w.NamePolicy.Equal(NameVariables, declaration.Name, destination) {
			continue
		}
		name, dimensions, isString, valid := proofsource.ArrayDeclarationWithEvidenceType(declaration.Source, nil, w.NamePolicy)
		if valid && !isString && w.NamePolicy.Equal(NameVariables, name, destination) && len(dimensions) == 1 {
			size = dimensions[0]
		}
	}
	if batch {
		size--
	}
	if size <= 0 || argumentValue.Min < 0 || argumentValue.Min >= size {
		return false
	}
	_, authenticated := nestedIncrementSourceAuthenticated(w, destination)
	return authenticated
}
