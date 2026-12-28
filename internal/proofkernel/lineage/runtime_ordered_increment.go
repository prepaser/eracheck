package lineage

import (
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func verifyRuntimeOrderedIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) bool {
	if !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return false
	}
	command, raw := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	var operands []string
	var destination string
	output := false
	dataTable := false
	if left, right, operator, assigned := summarySourceAssignmentParts(w.Source); assigned {
		if operator != "=" && operator != "+=" && operator != "-=" && operator != "*=" && operator != "/=" && operator != "%=" {
			return false
		}
		if !withSourceExpressionNamePolicy(left, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
			node := expr.node()
			if node.kind != sourceIdentifier && (node.kind != sourceArray || operator != "=") {
				return false
			}
			destination = expr.symbol()
			for i := 0; i < int(node.count); i++ {
				index := expr.arg(i)
				if !index.valid() || index.node().kind != sourceInteger && index.node().kind != sourceIdentifier {
					return false
				}
			}
			return true
		}) {
			return false
		}
		var ok bool
		operands, ok = syntax.SplitTopLevel(right)
		if !ok || len(operands) == 0 || operator != "=" && len(operands) != 1 {
			return false
		}
	} else if command == "DT_COLUMN_OPTIONS" {
		args, ok := syntax.SplitTopLevel(raw)
		if !ok || len(args) < 4 || len(args)%2 != 0 || statement.Profile != EngineEmueraEM ||
			statement.FunctionShadowAuthority.Shadows(command, w.NamePolicy) || w.NestedIncrement == nil || w.NestedIncrement.DataTable == nil {
			return false
		}
		if _, ok := verifierContractForCall(command, VerifierCommandKind, statement.Profile, len(args)); !ok {
			return false
		}
		proof := w.NestedIncrement.DataTable
		cfg := w.NestedIncrement.SourceCFG
		if cfg == nil || w.NestedIncrement.SourceNode < 0 || w.NestedIncrement.SourceNode >= len(cfg.Nodes) ||
			!proof.Present() || proof.CatalogDigest() != statement.Authority.SourceDigest() ||
			proof.FunctionIdentity() != w.FunctionIdentity ||
			!proof.Matches(evidence.DigestText(cfg.Nodes[w.NestedIncrement.SourceNode].Source), w.NamePolicy.Revision(), w.SyntaxPolicy.Revision(), uint8(statement.Profile), 1, proof.Key(), proof.Column()) ||
			proof.ExpressionSHA256() != evidence.DataTableOptionsWriteDigest(w.Target, w.Previous.Min, w.Value.Min) {
			return false
		}
		for i := 2; i < len(args); i += 2 {
			if !strings.EqualFold(strings.TrimSpace(args[i]), "DEFAULT") {
				return false
			}
			operands = append(operands, args[i+1])
		}
		dataTable = true
	} else if command == "IF" || command == "ELSEIF" || command == "SIF" {
		operands = []string{raw}
	} else if command == "POWER" || valueOutput(command) {
		var ok bool
		operands, ok = syntax.SplitTopLevel(raw)
		if !ok || len(operands) == 0 {
			return false
		}
		if command == "POWER" {
			if len(operands) != 3 || !withSourceExpressionNamePolicy(operands[0], w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
				if expr.node().kind != sourceIdentifier {
					return false
				}
				destination = expr.symbol()
				return true
			}) {
				return false
			}
			operands = operands[1:]
		} else {
			output = true
		}
	} else if formatted, generated := runtimePrintFormCommand(command); formatted && !generated {
		var ok bool
		operands, ok = syntax.GuardedSafeFormatExpressions(raw)
		if !ok {
			return false
		}
		output = true
	} else {
		return false
	}
	if output {
		argc := len(operands)
		if formattedOutput(command) {
			argc = 1
		}
		if !outputCommandAvailable(command, statement.Profile, argc) {
			return false
		}
	}
	if destination != "" && (w.NamePolicy.Equal(NameVariables, destination, w.Target) ||
		!simpleNestedDeclaration(destination, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false)) {
		return false
	}
	function, ok := nestedIncrementSourceAuthenticated(w, destination)
	if !ok || output && nestedIncrementSkipState(w, function) != runtimeSkipOff {
		return false
	}
	if dataTable {
		view, known := runtimeCFGSourceView(*w.NestedIncrement.SourceCFG)
		if !known {
			return false
		}
		count := len(w.NestedIncrement.SourceCFG.Nodes)
		for count > 0 && trimSyntaxSpace(w.NestedIncrement.SourceCFG.Nodes[count-1].Source, w.SyntaxPolicy) == "" {
			count--
		}
		position := w.NestedIncrement.SourceNode
		if count == len(view.executable) {
			if position >= len(view.executable) {
				return false
			}
			position = view.executable[position]
		} else if count != len(function.CFG.Nodes) {
			return false
		}
		at := 0
		for _, line := range function.SourceLines {
			if !line.Active {
				continue
			}
			if at == position {
				return !line.Ambiguous && uint64(w.NestedIncrement.DataTable.Statement()) == line.ID
			}
			at++
		}
		return false
	}
	delta, mutations, budget := 0, 0, 4096
	for _, operand := range operands {
		if !withSourceExpressionNamePolicy(operand, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
			return runtimeOrderedIncrementExpression(expr, w, statement, &delta, &mutations, &budget)
		}) {
			return false
		}
	}
	return mutations != 0 && binary("+", w.Previous, Constant(delta)) == w.Value
}

func runtimeOrderedIncrementExpression(expr summaryExprRef, w RuntimeFactWitness, statement RuntimeStatementPreservationWitness, delta, mutations, budget *int) bool {
	if !expr.valid() || *budget == 0 {
		return false
	}
	*budget--
	node := expr.node()
	switch node.kind {
	case sourceInteger, sourceIdentifier:
		return true
	case sourceUnary:
		switch expr.symbol() {
		case "++", "++post", "--", "--post":
			target := expr.child(node.left)
			if !runtimeOrderedIncrementTarget(target, w) {
				return runtimeOrderedOtherIncrement(target, w, statement)
			}
			step := 1
			if strings.HasPrefix(expr.symbol(), "--") {
				step = -1
			}
			if !binary("+", w.Previous, Constant(*delta+step)).Constant() {
				return false
			}
			*delta += step
			*mutations += 1
			return true
		case "-":
			for range 2 {
				if !runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations, budget) {
					return false
				}
			}
			return true
		case "+", "!", "~":
			return runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations, budget)
		}
	case sourceBinary:
		switch expr.symbol() {
		case "&&", "||", "!&", "!|":
			left := expr.child(node.left)
			value, ok := runtimeOrderedIncrementSelector(left, w, statement, delta, mutations, budget)
			if !ok {
				return false
			}
			if !value.Constant() {
				rightDelta, rightMutations := *delta, *mutations
				if !runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, &rightDelta, &rightMutations, budget) || rightDelta != *delta {
					return false
				}
				*mutations = min(*mutations, rightMutations)
				return true
			}
			if _, skipped := syntax.ShortCircuit(expr.symbol(), value); skipped {
				return true
			}
			return runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations, budget)
		case "/", "%":
			divisor, ok := runtimeOrderedIncrementSelector(expr.child(node.right), w, statement, delta, mutations, budget)
			return ok && divisor.Constant() && divisor.Min != 0 && divisor.Min != -1 &&
				runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations, budget)
		}
		return runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations, budget) &&
			runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations, budget)
	case sourceConditional:
		condition, ok := runtimeOrderedIncrementSelector(expr.child(node.left), w, statement, delta, mutations, budget)
		if !ok {
			return false
		}
		if !condition.Constant() {
			yesDelta, yesMutations := *delta, *mutations
			noDelta, noMutations := *delta, *mutations
			if !runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, &yesDelta, &yesMutations, budget) ||
				!runtimeOrderedIncrementExpression(expr.child(node.third), w, statement, &noDelta, &noMutations, budget) || yesDelta != noDelta {
				return false
			}
			*delta, *mutations = yesDelta, min(yesMutations, noMutations)
			return true
		}
		if condition.Min != 0 {
			return runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations, budget)
		}
		return runtimeOrderedIncrementExpression(expr.child(node.third), w, statement, delta, mutations, budget)
	case sourceCall:
		if statement.FunctionShadowAuthority.Shadows(expr.symbol(), w.NamePolicy) {
			return false
		}
		if node.count == 1 {
			argument := expr.arg(0)
			if argument.valid() && argument.node().kind == sourceUnary && verifySimpleIncrementExpression(argument, w) {
				value := w.Value
				if strings.HasSuffix(argument.symbol(), "post") {
					value = w.Previous
				}
				if pkexpr.InvalidNumericArgument(key(expr.symbol()), 0, []Value{value}) {
					return false
				}
			}
		}
		contract, ok := verifierContractForCall(expr.symbol(), VerifierMethodKind, statement.Profile, int(node.count))
		if !ok || contract.Disposition != "modeled" || contract.ArgumentPolicy != "eager" || contract.Effect != "pure-or-read" ||
			contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
			return false
		}
		for i := 0; i < int(node.count); i++ {
			if !runtimeOrderedIncrementExpression(expr.arg(i), w, statement, delta, mutations, budget) {
				return false
			}
		}
		return true
	}
	return false
}

func runtimeOrderedIncrementSelector(expr summaryExprRef, w RuntimeFactWitness, statement RuntimeStatementPreservationWitness, delta, mutations, budget *int) (Value, bool) {
	if !expr.valid() || *budget == 0 {
		return Unknown(), false
	}
	*budget--
	node := expr.node()
	switch node.kind {
	case sourceInteger:
		return Constant(node.value), true
	case sourceIdentifier:
		if w.NamePolicy.Equal(NameVariables, expr.symbol(), w.Target) {
			value := binary("+", w.Previous, Constant(*delta))
			return value, value.Constant()
		}
		return Unknown(), true
	case sourceArray:
		if !runtimeOrderedIncrementTarget(expr, w) {
			return Unknown(), false
		}
		value := binary("+", w.Previous, Constant(*delta))
		return value, value.Constant()
	case sourceUnary:
		if op := expr.symbol(); op == "++" || op == "--" || op == "++post" || op == "--post" {
			if !runtimeOrderedIncrementTarget(expr.child(node.left), w) {
				return Unknown(), runtimeOrderedIncrementExpression(expr, w, statement, delta, mutations, budget)
			}
			before := binary("+", w.Previous, Constant(*delta))
			if !before.Constant() || !runtimeOrderedIncrementExpression(expr, w, statement, delta, mutations, budget) {
				return Unknown(), false
			}
			if strings.HasSuffix(op, "post") {
				return before, true
			}
			return binary("+", w.Previous, Constant(*delta)), true
		}
		value, ok := runtimeOrderedIncrementSelector(expr.child(node.left), w, statement, delta, mutations, budget)
		if !ok {
			return Unknown(), false
		}
		switch expr.symbol() {
		case "+", "-", "!", "~":
			if expr.symbol() == "-" {
				value, ok = runtimeOrderedIncrementSelector(expr.child(node.left), w, statement, delta, mutations, budget)
				if !ok {
					return Unknown(), false
				}
			}
			if !value.Known() {
				return Unknown(), true
			}
			result := syntax.UnaryResult(expr.symbol(), syntax.KnownConstant(value))
			return result.Value, result.State == syntax.ConstantKnown
		}
	case sourceBinary:
		left, right := expr.child(node.left), expr.child(node.right)
		op := expr.symbol()
		if op == "/" || op == "%" {
			value, ok := runtimeOrderedIncrementSelector(right, w, statement, delta, mutations, budget)
			if !ok || !value.Constant() || value.Min == 0 || value.Min == -1 {
				return Unknown(), false
			}
			lhs, ok := runtimeOrderedIncrementSelector(left, w, statement, delta, mutations, budget)
			if !ok {
				return Unknown(), false
			}
			if !lhs.Known() {
				return Unknown(), true
			}
			result := syntax.BinaryResult(op, syntax.KnownConstant(lhs), syntax.KnownConstant(value))
			return result.Value, result.State == syntax.ConstantKnown
		}
		lhs, ok := runtimeOrderedIncrementSelector(left, w, statement, delta, mutations, budget)
		if !ok {
			return Unknown(), false
		}
		if op == "&&" || op == "||" || op == "!&" || op == "!|" {
			if !lhs.Constant() {
				rightDelta, rightMutations := *delta, *mutations
				if _, ok := runtimeOrderedIncrementSelector(right, w, statement, &rightDelta, &rightMutations, budget); !ok || rightDelta != *delta {
					return Unknown(), false
				}
				*mutations = min(*mutations, rightMutations)
				return Unknown(), true
			}
			if short, skip := syntax.ShortCircuit(op, lhs); skip {
				return short, true
			}
		}
		rhs, ok := runtimeOrderedIncrementSelector(right, w, statement, delta, mutations, budget)
		if !ok {
			return Unknown(), false
		}
		if !lhs.Known() || !rhs.Known() {
			return Unknown(), true
		}
		result := syntax.BinaryResult(op, syntax.KnownConstant(lhs), syntax.KnownConstant(rhs))
		return result.Value, result.State == syntax.ConstantKnown
	case sourceConditional:
		condition, ok := runtimeOrderedIncrementSelector(expr.child(node.left), w, statement, delta, mutations, budget)
		if !ok {
			return Unknown(), false
		}
		if !condition.Constant() {
			yesDelta, yesMutations := *delta, *mutations
			noDelta, noMutations := *delta, *mutations
			yes, yesOK := runtimeOrderedIncrementSelector(expr.child(node.right), w, statement, &yesDelta, &yesMutations, budget)
			no, noOK := runtimeOrderedIncrementSelector(expr.child(node.third), w, statement, &noDelta, &noMutations, budget)
			if !yesOK || !noOK || yesDelta != noDelta {
				return Unknown(), false
			}
			*delta, *mutations = yesDelta, min(yesMutations, noMutations)
			if yes == no {
				return yes, true
			}
			return Unknown(), true
		}
		if condition.Min != 0 {
			return runtimeOrderedIncrementSelector(expr.child(node.right), w, statement, delta, mutations, budget)
		}
		return runtimeOrderedIncrementSelector(expr.child(node.third), w, statement, delta, mutations, budget)
	}
	return Unknown(), false
}

func runtimeOrderedOtherIncrement(target summaryExprRef, w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) bool {
	if !target.valid() || target.node().kind != sourceIdentifier || w.NamePolicy.Equal(NameVariables, target.symbol(), w.Target) || statement.Authority == nil {
		return false
	}
	shapes, ok := statement.Authority.VariableShapes()
	if !ok {
		return false
	}
	shape, ok := shapes.LookupAt(w.FunctionOwner, target.symbol(), w.FunctionIdentity)
	return ok && !shape.IsConstant() && shape.IsNumericScalar()
}

func runtimeOrderedIncrementTarget(target summaryExprRef, w RuntimeFactWitness) bool {
	if !target.valid() || !w.NamePolicy.Equal(NameVariables, target.symbol(), w.Target) {
		return false
	}
	node := target.node()
	if node.kind == sourceIdentifier {
		return true
	}
	if node.kind == sourceArray && node.count == 1 {
		index := target.arg(0)
		return index.valid() && index.node().kind == sourceInteger && index.node().value == 0
	}
	return false
}
