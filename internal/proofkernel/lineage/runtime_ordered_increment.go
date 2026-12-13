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
	delta, mutations := 0, 0
	for _, operand := range operands {
		if !withSourceExpressionNamePolicy(operand, w.NamePolicy, w.SyntaxPolicy, func(expr summaryExprRef) bool {
			return runtimeOrderedIncrementExpression(expr, w, statement, &delta, &mutations)
		}) {
			return false
		}
	}
	return mutations != 0 && binary("+", w.Previous, Constant(delta)) == w.Value
}

func runtimeOrderedIncrementExpression(expr summaryExprRef, w RuntimeFactWitness, statement RuntimeStatementPreservationWitness, delta, mutations *int) bool {
	if !expr.valid() {
		return false
	}
	node := expr.node()
	switch node.kind {
	case sourceInteger, sourceIdentifier:
		return true
	case sourceUnary:
		switch expr.symbol() {
		case "++", "++post", "--", "--post":
			target := expr.child(node.left)
			if !target.valid() || target.node().kind != sourceIdentifier || !w.NamePolicy.Equal(NameVariables, target.symbol(), w.Target) {
				return false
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
		case "+", "-", "!", "~":
			return runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations)
		}
	case sourceBinary:
		switch expr.symbol() {
		case "&&", "||", "!&", "!|":
			left := expr.child(node.left)
			value, ok := evalCompactSourceConstant(left)
			if !ok || !value.Constant() || value.Kind != IntegerValue {
				return false
			}
			if _, skipped := syntax.ShortCircuit(expr.symbol(), value); skipped {
				return true
			}
			return runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations)
		case "/", "%":
			return runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations) &&
				runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations)
		}
		return runtimeOrderedIncrementExpression(expr.child(node.left), w, statement, delta, mutations) &&
			runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations)
	case sourceConditional:
		condition, ok := evalCompactSourceConstant(expr.child(node.left))
		if !ok || !condition.Constant() || condition.Kind != IntegerValue {
			return false
		}
		if condition.Min != 0 {
			return runtimeOrderedIncrementExpression(expr.child(node.right), w, statement, delta, mutations)
		}
		return runtimeOrderedIncrementExpression(expr.child(node.third), w, statement, delta, mutations)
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
			if !runtimeOrderedIncrementExpression(expr.arg(i), w, statement, delta, mutations) {
				return false
			}
		}
		return true
	}
	return false
}
