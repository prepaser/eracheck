package lineage

import "strings"

func verifyRuntimePrintFormsIncrement(w RuntimeFactWitness, statement RuntimeStatementPreservationWitness) (bool, bool) {
	command, operands := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if formatted, generated := runtimePrintFormCommand(command); !formatted || !generated {
		return false, false
	}
	contract, known := verifierContractForCall(command, VerifierCommandKind, statement.Profile, 1)
	if !known || contract.Disposition != "modeled" || contract.Transfer != "none" || len(contract.MutationTargets) != 0 {
		return true, false
	}
	if !simpleNestedDeclaration(w.Target, statement.Declarations, w.NamePolicy, w.SyntaxPolicy, false) ||
		!runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return true, false
	}
	function, ok := nestedIncrementSourceAuthenticated(w, "")
	if !ok || runtimeSourceSkipStateForFunction(function, w.Source, w.NamePolicy, w.SyntaxPolicy) != runtimeSkipOff {
		return true, false
	}
	var body string
	if literal, known := runtimeFactLiteral(operands); known && literal.Kind == StringValue {
		body = literal.Text
	} else if !withSourceExpressionNamePolicy(operands, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		verifier := evaluatedSourceVerifier{witness: statement, strings: make(map[string]bool)}
		body, ok = verifier.dynamicStringValue(expression.symbol())
		return ok
	}) {
		return true, false
	}
	body = strings.TrimSpace(body)
	if len(body) < 3 || body[0] != '{' || body[len(body)-1] != '}' || strings.Contains(body, `\`) {
		return true, false
	}
	return true, withSourceExpressionNamePolicy(body[1:len(body)-1], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		return verifySimpleIncrementExpression(expression, w)
	})
}
