package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func OrderedNumericStatementOperands(text string, syntaxPolicy policy.SyntaxPolicy) (string, []string, bool) {
	command, raw := sourceCommandWithPolicy(text, syntaxPolicy)
	execution := contracts.ExecutionFor(command)
	if execution.DebugOnly && !syntaxPolicy.Effective().Debug {
		return "", nil, false
	}
	switch execution.Numeric {
	case contracts.NumericExpression:
		return "", []string{raw}, true
	case contracts.NumericActuals:
		trimmed := strings.TrimLeft(raw, " \t,:")
		end := strings.IndexAny(trimmed, " \t,(")
		if end <= 0 {
			return "", nil, false
		}
		operands, ok := engine.CallSiteActualParts(trimmed[end:], syntaxPolicy)
		return "", operands, ok
	case contracts.NumericForStart:
		operands, ok := syntax.SplitTopLevel(raw)
		if !ok || len(operands) < 3 || len(operands) > 4 {
			return "", nil, false
		}
		return syntax.TrimSpace(operands[0], syntaxPolicy), operands[1:2], true
	case contracts.NumericBitArguments, contracts.NumericPowerArguments:
		operands, ok := syntax.SplitTopLevel(raw)
		if !ok || execution.Numeric == contracts.NumericBitArguments && len(operands) < 2 || execution.Numeric == contracts.NumericPowerArguments && len(operands) != 3 {
			return "", nil, false
		}
		steps, _ := contracts.OperandSteps(execution.Operation, len(operands), false)
		var values []string
		for _, step := range steps {
			if step.Role == contracts.OperandValue {
				values = append(values, operands[step.Index])
			}
		}
		target := ""
		if execution.Numeric == contracts.NumericBitArguments {
			target = syntax.TrimSpace(operands[0], syntaxPolicy)
		}
		return target, values, true
	case contracts.NumericPrintValues:
		operands, ok := syntax.SplitTopLevel(raw)
		return "", operands, ok
	case contracts.NumericPrintFormat:
		operands, ok := syntax.GuardedSafeFormatExpressions(raw)
		return "", operands, ok
	}
	left, right, operator, ok := syntax.StatementAssignmentParts(text, syntaxPolicy)
	if !ok || !contracts.AssignmentFor(operator).Accepts(false, false) {
		return "", nil, false
	}
	return syntax.TrimSpace(left, syntaxPolicy), []string{right}, true
}

func ReachedOrderedNumericStatement(operands []ExprCertificate, target source.VariableShapeCapability, statement uint32, authorities ...*graph.CFGAuthority) expr.OrderedOutcome {
	if len(operands) == 0 {
		return expr.OrderedOutcome{}
	}
	first := operands[0]
	if first.EvaluationSources == nil {
		return expr.OrderedOutcome{}
	}
	text, ok := first.EvaluationSources.LookupEvaluationSource(statement)
	digest, _, bound := numericEvaluationContext(first, statement)
	if len(authorities) != 1 || !ok || !bound || !numericSourceAuthentic(authorities[0], first, statement, text, digest) {
		return expr.OrderedOutcome{}
	}
	destination, sources, parsed := OrderedNumericStatementOperands(text, first.SyntaxPolicy)
	if !ok || !parsed {
		return expr.OrderedOutcome{}
	}
	command, raw := sourceCommandWithPolicy(text, first.SyntaxPolicy)
	execution := contracts.ExecutionFor(command)
	if command == "RETURN" {
		for _, operand := range operands {
			if kind, valid := expr.ZeroDivisionActualKind(operand, operand.Root); !valid || kind != expr.IntegerValue {
				return expr.OrderedOutcome{}
			}
		}
	}
	if execution.Numeric == contracts.NumericActuals {
		if len(authorities) != 1 || authorities[0] == nil {
			return expr.OrderedOutcome{}
		}
		digest, _, bound := numericEvaluationContext(first, statement)
		if !bound || !authorities[0].Valid() || authorities[0].SourceDigest() != digest ||
			authorities[0].Profile() != first.Profile || !authorities[0].SyntaxMatches(first.SyntaxPolicy) ||
			authorities[0].PolicyRevision() != first.NamePolicy.Revision() {
			return expr.OrderedOutcome{}
		}
		name := engine.SourceTargetWithPolicy(raw, first.NamePolicy)
		signature, known := engine.SourceCallAdmissionSignature(authorities[0], name)
		if !known || execution.TargetExpression && !signature.Method || len(signature.Kinds) != len(operands) {
			return expr.OrderedOutcome{}
		}
		if _, available := contracts.VerifierCommandContract(command, first.Profile, len(operands)+1); !available {
			return expr.OrderedOutcome{}
		}
		if execution.TargetExpression {
			if _, builtin := contracts.VerifierContractForCall(name, contracts.VerifierMethodKind, first.Profile, len(operands)); builtin {
				return expr.OrderedOutcome{}
			}
		}
		if len(signature.Refs) != len(operands) {
			return expr.OrderedOutcome{}
		}
		for i, operand := range operands {
			kind, valid := expr.ZeroDivisionActualKind(operand, operand.Root)
			if signature.Refs[i] || !valid || kind != signature.Kinds[i] || kind != expr.IntegerValue {
				return expr.OrderedOutcome{}
			}
		}
	}
	return replayOrderedNumericStatement(operands, text, sources, destination, target, statement)
}

// ReachedOrderedDataTableDefaults is used after numeric column reachability is verified.
func ReachedOrderedDataTableDefaults(operands []ExprCertificate, statement uint32) expr.OrderedOutcome {
	return replayOrderedDataTableDefaults(operands, statement)
}

func replayOrderedDataTableDefaults(operands []ExprCertificate, statement uint32) expr.OrderedOutcome {
	if len(operands) == 0 || operands[0].Profile != EngineEmueraEM || operands[0].EvaluationSources == nil {
		return expr.OrderedOutcome{}
	}
	first := operands[0]
	text, ok := first.EvaluationSources.LookupEvaluationSource(statement)
	command, raw := sourceCommandWithPolicy(text, first.SyntaxPolicy)
	args, parsed := mutation.ArgumentsWithOmitted(raw)
	operation := contracts.ExecutionFor(command).Operation
	if !ok || operation != contracts.OpDataTableOptions || !parsed || !dataTableOptionsArguments(args, first.SyntaxPolicy) {
		return expr.OrderedOutcome{}
	}
	sources := make([]string, 0, (len(args)-2)/2)
	steps, _ := contracts.OperandSteps(operation, len(args), true)
	for _, step := range steps {
		if step.Index >= 2 && step.Role == contracts.OperandValue {
			sources = append(sources, args[step.Index])
		}
	}
	outcome := replayOrderedNumericStatement(operands, text, sources, "", source.VariableShapeCapability{}, statement)
	last := len(operands)
	if outcome.Completion == expr.CompletionFailed {
		last = outcome.Failure.Operand + 1
	}
	for _, operand := range operands[:last] {
		if kind, known := expr.ZeroDivisionActualKind(operand, operand.Root); !known || kind != expr.IntegerValue {
			return expr.OrderedOutcome{}
		}
	}
	return outcome
}

func replayOrderedNumericStatement(operands []ExprCertificate, text string, sources []string, destination string, target source.VariableShapeCapability, statement uint32) expr.OrderedOutcome {
	if len(sources) != len(operands) {
		return expr.OrderedOutcome{}
	}
	first := operands[0]
	digest, identity, bound := numericEvaluationContext(first, statement)
	if !bound {
		return expr.OrderedOutcome{}
	}
	if destination != "" {
		name, valid := first.NamePolicy.Normalize(policy.NameVariables, destination)
		if !valid || !target.IsNumericScalar() || target.IsConstant() ||
			!target.ValidFor(first.FunctionOwner, name, first.NamePolicy.Revision(), first.SyntaxPolicy.Revision(), first.Profile) ||
			digest != target.CatalogDigest() || identity != target.FunctionIdentity() {
			return expr.OrderedOutcome{}
		}
	}
	for i, operand := range operands {
		if operand.EvaluationSources == nil || operand.FunctionOwner != first.FunctionOwner || operand.Profile != first.Profile ||
			operand.SyntaxPolicy.Revision() != first.SyntaxPolicy.Revision() || operand.NamePolicy.Revision() != first.NamePolicy.Revision() {
			return expr.OrderedOutcome{}
		}
		operandText, found := operand.EvaluationSources.LookupEvaluationSource(statement)
		operandDigest, operandIdentity, bound := numericEvaluationContext(operand, statement)
		if !found || !bound || operandDigest != digest || operandIdentity != identity || operandText != text ||
			syntax.TrimSpace(sources[i], first.SyntaxPolicy) != syntax.TrimSpace(operand.Source, first.SyntaxPolicy) {
			return expr.OrderedOutcome{}
		}
	}
	command, _ := sourceCommandWithPolicy(text, first.SyntaxPolicy)
	if contracts.ExecutionFor(command).Numeric == contracts.NumericBitArguments {
		return expr.ReplayOrderedBitOperands(operands, destination, command)
	}
	return expr.ReplayOrderedNumericSequence(operands)
}

func numericEvaluationContext(c ExprCertificate, statement uint32) (string, string, bool) {
	context, ok := c.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return "", "", false
	}
	digest, identity, known := context.LookupEvaluationContext(statement)
	return digest, identity, known && digest != "" && identity != ""
}
