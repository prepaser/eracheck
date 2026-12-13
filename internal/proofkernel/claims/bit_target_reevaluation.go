package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// CertifiesBitTargetReevaluation binds one selector execution to the command
// source and replays earlier reads and writes of the same scalar selector.
func CertifiesBitTargetReevaluation(target, index ExprCertificate, bits []ExprCertificate, statement uint32, ordinal, limit int, array string) (Value, bool) {
	if ordinal < 1 || limit < 1 || array == "" || target.EvaluationSources == nil || target.Source == "" || index.Source == "" {
		return Unknown(), false
	}
	source, ok := target.EvaluationSources.LookupEvaluationSource(statement)
	if !ok || source == "" {
		return Unknown(), false
	}
	command, rest := sourceCommandWithPolicy(source, target.SyntaxPolicy)
	if command != "SETBIT" && command != "CLEARBIT" && command != "INVERTBIT" {
		return Unknown(), false
	}
	args, ok := syntax.SplitTopLevel(rest)
	if !ok || len(args) < 2 || len(bits) != len(args)-1 || ordinal > 2*len(bits) || strings.TrimSpace(args[0]) != strings.TrimSpace(target.Source) {
		return Unknown(), false
	}
	parsed, ok := syntax.ParseExecution(syntax.NewArena(), args[0], target.NamePolicy, target.SyntaxPolicy)
	if !ok || parsed.Kind() != syntax.Array || !target.NamePolicy.Equal(NameVariables, parsed.Symbol(), array) ||
		int(parsed.Node().Count) != 1 || !expr.MatchSourceExpressionRef(parsed.Arg(0), index, index.Root) {
		return Unknown(), false
	}
	if index.Root == 0 || int(index.Root) >= len(index.Nodes) || !VerifySourceExpression(index.Source, index) {
		return Unknown(), false
	}
	unary := index.Nodes[index.Root]
	if unary.Kind != ExprUnary || unary.Left == 0 || int(unary.Left) >= len(index.Nodes) || index.Nodes[unary.Left].Kind != ExprFact {
		return Unknown(), false
	}
	selectorName := index.Nodes[unary.Left].Symbol
	delta := 1
	switch unary.Symbol {
	case "++", "++post":
	case "--", "--post":
		delta = -1
	default:
		return Unknown(), false
	}
	first, valid := expr.CertifiesScalarIncrement(index)
	if !valid || !first.Constant() || !expr.CertificatePrefixCompletes(index, index.Root) {
		return Unknown(), false
	}
	initial := first.Min
	if unary.Symbol == "++" || unary.Symbol == "--" {
		initial, valid = value.CheckedAdd(initial, -delta)
		if !valid {
			return Unknown(), false
		}
	}
	selectorValue := initial
	for i, bit := range bits {
		if strings.TrimSpace(args[i+1]) != strings.TrimSpace(bit.Source) || bit.Root == 0 || int(bit.Root) >= len(bit.Nodes) {
			return Unknown(), false
		}
		node := bit.Nodes[bit.Root]
		if node.Kind == ExprFact && target.NamePolicy.Equal(NameVariables, node.Symbol, array) {
			return Unknown(), false
		}
		if !expr.BitOperandConstructionSafe(bit) {
			return Unknown(), false
		}
		if 2*i >= ordinal {
			continue
		}
		bitValue, valid := expr.CertifiesStableBitOperand(bit)
		if !valid {
			return Unknown(), false
		}
		if node.Kind == ExprFact && target.NamePolicy.Equal(NameVariables, node.Symbol, selectorName) {
			bitValue = Constant(selectorValue)
		}
		if bitValue.Min < 0 || bitValue.Max >= 64 {
			return Unknown(), false
		}
		if 2*(i+1) < ordinal {
			selectorValue, valid = value.CheckedAdd(selectorValue, delta)
			if valid {
				selectorValue, valid = value.CheckedAdd(selectorValue, delta)
			}
			if !valid {
				return Unknown(), false
			}
		}
	}
	current := first.Min
	for access := 1; access < ordinal; access++ {
		if current < 0 || current >= limit {
			return Unknown(), false
		}
		current, valid = value.CheckedAdd(current, delta)
		if !valid {
			return Unknown(), false
		}
	}
	return Constant(current), true
}
