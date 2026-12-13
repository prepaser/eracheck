package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func runtimeTerminalOutputPreserves(w RuntimeStatementPreservationWitness) bool {
	input := w.TerminalOutputDivisor
	if input == nil || w.outputCFG == nil || w.Authority == nil || !w.Authority.Valid() ||
		input.Node != w.SourceNode || input.Value != Constant(0) || !sameRuntimeCFGSource(*w.outputCFG, input.CFG) ||
		!simpleNestedDeclaration(input.Fact, w.Declarations, w.NamePolicy, w.SyntaxPolicy, false) {
		return false
	}
	command, raw := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	var args []string
	switch {
	case valueOutput(command):
		var ok bool
		args, ok = syntax.SplitTopLevel(raw)
		if !ok || len(args) != 2 {
			return false
		}
		if method, fields, ok := sourceFormattedIncrementCall(args[0], w.NamePolicy, w.SyntaxPolicy); ok && method == "STRLENS" {
			if w.FunctionShadowAuthority == nil || !w.FunctionShadowAuthority.ValidFor(w.NamePolicy) || w.FunctionShadowAuthority.Shadows(method, w.NamePolicy) {
				return false
			}
			contract, available := verifierContractForCall(method, VerifierMethodKind, w.Profile, 1)
			formatted := trimSyntaxSpace(fields[0], w.SyntaxPolicy)
			if !available || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" ||
				!strings.HasPrefix(formatted, `@"{`) || !strings.HasSuffix(formatted, `}"`) {
				return false
			}
			args[0] = formatted[3 : len(formatted)-2]
		}
	case formattedOutput(command):
		text := trimSyntaxSpace(raw, w.SyntaxPolicy)
		if len(text) < 5 || text[0] != '{' || text[len(text)-1] != '}' {
			return false
		}
		left, right, found := strings.Cut(text[1:len(text)-1], "}{")
		if !found {
			return false
		}
		args = []string{left, right}
	default:
		return false
	}
	argc := len(args)
	if formattedOutput(command) {
		argc = 1
	}
	if !outputCommandAvailable(command, w.Profile, argc) {
		return false
	}
	first := withSourceExpressionNamePolicy(args[0], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceUnary {
			return false
		}
		switch expression.symbol() {
		case "++", "--", "++post", "--post":
		default:
			return false
		}
		target := expression.child(node.left)
		return target.valid() && target.node().kind == sourceIdentifier &&
			w.NamePolicy.Equal(NameVariables, target.symbol(), w.Fact) &&
			simpleNestedDeclaration(target.symbol(), w.Declarations, w.NamePolicy, w.SyntaxPolicy, false)
	})
	if !first {
		return false
	}
	second := withSourceExpressionNamePolicy(args[1], w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceBinary || expression.symbol() != "/" && expression.symbol() != "%" {
			return false
		}
		left, right := expression.child(node.left), expression.child(node.right)
		return left.valid() && left.node().kind == sourceInteger && right.valid() && right.node().kind == sourceIdentifier &&
			w.NamePolicy.Equal(NameVariables, right.symbol(), input.Fact) && !w.NamePolicy.Equal(NameVariables, right.symbol(), w.Fact)
	})
	return second && VerifyRuntimeFactLineage(*input)
}
