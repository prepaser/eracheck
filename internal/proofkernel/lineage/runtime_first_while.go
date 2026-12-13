package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func FirstControlZero(cfg CFGCertificate, at int, statement uint64) contracts.Operation {
	if at < 0 || at >= len(cfg.Nodes) {
		return contracts.OpUnknown
	}
	command, _ := sourceCommandWithPolicy(cfg.Nodes[at].Source, cfg.SyntaxPolicy)
	operation := contracts.ExecutionFor(command).Operation
	var valid bool
	switch operation {
	case contracts.OpCase:
		valid = certifiesFirstCaseDivisionZero(cfg, at, statement)
	case contracts.OpRepeat:
		valid = certifiesFirstLoopZero(cfg, at, statement, "REPEAT", "REND")
	case contracts.OpFor:
		valid = certifiesFirstLoopZero(cfg, at, statement, "FOR", "NEXT")
	case contracts.OpWhile:
		valid = certifiesFirstLoopZero(cfg, at, statement, "WHILE", "WEND")
	}
	if !valid {
		return contracts.OpUnknown
	}
	return operation
}

func certifiesFirstLoopZero(cfg CFGCertificate, at int, statement uint64, header, closing string) bool {
	ref, values, ok := firstLoopEntry(cfg, at, statement, header, closing)
	if !ok {
		return false
	}
	if header == "REPEAT" {
		return firstRepeatMutationZero(ref, values, cfg.NamePolicy)
	}
	return firstSourceDivisionZero(ref, values, cfg.NamePolicy)
}

func FirstWhileEntryFacts(cfg CFGCertificate, at int, statement uint64) (map[string]int, bool) {
	_, values, ok := firstLoopEntry(cfg, at, statement, "WHILE", "WEND")
	return values, ok
}

func firstLoopEntry(cfg CFGCertificate, at int, statement uint64, header, closing string) (syntax.Ref, map[string]int, bool) {
	if cfg.Authority == nil || !cfg.Authority.Valid() || !runtimeCFGStatementMatches(cfg, at) {
		return syntax.Ref{}, nil, false
	}
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || !view.complete || at < 0 || at >= len(cfg.Nodes) {
		return syntax.Ref{}, nil, false
	}
	index, found := view.statements[statement]
	if !found || index < 0 || index >= len(view.function.CFG.Nodes) {
		return syntax.Ref{}, nil, false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	if !(count == len(view.executable) && at < count && view.executable[at] == index || count == len(view.function.CFG.Nodes) && at == index) {
		return syntax.Ref{}, nil, false
	}
	command, operand := sourceCommandWithPolicy(view.function.CFG.Nodes[index].Source, cfg.SyntaxPolicy)
	if command != header {
		return syntax.Ref{}, nil, false
	}
	depth, end := 0, -1
	for position := index; position < len(view.function.CFG.Nodes); position++ {
		current, _ := sourceCommandWithPolicy(view.function.CFG.Nodes[position].Source, cfg.SyntaxPolicy)
		if current == header {
			depth++
		} else if current == closing {
			depth--
			if depth == 0 {
				end = position
				break
			}
		}
	}
	if end < 0 || engine.SourceProjectionHasOutsideEntry(view.function.CFG, index, end) {
		return syntax.Ref{}, nil, false
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return syntax.Ref{}, nil, false
	}
	values := make(map[string]int)
	for _, line := range view.function.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return syntax.Ref{}, nil, false
		}
		if line.ID == statement {
			if header == "FOR" {
				parts, valid := syntax.SplitTopLevel(operand)
				if !valid || len(parts) < 3 || len(parts) > 4 || !firstForTargetConstructs(cfg, owner, parts[0]) {
					return syntax.Ref{}, nil, false
				}
				for _, part := range parts[2:] {
					if _, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err != nil {
						return syntax.Ref{}, nil, false
					}
				}
				steps, valid := contracts.GuardedOperandSteps(contracts.OpFor, len(parts))
				if !valid || len(steps) == 0 || steps[0].Role != contracts.OperandValue {
					return syntax.Ref{}, nil, false
				}
				operand = parts[steps[0].Index]
			}
			ref, parsed := syntax.ParseExecution(syntax.NewArena(), operand, cfg.NamePolicy, cfg.SyntaxPolicy)
			if !parsed {
				return syntax.Ref{}, nil, false
			}
			return ref, values, cfg.Authority.Valid()
		}
		source := trimSyntaxSpace(line.Source, cfg.SyntaxPolicy)
		if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") || strings.HasPrefix(source, "#") {
			continue
		}
		command, arguments := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
		if command == "PRINTL" && !strings.ContainsAny(arguments, "{%") && !strings.Contains(arguments, `\@`) {
			continue
		}
		if command == "SKIPDISP" {
			if _, err := strconv.ParseInt(strings.TrimSpace(arguments), 10, 64); err == nil {
				continue
			}
			return syntax.Ref{}, nil, false
		}
		left, right, operator, assigned := summarySourceAssignmentParts(source)
		if !assigned || operator != "=" {
			return syntax.Ref{}, nil, false
		}
		name, known := cfg.NamePolicy.Normalize(NameVariables, strings.TrimSpace(left))
		integer, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64)
		if header == "REPEAT" && known && name == "COUNT" && err == nil {
			continue
		}
		if !known || name == "" || err != nil || !constructionLocalVariable(cfg, owner, name) && !constructionGlobalVariable(cfg, owner, name) {
			return syntax.Ref{}, nil, false
		}
		values[name] = int(integer)
	}
	return syntax.Ref{}, nil, false
}

func firstForTargetConstructs(cfg CFGCertificate, owner, source string) bool {
	target, ok := syntax.ParseExecution(syntax.NewArena(), source, cfg.NamePolicy, cfg.SyntaxPolicy)
	if !ok || target.Kind() != syntax.Identifier && target.Kind() != syntax.Array {
		return false
	}
	if target.Kind() == syntax.Identifier {
		return constructionLocalVariable(cfg, owner, target.Symbol())
	}
	catalog := cfg.Authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, owner, target.Symbol())
	if len(declarations) != 1 || int(target.Node().Count) != len(declarations[0].Dimensions) {
		return false
	}
	declaration := declarations[0]
	command, operands := sourceCommandWithPolicy(declaration.Source, cfg.SyntaxPolicy)
	if declaration.Ambiguous || declaration.StringType || declaration.CharacterData || command != "#DIM" {
		return false
	}
	head, _, _ := strings.Cut(operands, ",")
	for field := range strings.FieldsSeq(head) {
		if strings.EqualFold(field, "REF") || strings.EqualFold(field, "CONST") || strings.EqualFold(field, "CHARADATA") {
			return false
		}
	}
	for i, dimension := range declarations[0].Dimensions {
		selector := target.Arg(i)
		if selector.Kind() == syntax.Identifier && (constructionLocalVariable(cfg, owner, selector.Symbol()) || constructionGlobalVariable(cfg, owner, selector.Symbol())) {
			continue
		}
		if selector.Kind() != syntax.Integer || selector.Value() < 0 || selector.Value() >= dimension {
			return false
		}
	}
	return true
}

func firstRepeatMutationZero(expression syntax.Ref, values map[string]int, policy NamePolicy) bool {
	if !expression.Valid() || expression.Node().Kind != syntax.Binary {
		return false
	}
	switch expression.Symbol() {
	case "+", "-", "*", "==", "!=", "<>", "<", "<=", ">", ">=":
	default:
		return false
	}
	root := expression.Node()
	left, right := expression.Child(root.Left), expression.Child(root.Right)
	if !left.Valid() || left.Node().Kind != syntax.Unary || !right.Valid() || right.Node().Kind != syntax.Binary {
		return false
	}
	delta := 0
	switch left.Symbol() {
	case "++", "++post":
		delta = 1
	case "--", "--post":
		delta = -1
	default:
		return false
	}
	target := left.Child(left.Node().Left)
	if !target.Valid() || target.Node().Kind != syntax.Identifier {
		return false
	}
	name, known := policy.Normalize(NameVariables, target.Symbol())
	previous, found := values[name]
	if !known || !found || name == "COUNT" || previous != -delta {
		return false
	}
	if right.Symbol() != "/" && right.Symbol() != "%" {
		return false
	}
	dividend := right.Child(right.Node().Left)
	divisor := right.Child(right.Node().Right)
	if !dividend.Valid() || dividend.Node().Kind != syntax.Integer || !divisor.Valid() || divisor.Node().Kind != syntax.Identifier {
		return false
	}
	return policy.Equal(NameVariables, divisor.Symbol(), target.Symbol())
}
