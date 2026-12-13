package lineage

import (
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesConstructionZero(cfg CFGCertificate, at int, statement uint64, shadow *proofsource.FunctionShadowAuthority) bool {
	if cfg.Profile != EngineEmueraEM || cfg.Authority == nil || shadow == nil ||
		!proofFunctionShadowCompatible(cfg, shadow) || !runtimeCFGStatementMatches(cfg, at) {
		return false
	}
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || !view.complete {
		return false
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	index, present := view.statements[statement]
	if !present || index < 0 || at >= count ||
		!(count == len(view.executable) && view.executable[at] == index || count == len(view.function.CFG.Nodes) && at == index) {
		return false
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return false
	}
	values := make(map[string]int)
	writes := make(map[string]int)
	lastOtherWrite := -1
	found := false
	for position, line := range view.function.SourceLines {
		if !line.Active {
			continue
		}
		if found {
			break
		}
		if line.Ambiguous {
			return false
		}
		source := trimSyntaxSpace(line.Source, cfg.SyntaxPolicy)
		if line.ID == statement {
			if !constructionZeroCall(cfg, owner, source, values, writes, lastOtherWrite, shadow) {
				return false
			}
			found = true
			continue
		}
		if strings.HasPrefix(source, "$") {
			return false
		}
		if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") || strings.HasPrefix(source, "#") {
			continue
		}
		command, operands := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
		if command == "SKIPDISP" {
			if _, err := strconv.ParseInt(strings.TrimSpace(operands), 10, 64); err != nil {
				return false
			}
			continue
		}
		left, right, operator, assignment := summarySourceAssignmentParts(source)
		if !assignment || operator != "=" || !withSourceExpressionNamePolicy(left, cfg.NamePolicy, cfg.SyntaxPolicy, func(expression summaryExprRef) bool {
			return expression.node().kind == sourceIdentifier
		}) {
			return false
		}
		name, known := cfg.NamePolicy.Normalize(NameVariables, strings.TrimSpace(left))
		value, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64)
		if !known || name == "" || err != nil {
			return false
		}
		if !constructionLocalVariable(cfg, owner, name) {
			if !constructionGlobalVariable(cfg, owner, name) {
				return false
			}
			lastOtherWrite = position
			continue
		}
		values[name] = int(value)
		writes[name] = position
	}
	catalog := cfg.Authority.Catalog()
	return found && cfg.Authority.Valid() && catalog != nil && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func constructionGlobalVariable(cfg CFGCertificate, owner, name string) bool {
	catalog := cfg.Authority.Catalog()
	if catalog == nil || len(catalog.SourceDeclarations(proofsource.DeclarationArray, owner, name)) != 0 {
		return false
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", name)
	if len(declarations) != 1 {
		return false
	}
	return constructionWritableNumeric(declarations[0], cfg.SyntaxPolicy)
}

func constructionLocalVariable(cfg CFGCertificate, owner, name string) bool {
	catalog := cfg.Authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, owner, name)
	if len(declarations) != 1 {
		return false
	}
	return constructionWritableNumeric(declarations[0], cfg.SyntaxPolicy)
}

func constructionWritableNumeric(declaration proofsource.Declaration, policy SyntaxPolicy) bool {
	if declaration.Ambiguous || declaration.StringType || declaration.CharacterData || len(declaration.Dimensions) != 1 || declaration.Dimensions[0] < 1 {
		return false
	}
	command, operands := sourceCommandWithPolicy(declaration.Source, policy)
	if command != "#DIM" {
		return false
	}
	head, _, _ := strings.Cut(operands, ",")
	for field := range strings.FieldsSeq(head) {
		if strings.EqualFold(field, "REF") || strings.EqualFold(field, "CONST") || strings.EqualFold(field, "CHARADATA") {
			return false
		}
	}
	return true
}

func constructionZeroCall(cfg CFGCertificate, owner, source string, values, writes map[string]int, lastOtherWrite int, shadow *proofsource.FunctionShadowAuthority) bool {
	command, operands := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
	expression := operands
	if command == "REPLACE" {
		expression = "REPLACE(" + operands + ")"
	} else if !valueOutput(command) && !stringOutput(command) {
		return false
	}
	call, ok := syntax.Parse(syntax.NewArena(), expression, cfg.NamePolicy, cfg.SyntaxPolicy)
	if !ok || call.Kind() != syntax.Call {
		return false
	}
	name := key(call.Symbol())
	if !cfg.NamePolicy.Equal(NameFunctions, call.Symbol(), name) || shadow.Shadows(name, cfg.NamePolicy) {
		return false
	}
	mode := -1
	switch name {
	case "REPLACE":
		if !stringOutput(command) && command != "REPLACE" || call.Node().Count != 4 || call.Arg(0).Kind() != syntax.String || call.Arg(1).Kind() != syntax.String || call.Arg(2).Kind() != syntax.String {
			return false
		}
		mode = 3
	case "GETNUM", "ERDNAME":
		if name == "GETNUM" && !valueOutput(command) || name == "ERDNAME" && !stringOutput(command) ||
			call.Node().Count != 3 || call.Arg(0).Kind() != syntax.Identifier ||
			name == "GETNUM" && call.Arg(1).Kind() != syntax.String ||
			name == "ERDNAME" && call.Arg(1).Kind() != syntax.Integer ||
			!constructionLocalVariable(cfg, owner, call.Arg(0).Symbol()) {
			return false
		}
		mode = 2
	default:
		return false
	}
	if _, ok := verifierContractForCall(name, VerifierMethodKind, cfg.Profile, int(call.Node().Count)); !ok {
		return false
	}
	arg := call.Arg(mode)
	if arg.Kind() != syntax.Binary || arg.Symbol() != "/" && arg.Symbol() != "%" {
		return false
	}
	left, right := arg.Child(arg.Node().Left), arg.Child(arg.Node().Right)
	if left.Kind() != syntax.Integer || !constructionArithmetic(right) {
		return false
	}
	if lastOtherWrite >= 0 && !constructionWrittenAfter(right, writes, lastOtherWrite, cfg.NamePolicy) {
		return false
	}
	value, status := syntax.EvaluateConstant(right, values, cfg.NamePolicy)
	return status == syntax.ConstantKnown && value == Constant(0)
}

func constructionWrittenAfter(expression syntax.Ref, writes map[string]int, previous int, names NamePolicy) bool {
	found := false
	var visit func(syntax.Ref) bool
	visit = func(expression syntax.Ref) bool {
		switch expression.Kind() {
		case syntax.Identifier:
			name, ok := names.Normalize(NameVariables, expression.Symbol())
			position, written := writes[name]
			found = true
			return ok && written && position > previous
		case syntax.Unary:
			return visit(expression.Child(expression.Node().Left))
		case syntax.Binary:
			return visit(expression.Child(expression.Node().Left)) && visit(expression.Child(expression.Node().Right))
		default:
			return expression.Kind() == syntax.Integer
		}
	}
	return visit(expression) && found
}

func constructionArithmetic(expression syntax.Ref) bool {
	switch expression.Kind() {
	case syntax.Integer, syntax.Identifier:
		return true
	case syntax.Unary:
		return (expression.Symbol() == "+" || expression.Symbol() == "-") && constructionArithmetic(expression.Child(expression.Node().Left))
	case syntax.Binary:
		switch expression.Symbol() {
		case "+", "-", "*", "/", "%":
			return constructionArithmetic(expression.Child(expression.Node().Left)) && constructionArithmetic(expression.Child(expression.Node().Right))
		}
	}
	return false
}
