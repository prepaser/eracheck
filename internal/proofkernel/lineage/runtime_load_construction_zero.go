package lineage

import (
	"strconv"
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesLoadConstructionZero(cfg CFGCertificate, at int, statement uint64, shadow *proofsource.FunctionShadowAuthority) bool {
	if cfg.Profile != EngineEmueraEM || cfg.Authority == nil || shadow == nil ||
		!proofFunctionShadowCompatible(cfg, shadow) || !runtimeCFGStatementMatches(cfg, at) {
		return false
	}
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || !view.complete {
		return false
	}
	index, present := view.statements[statement]
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	if !present || index < 0 || at >= count || !(count == len(view.executable) && view.executable[at] == index || count == len(view.function.CFG.Nodes) && at == index) {
		return false
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	catalog := cfg.Authority.Catalog()
	if !ok || catalog == nil || !cfg.Authority.Valid() || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	sourceIndex := catalog.SourceIndex()
	if sourceIndex == nil {
		return false
	}
	functions := sourceIndex.FunctionNames()
	if len(functions) != 1 || !cfg.NamePolicy.Equal(NameFunctions, functions[0], owner) {
		return false
	}
	for _, line := range view.function.SourceLines {
		if !line.Active {
			continue
		}
		if line.Ambiguous {
			return false
		}
		source := trimSyntaxSpace(line.Source, cfg.SyntaxPolicy)
		if line.ID == statement {
			return loadConstructionZeroCall(cfg, owner, source, shadow)
		}
		if strings.HasPrefix(source, "#") {
			if strings.ContainsAny(source, "=()+-*/%") || strings.Count(source, ",") > 1 {
				return false
			}
			continue
		}
		if source == "" || strings.HasPrefix(source, ";") || strings.HasPrefix(source, "@") {
			continue
		}
		command, operands := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
		if command == "SKIPDISP" {
			if _, err := strconv.ParseInt(strings.TrimSpace(operands), 10, 64); err == nil {
				continue
			}
		}
		left, right, operator, assignment := summarySourceAssignmentParts(source)
		if !assignment || operator != "=" {
			return false
		}
		name, known := cfg.NamePolicy.Normalize(NameVariables, strings.TrimSpace(left))
		if _, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64); !known || err != nil || !constructionLocalVariable(cfg, owner, name) {
			return false
		}
	}
	return false
}

func loadConstructionZeroCall(cfg CFGCertificate, owner, source string, shadow *proofsource.FunctionShadowAuthority) bool {
	command, operands := sourceCommandWithPolicy(source, cfg.SyntaxPolicy)
	if !valueOutput(command) || shadow.Shadows("GETNUM", cfg.NamePolicy) {
		return false
	}
	call, ok := syntax.Parse(syntax.NewArena(), operands, cfg.NamePolicy, cfg.SyntaxPolicy)
	if !ok || call.Kind() != syntax.Call || !cfg.NamePolicy.Equal(NameFunctions, call.Symbol(), "GETNUM") || call.Node().Count != 3 ||
		call.Arg(0).Kind() != syntax.Identifier || call.Arg(1).Kind() != syntax.String || !constructionLocalVariable(cfg, owner, call.Arg(0).Symbol()) {
		return false
	}
	if _, ok := verifierContractForCall("GETNUM", VerifierMethodKind, cfg.Profile, 3); !ok {
		return false
	}
	mode := call.Arg(2)
	if mode.Kind() != syntax.Binary || mode.Symbol() != "/" && mode.Symbol() != "%" || mode.Child(mode.Node().Left).Kind() != syntax.Integer {
		return false
	}
	values := make(map[string]int)
	mutated := false
	value, ok := loadConstructionInteger(cfg, owner, mode.Child(mode.Node().Right), values, &mutated)
	return ok && mutated && value == 0
}

func loadConstructionInteger(cfg CFGCertificate, owner string, ref syntax.Ref, values map[string]int, mutated *bool) (int, bool) {
	switch ref.Kind() {
	case syntax.Integer:
		return ref.Value(), true
	case syntax.Identifier:
		name, ok := cfg.NamePolicy.Normalize(NameVariables, ref.Symbol())
		if !ok {
			return 0, false
		}
		if value, exists := values[name]; exists {
			return value, true
		}
		declarations := cfg.Authority.Catalog().SourceDeclarations(proofsource.DeclarationArray, owner, name)
		if len(declarations) != 1 || !constructionWritableNumeric(declarations[0], cfg.SyntaxPolicy) {
			return 0, false
		}
		_, declaration := sourceCommandWithPolicy(declarations[0].Source, cfg.SyntaxPolicy)
		if !cfg.NamePolicy.Equal(NameVariables, strings.TrimSpace(declaration), name) {
			return 0, false
		}
		values[name] = 0
		return 0, true
	case syntax.Unary:
		child := ref.Child(ref.Node().Left)
		value, ok := loadConstructionInteger(cfg, owner, child, values, mutated)
		if !ok {
			return 0, false
		}
		switch ref.Symbol() {
		case "+":
			return value, true
		case "-":
			return -value, true
		case "++", "--", "++post", "--post":
			if child.Kind() != syntax.Identifier {
				return 0, false
			}
			name, valid := cfg.NamePolicy.Normalize(NameVariables, child.Symbol())
			if !valid {
				return 0, false
			}
			delta := 1
			if strings.HasPrefix(ref.Symbol(), "--") {
				delta = -1
			}
			values[name] = value + delta
			*mutated = true
			if strings.HasSuffix(ref.Symbol(), "post") {
				return value, true
			}
			return value + delta, true
		}
	case syntax.Binary:
		left, ok := loadConstructionInteger(cfg, owner, ref.Child(ref.Node().Left), values, mutated)
		if !ok {
			return 0, false
		}
		right, ok := loadConstructionInteger(cfg, owner, ref.Child(ref.Node().Right), values, mutated)
		if !ok {
			return 0, false
		}
		switch ref.Symbol() {
		case "+":
			return left + right, true
		case "-":
			return left - right, true
		case "*":
			return left * right, true
		}
	}
	return 0, false
}
