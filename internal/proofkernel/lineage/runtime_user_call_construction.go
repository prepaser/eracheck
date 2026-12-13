package lineage

import (
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesUserCallConstructionZero(cfg CFGCertificate, at int, statement uint64, shadow *proofsource.FunctionShadowAuthority) bool {
	if cfg.Authority == nil || !cfg.Authority.Valid() || shadow == nil || !proofFunctionShadowCompatible(cfg, shadow) ||
		at < 0 || at >= len(cfg.Nodes) || !runtimeCFGStatementMatches(cfg, at) {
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
	command, operands := sourceCommandWithPolicy(cfg.Nodes[at].Source, cfg.SyntaxPolicy)
	if !valueOutput(command) {
		return false
	}
	parts, ok := syntax.SplitTopLevel(operands)
	if !ok || len(parts) == 0 {
		return false
	}
	found := false
	for _, part := range parts {
		ref, valid := syntax.Parse(syntax.NewArena(), part, cfg.NamePolicy, cfg.SyntaxPolicy)
		if !valid {
			return false
		}
		switch ref.Kind() {
		case syntax.Integer:
		case syntax.Unary:
			op := ref.Symbol()
			target := ref.Child(ref.Node().Left)
			if (op != "++" && op != "--" && op != "++post" && op != "--post") || target.Kind() != syntax.Identifier ||
				!constructionLocalVariable(cfg, owner, target.Symbol()) {
				return false
			}
		case syntax.Call:
			if found || !userCallConstructionZero(cfg, ref, shadow) {
				return false
			}
			found = true
		default:
			return false
		}
	}
	return found && cfg.Authority.Valid()
}

func userCallConstructionZero(cfg CFGCertificate, call syntax.Ref, shadow *proofsource.FunctionShadowAuthority) bool {
	name, ok := cfg.NamePolicy.Normalize(NameFunctions, call.Symbol())
	if !ok || !shadow.Shadows(name, cfg.NamePolicy) || call.Node().Count != 1 {
		return false
	}
	if len(LookupVerifierContracts(name, VerifierMethodKind)) != 0 && !cfg.NamePolicy.Equal(NameFunctions, name, "RAND") {
		return false
	}
	kinds, method, ok := engine.SourceCallSignature(cfg.Authority, name)
	if !ok || !method || len(kinds) != 1 || kinds[0] != IntegerValue {
		return false
	}
	arg := call.Arg(0)
	if arg.Kind() != syntax.Binary || arg.Symbol() != "/" && arg.Symbol() != "%" {
		return false
	}
	left, right := arg.Child(arg.Node().Left), arg.Child(arg.Node().Right)
	return left.Kind() == syntax.Integer && right.Kind() == syntax.Integer && right.Value() == 0
}
