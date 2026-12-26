package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// A linear step preserves ordinary storage except for Fact. An unknown value
// kills that destination. Follows excludes paths that bypass a potential write.
type LinearFactStep struct {
	Follows   bool
	Preserves bool
	Fact      string
	Value     Value
}

func LinearFactSteps(cfg CFGCertificate) []LinearFactStep {
	if cfg.Authority == nil || !runtimeCFGSourceMatches(cfg) {
		return nil
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return nil
	}
	shapes, ok := cfg.Authority.VariableShapes()
	if !ok {
		return nil
	}
	graph := runtimeFactGraph(cfg)
	if graph.compiled == nil {
		return nil
	}
	steps := make([]LinearFactStep, len(cfg.Nodes))
	lastChange := -1
	for i, node := range cfg.Nodes {
		if i >= len(graph.reachable) || !graph.reachable[i] {
			continue
		}
		parents := graph.predecessors(i)
		step := &steps[i]
		// Forward edges may skip read-only statements, but never a write.
		step.Follows = len(parents) > 0
		for _, parent := range parents {
			if int(parent) < lastChange || int(parent) >= i {
				step.Follows = false
				break
			}
		}
		command, operands := sourceCommandWithPolicy(node.Source, cfg.SyntaxPolicy)
		if runtimeStatementCommand(command) {
			step.Preserves = preservesOrdinaryStorage(cfg, command, operands)
		} else {
			step.Fact, step.Value = linearFactWrite(cfg, owner, shapes, node.Source)
			step.Preserves = step.Fact != ""
		}
		if !step.Follows || !step.Preserves || step.Fact != "" {
			lastChange = i
		}
	}
	return steps
}

func preservesOrdinaryStorage(cfg CFGCertificate, command, operands string) bool {
	switch command {
	case "IF", "ELSEIF", "SIF":
		return application.ReadOnlyExpression(operands, cfg.NamePolicy, cfg.SyntaxPolicy)
	case "ELSE", "ENDIF":
		return operands == ""
	}
	plan := contracts.ExecutionFor(command)
	if !plan.DisplayGuard || plan.Call != contracts.CallNone {
		return false
	}
	contract, ok := verifierCommandMetadata(command)
	if !ok || !runtimeOutputContractProves(command, contract) || runtimeEvaluatesSource(command, contract) {
		return false
	}
	switch plan.Operation {
	case contracts.OpPrintPlain, contracts.OpRawLine:
		return true
	case contracts.OpPrintForm:
		return runtimelex.WalkForm(operands, func(part runtimelex.FormPart) bool {
			switch part.Kind {
			case runtimelex.FormLiteral:
				return true
			case runtimelex.FormNumeric, runtimelex.FormString:
				return application.ReadOnlyExpression(part.Text, cfg.NamePolicy, cfg.SyntaxPolicy)
			default:
				return false
			}
		})
	case contracts.OpBuiltin, contracts.OpPrintValue, contracts.OpPrintString, contracts.OpPrintSpecial, contracts.OpNumeric:
		if contract.ArgumentPolicy != "eager" {
			return false
		}
	default:
		return false
	}
	if operands == "" {
		return runtimeStatementArity(contract, 0)
	}
	args, ok := syntax.SplitTopLevel(operands)
	if !ok || !runtimeStatementArity(contract, len(args)) {
		return false
	}
	for _, arg := range args {
		if !application.ReadOnlyExpression(arg, cfg.NamePolicy, cfg.SyntaxPolicy) {
			return false
		}
	}
	return true
}

func linearFactWrite(cfg CFGCertificate, owner string, shapes *proofsource.VariableShapeIndex, source string) (string, Value) {
	left, right, op, ok := syntax.StatementAssignmentParts(source, cfg.SyntaxPolicy)
	if !ok {
		return "", Unknown()
	}
	fact := canonicalRuntimeFactTargetWithPolicy(left, cfg.NamePolicy)
	loc := storage.ParseFact(fact)
	if loc.Base == "" || strings.ContainsAny(loc.Base, "@$") {
		return "", Unknown()
	}
	if _, system := contracts.SystemVariable(loc.Base); system {
		return "", Unknown()
	}
	shape, valid := shapes.LookupAt(owner, loc.Base, cfg.FunctionIdentity)
	if !valid || shape.IsConstant() {
		return "", Unknown()
	}
	catalog := cfg.Authority.Catalog().SourceIndex()
	declarations := catalog.Declarations(proofsource.DeclarationArray, owner, loc.Base)
	if len(declarations) == 0 {
		declarations = catalog.Declarations(proofsource.DeclarationArray, "", loc.Base)
	}
	if len(declarations) != 1 {
		return "", Unknown()
	}
	decl := declarations[0]
	if decl.Ambiguous || decl.CharacterData || len(decl.Dimensions) == 0 {
		return "", Unknown()
	}
	if loc.Array {
		indexes := strings.Split(loc.Indexes, ":")
		if len(indexes) != len(decl.Dimensions) {
			return "", Unknown()
		}
		for axis, raw := range indexes {
			index, err := strconv.Atoi(raw)
			if err != nil || index < 0 || index >= decl.Dimensions[axis] {
				return "", Unknown()
			}
		}
	} else if !shape.IsOrdinaryRankOne() || decl.Dimensions[0] <= 0 {
		return "", Unknown()
	}
	if op != "=" && op != "'=" {
		if op == "++" || op == "--" || application.ReadOnlyExpression(right, cfg.NamePolicy, cfg.SyntaxPolicy) {
			return fact, Unknown()
		}
		return "", Unknown()
	}
	var result Value
	if decl.StringType && op == "=" {
		text, plain := runtimelex.PlainFormText(right)
		if !plain {
			return "", Unknown()
		}
		result = String(text)
	} else {
		result, ok = runtimeFactLiteral(right)
		if !ok || decl.StringType != (result.Kind == StringValue) {
			if application.ReadOnlyExpression(right, cfg.NamePolicy, cfg.SyntaxPolicy) {
				return fact, Unknown()
			}
			return "", Unknown()
		}
	}
	witness := RuntimeFactWitness{Kind: RuntimeFactDirectAssignment, Source: source, Fact: fact, Target: left, Value: result, NamePolicy: cfg.NamePolicy, SyntaxPolicy: cfg.SyntaxPolicy, Declarations: []MutationDeclaration{{Name: loc.Base, Source: decl.Source}}}
	if !VerifyRuntimeFact(witness) {
		return "", Unknown()
	}
	return fact, result
}

// A call may carry all ordinary storage forward only if its certified footprint
// excludes user writes, reference effects and reentry into the caller.
func PreservesOrdinaryVariables(site CallSiteWitness, token SummaryPreservationToken, revision SummarySourceRevision) bool {
	snapshot, ok := token.Snapshot()
	if !ok || snapshot.Effects & ^uint64(summaryEffectEngine) != 0 || snapshot.RefMask != 0 || snapshot.ScopedUnknown ||
		!site.NamePolicy.Equal(NameFunctions, snapshot.Function, site.Target) || site.NamePolicy.Equal(NameFunctions, site.FunctionOwner, site.Target) ||
		!token.ValidForRevision(revision) || !runtimePreservationTokenContextMatches(token, site.Target, site.Profile, true, site.SyntaxPolicy, site.Authority, revision) {
		return false
	}
	for _, write := range snapshot.Mutations {
		if write.Kind != mutation.MutationGlobalElement && write.Kind != mutation.MutationGlobalWhole {
			return false
		}
		if _, system := contracts.SystemVariable(write.Name); !system {
			return false
		}
	}
	return application.VerifyReadOnlyCall(site)
}
