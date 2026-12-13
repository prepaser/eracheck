package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func CertifiesCVarSetIndexOccurrence(target, index ExprCertificate, selectors []ExprCertificate, statement uint32, owner, name string, size, resolved int, shape source.VariableShapeCapability, hasShape bool, declaration source.ArrayDeclarationWitness, sizes VariableSizeCatalog, count lineage.RuntimeFactLineageWitness, authority *graph.CFGAuthority) bool {
	if statement == 0 || owner == "" || authority == nil || !authority.Valid() || size <= 0 || resolved >= 0 && resolved < size ||
		authority.PolicyRevision() != target.NamePolicy.Revision() || authority.Profile() != target.Profile ||
		!authority.SyntaxMatches(target.SyntaxPolicy) ||
		!expr.VerifySourceExpression(target.Source, target) || !expr.VerifySourceExpression(index.Source, index) ||
		!expr.CertifiesExpressionConstruction(target) || !expr.CertifiesExpressionConstruction(index) || !expr.CertificatePrefixCompletes(index, index.Root) {
		return false
	}
	if target.Root == 0 || int(target.Root) >= len(target.Nodes) {
		return false
	}
	variable := target.Nodes[target.Root]
	if variable.Kind != expr.ExprFact && variable.Kind != expr.ExprArray || !target.NamePolicy.Equal(NameVariables, variable.Symbol, name) {
		return false
	}
	indexValue, valid := expr.Verify(index)
	if !valid || indexValue.Kind != expr.StringValue && (!indexValue.Constant() || indexValue.Min != resolved) {
		return false
	}
	targetSelectors, valid := nodeArgs(target, variable)
	if variable.Kind == expr.ExprFact {
		targetSelectors, valid = nil, true
	}
	if !valid || len(targetSelectors) != len(selectors) {
		return false
	}
	for i, selector := range selectors {
		if !sameCertificateExpressionAcross(target, targetSelectors[i], selector, selector.Root) || !expr.CertifiesExpressionConstruction(selector) {
			return false
		}
		if expr.ExpressionContainsStatefulCall(selector, selector.Root) {
			value, ok := expr.CertifiesScalarIncrement(selector)
			if !ok || !value.Constant() {
				return false
			}
			root := selector.Nodes[selector.Root]
			if root.Left == 0 || int(root.Left) >= len(selector.Nodes) || index.Root == 0 || int(index.Root) >= len(index.Nodes) {
				return false
			}
			updated := selector.Nodes[root.Left]
			current := index.Nodes[index.Root]
			if current.Kind == expr.ExprInteger || current.Kind == expr.ExprString {
				continue
			}
			if current.Kind != expr.ExprFact || !target.NamePolicy.Equal(NameVariables, current.Symbol, updated.Symbol) {
				return false
			}
			post := value.Min
			switch root.Symbol {
			case "++post":
				post++
			case "--post":
				post--
			}
			if !indexValue.Constant() || indexValue.Min != post {
				return false
			}
		} else if _, ok := expr.Verify(selector); !ok || !expr.CertificatePrefixCompletes(selector, selector.Root) {
			return false
		}
	}
	if target.EvaluationSources == nil {
		return false
	}
	context, ok := target.EvaluationSources.(expr.EvaluationContextReader)
	if !ok {
		return false
	}
	digest, identity, ok := context.LookupEvaluationContext(statement)
	if !ok || digest != authority.SourceDigest() {
		return false
	}
	if hasShape {
		if !shape.ValidFor(owner, name, target.NamePolicy.Revision(), target.SyntaxPolicy.Revision(), target.Profile) ||
			shape.IsConstant() || shape.CatalogDigest() != digest || identity != shape.FunctionIdentity() ||
			!source.CertifiesArrayValueDeclaration(declaration, target.NamePolicy) || !declaration.CharacterData ||
			len(declaration.Dimensions) != 1 || declaration.Dimensions[0] != size ||
			!target.NamePolicy.Equal(NameVariables, declaration.Name, name) || declaration.SourceAuthority == nil ||
			!declaration.SourceAuthority.ValidConsumer(owner, declaration) {
			return false
		}
	} else {
		rank, character := expr.RuntimeCharacterVariableRankWithPolicy(name, target.NamePolicy)
		if !character || rank != 1 || !certifiesCVarSetSystemSize(name, size, target.NamePolicy, sizes) {
			return false
		}
		function, found := engine.CurrentSourceFunction(authority, owner)
		if !found {
			function, found = engine.CurrentSourceEvent(authority, owner, identity)
		}
		if !found || function.CFG.FunctionIdentity != identity {
			return false
		}
	}
	text, ok := target.EvaluationSources.LookupEvaluationSource(statement)
	if !ok {
		return false
	}
	if count.CFG.Authority != authority || count.CFG.FunctionIdentity != identity || count.CFG.Profile != target.Profile ||
		count.CFG.NamePolicy.Revision() != target.NamePolicy.Revision() || count.CFG.SyntaxPolicy.Revision() != target.SyntaxPolicy.Revision() ||
		count.Node < 0 || count.Node >= len(count.CFG.Nodes) || strings.TrimSpace(count.CFG.Nodes[count.Node].Source) != strings.TrimSpace(text) ||
		!target.NamePolicy.Equal(NameVariables, count.Fact, "CHARANUM") || !count.Value.Constant() || count.Value.Min <= 0 ||
		!lineage.VerifyRuntimeFactLineage(count) {
		return false
	}
	command, raw := cfg.CommandWithPolicy(syntax.TrimSpace(text, target.SyntaxPolicy), target.SyntaxPolicy)
	args, ok := syntax.SplitTopLevel(raw)
	if !ok || command != "CVARSET" || len(args) < 2 || syntax.TrimSpace(args[0], target.SyntaxPolicy) != syntax.TrimSpace(target.Source, target.SyntaxPolicy) ||
		syntax.TrimSpace(args[1], target.SyntaxPolicy) != syntax.TrimSpace(index.Source, target.SyntaxPolicy) {
		return false
	}
	catalog := authority.Catalog()
	if catalog == nil {
		return false
	}
	snapshot, found := catalog.InspectFunctionSnapshot(owner)
	if !found || !snapshot.Valid() {
		snapshot, found = catalog.InspectEventStatementSnapshot(owner, uint64(statement))
	}
	if !found || !snapshot.Valid() {
		return false
	}
	line, present := snapshot.Statement(uint64(statement))
	return present && line.Active && !line.Ambiguous && line.ConditionalDepth == 0 && strings.TrimSpace(line.Text) == strings.TrimSpace(text)
}

func certifiesCVarSetSystemSize(name string, size int, names NamePolicy, catalog VariableSizeCatalog) bool {
	if CertifiesGeneratedArrayIndexDeclaration(name, 0, size, names, catalog) {
		return true
	}
	name, ok := names.Normalize(NameVariables, name)
	if !ok || !catalog.availability || !catalog.boundsKnown || catalog.unavailable[name] {
		return false
	}
	if _, explicit := catalog.bounds[name]; explicit {
		return false
	}
	table := name
	switch name {
	case "MAXBASE", "DOWNBASE":
		table = "BASE"
	case "PALAM", "JUEL", "GOTJUEL", "CUP", "CDOWN":
		table = "PALAM"
	case "NOWEX":
		table = "EX"
	}
	if catalog.unavailable[table+"NAME"] {
		return false
	}
	if _, explicit := catalog.bounds[table+"NAME"]; explicit {
		return false
	}
	switch name {
	case "CFLAG", "TALENT":
		return size == 1000
	case "JUEL", "GOTJUEL":
		return size == 200
	default:
		return size == 100
	}
}
