package proof

import (
	"fmt"
	"slices"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

var arrayCopySystemVariables = pkcontracts.SystemVariableSpecs()

func (c abstractCheckContext) arrayCopyConstructionFailed(node flowcfg.Node, state flowstate.Reader, operands []flowir.OperandIR) bool {
	if len(operands) < 2 || c.runtimeProof == nil || c.result == nil {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	failed := false
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		if c.result.RuntimeChecks[index].ConstructionFailed {
			failed = true
			break
		}
	}
	if !failed {
		return false
	}
	for _, operand := range operands {
		if !operand.Parsed {
			return false
		}
		ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, operand.Source(),
			flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
		if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) arrayCopyFailure(at int, node flowcfg.Node, state flowstate.Reader, operands []flowir.OperandIR) (string, bool) {
	if c.runtimeProof == nil || len(operands) != 2 {
		return "", false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for _, operand := range operands {
		if stringType, known := c.operandStringType(operand, state); known && !stringType ||
			!pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
			return "", false
		}
	}
	profile := flowcertificate.KernelProofProfile(state)
	for i, operand := range operands {
		literal, parsed := operand.Node()
		if parsed && literal.Kind == model.ExprString && !literal.FormattedDynamic() {
			name := operand.Arena.SymbolValue(literal.Symbol())
			if _, message, _ := c.arrayCopyOperandShape(node, name, i, profile); message != "" {
				return message, true
			}
		}
	}
	sequential := cloneSequentialDiagnosticState(state)
	var names [2]string
	for i := range names {
		value, known := c.arrayCopyNameOperand(at, statement, operands[i], sequential)
		if !known || value.Kind != flowvalue.StringValue {
			return "", false
		}
		names[i] = value.Text
	}
	var shapes [2]arrayCopyShape
	for i, name := range names {
		shape, message, known := c.arrayCopyOperandShape(node, name, i, profile)
		if message != "" {
			return message, true
		}
		if !known {
			return "", false
		}
		shapes[i] = shape
	}
	switch {
	case shapes[0].rank != shapes[1].rank:
		return "ARRAYCOPY source and destination ranks differ", true
	case shapes[0].text != shapes[1].text:
		return "ARRAYCOPY source and destination types differ", true
	}
	return "", false
}

func (c abstractCheckContext) arrayCopyOperandShape(node flowcfg.Node, name string, index int, profile pkvalue.EngineProfile) (arrayCopyShape, string, bool) {
	shape, known, absent := c.arrayCopyVariable(node, name, profile)
	role := "source"
	if index == 1 {
		role = "destination"
	}
	switch {
	case absent:
		return shape, fmt.Sprintf("ARRAYCOPY %s names an undeclared variable %q", role, name), true
	case !known:
		return shape, "", false
	case shape.rank == 0:
		return shape, fmt.Sprintf("ARRAYCOPY %s must be an array variable", role), true
	case shape.character:
		return shape, fmt.Sprintf("ARRAYCOPY %s cannot be a character variable", role), true
	case index == 1 && shape.constant:
		return shape, "ARRAYCOPY destination cannot be CONST", true
	}
	return shape, "", true
}

func (c abstractCheckContext) arrayCopyNameOperand(at int, statement model.StatementID, operand flowir.OperandIR, state *sequentialDiagnosticState) (flowvalue.Value, bool) {
	if !floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
		return c.verifiedRuntimeOperand(at, statement, operand, state)
	}
	node, parsed := operand.Node()
	if !parsed || node.Kind != model.ExprConditional {
		return flowvalue.Unknown(), false
	}
	condition := operand.Subexpression(node.Left)
	test, known := c.verifiedSequentialOperand(at, statement, condition, state)
	if !known || !test.IsConstant() {
		return flowvalue.Unknown(), false
	}
	branch := node.Right
	if test.Min == 0 {
		branch = node.Third
	}
	return c.arrayCopyNameOperand(at, statement, operand.Subexpression(branch), state)
}

type arrayCopyShape struct {
	rank                      int
	text, character, constant bool
}

func (c abstractCheckContext) arrayCopyVariable(node flowcfg.Node, name string, profile pkvalue.EngineProfile) (shape arrayCopyShape, known, absent bool) {
	ir := flowcfg.CfgNodeIR(node)
	statement := model.StatementID(ir.Index())
	owner := flowir.StatementFunctionOwner(ir)
	_, identity, valid := c.runtimeProof.CertificateStatementEvaluationContext(owner, statement)
	if !valid || identity != flowir.StatementFunctionIdentity(ir) {
		return arrayCopyShape{}, false, false
	}
	private, privateFound, privateKnown := c.arrayCopyPrivateVariable(owner, name, identity, statement)
	if !privateKnown {
		return arrayCopyShape{}, false, false
	}
	if privateFound {
		return private, true, false
	}
	for _, variable := range arrayCopySystemVariables {
		if !c.namePolicy.Equal(pkpolicy.NameVariables, name, variable.Name) {
			continue
		}
		if !variable.Modeled ||
			profile != pkvalue.EngineEmueraEM && !variable.Emuera1824 || profile != pkvalue.EngineEmuera1824 && !variable.EmueraEM {
			return arrayCopyShape{}, false, false
		}
		if variable.Rank > 0 && !c.runtimeProof.UsesDefaultVariableSize(variable.Name) {
			catalog := c.runtimeProof.VariableSizeCatalog
			dimensions, ok := catalog.Dimensions(variable.Name, c.namePolicy)
			if !ok || len(dimensions) != int(variable.Rank) {
				return arrayCopyShape{}, false, false
			}
			for axis, length := range dimensions {
				if !pkclaims.CertifiesGeneratedArrayIndexDeclaration(variable.Name, axis, length, c.namePolicy, catalog) {
					return arrayCopyShape{}, false, false
				}
			}
		}
		return arrayCopyShape{
			rank: int(variable.Rank), text: variable.Value == pkcontracts.VariableString,
			character: variable.Storage == pkcontracts.VariableCharacter, constant: variable.Constant,
		}, true, false
	}
	decl, found := c.runtimeProof.SummaryArrayDeclaration("", name)
	if !found {
		return arrayCopyShape{}, false, c.closedProfile && c.runtimeProof.CertificateVisibleVariableNameAbsent(owner, name, identity)
	}
	if decl.SourceAuthority == nil || decl.SourceAuthority.Owner() != "" || !decl.SourceAuthority.Valid(decl) {
		return arrayCopyShape{}, false, false
	}
	declaredName, dimensions, text, valid := proofsource.ArrayDeclarationWithEvidenceType(decl.Source, decl.DimensionEvidence, c.namePolicy)
	if !valid || !c.namePolicy.Equal(pkpolicy.NameVariables, name, declaredName) || text != decl.String ||
		len(dimensions) == 0 || len(dimensions) > 3 || !slices.Equal(dimensions, decl.Dimensions) {
		return arrayCopyShape{}, false, false
	}
	parsed := model.ParseDeclarationWithPolicy(decl.Source, flowir.DeclarationSyntaxPolicy(c.namePolicy))
	return arrayCopyShape{
		rank: len(dimensions), text: text, character: decl.CharacterData, constant: parsed.Has(model.DeclarationConst),
	}, true, false
}

func (c abstractCheckContext) arrayCopyPrivateVariable(owner, name, identity string, statement model.StatementID) (arrayCopyShape, bool, bool) {
	if declaration, found := c.runtimeProof.SummaryArrayDeclaration(owner, name); found && declaration.SourceAuthority != nil &&
		declaration.SourceAuthority.Owner() != "" {
		if !declaration.SourceAuthority.ValidConsumer(owner, declaration) {
			return arrayCopyShape{}, false, false
		}
		declaredName, dimensions, text, valid := proofsource.ArrayDeclarationWithEvidenceType(declaration.Source, declaration.DimensionEvidence, c.namePolicy)
		if !valid || !c.namePolicy.Equal(pkpolicy.NameVariables, name, declaredName) || text != declaration.String ||
			len(dimensions) == 0 || len(dimensions) > 3 || !slices.Equal(dimensions, declaration.Dimensions) {
			return arrayCopyShape{}, false, false
		}
		parsed := model.ParseDeclarationWithPolicy(declaration.Source, flowir.DeclarationSyntaxPolicy(c.namePolicy))
		return arrayCopyShape{rank: len(dimensions), text: text, character: declaration.CharacterData, constant: parsed.Has(model.DeclarationConst)}, true, true
	}
	if c.runtimeProof.CertificatePrivateVariableNameAbsent(owner, name, identity) {
		return arrayCopyShape{}, false, true
	}
	catalog := c.runtimeProof.CfgAuthority.Catalog()
	if catalog == nil {
		return arrayCopyShape{}, false, false
	}
	snapshot, found := catalog.InspectEventStatementSnapshot(owner, uint64(statement))
	if !found || !snapshot.Valid() {
		return arrayCopyShape{}, false, false
	}
	header := snapshot.Header()
	if fmt.Sprintf("%s:%d:%s", snapshot.Identity(), header.Line, strings.TrimSpace(header.Text)) != identity {
		return arrayCopyShape{}, false, false
	}
	canonical, normalized := c.namePolicy.Normalize(pkpolicy.NameVariables, name)
	if !normalized {
		return arrayCopyShape{}, false, false
	}
	var selected *proofsource.Declaration
	for _, declaration := range catalog.SourceDeclarations(proofsource.DeclarationArray, owner, canonical) {
		if declaration.File != header.File || declaration.OwnerID != header.ID {
			continue
		}
		if selected != nil || declaration.Ambiguous {
			return arrayCopyShape{}, false, false
		}
		copy := declaration
		selected = &copy
	}
	if selected == nil || selected.Digest != proofsource.TextDigest(selected.Source) {
		return arrayCopyShape{}, false, false
	}
	matched := false
	for _, line := range snapshot.Lines() {
		if line.ID == selected.ID && line.Active && !line.Ambiguous && line.ConditionalDepth == 0 && line.Text == selected.Source {
			matched = true
			break
		}
	}
	declaredName, dimensions, text, valid := proofsource.ArrayDeclarationWithEvidenceType(selected.Source, nil, c.namePolicy)
	if !matched || !valid || !c.namePolicy.Equal(pkpolicy.NameVariables, name, declaredName) || text != selected.StringType ||
		len(dimensions) == 0 || len(dimensions) > 3 || !slices.Equal(dimensions, selected.Dimensions) ||
		strings.Contains(strings.ToUpper(selected.Source), "SAVEDATA") || !snapshot.Valid() {
		return arrayCopyShape{}, false, false
	}
	parsed := model.ParseDeclarationWithPolicy(selected.Source, flowir.DeclarationSyntaxPolicy(c.namePolicy))
	return arrayCopyShape{rank: len(dimensions), text: text, character: selected.CharacterData, constant: parsed.Has(model.DeclarationConst)}, true, true
}
