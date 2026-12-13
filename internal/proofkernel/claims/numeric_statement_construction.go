package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// BitConstructionFailure checks the source statement and each argument's
// construction before accepting an out-of-range constant bit.
func BitConstructionFailure(operands []ExprCertificate, target source.VariableShapeCapability, statement uint32, authority *graph.CFGAuthority, index int) bool {
	if len(operands) == 0 || index < 1 || index > len(operands) || authority == nil || !authority.Valid() {
		return false
	}
	first := operands[0]
	if first.EvaluationSources == nil {
		return false
	}
	text, ok := first.EvaluationSources.LookupEvaluationSource(statement)
	digest, identity, bound := numericEvaluationContext(first, statement)
	if !ok || !bound || !numericSourceAuthentic(authority, first, statement, text, digest) {
		return false
	}
	command, raw := sourceCommandWithPolicy(text, first.SyntaxPolicy)
	contract := contracts.ExecutionFor(command)
	if contract.Numeric != contracts.NumericBitArguments {
		return false
	}
	parts, valid := syntax.SplitTopLevel(raw)
	if !valid || len(parts) != len(operands)+1 {
		return false
	}
	if _, valid = contracts.VerifierCommandContract(command, first.Profile, len(parts)); !valid {
		return false
	}
	name, valid := first.NamePolicy.Normalize(policy.NameVariables, syntax.TrimSpace(parts[0], first.SyntaxPolicy))
	if !valid || !target.IsNumericScalar() || target.IsConstant() ||
		!target.ValidFor(first.FunctionOwner, name, first.NamePolicy.Revision(), first.SyntaxPolicy.Revision(), first.Profile) ||
		digest != target.CatalogDigest() || identity != target.FunctionIdentity() {
		return false
	}
	for i, operand := range operands {
		if operand.EvaluationSources == nil || operand.FunctionOwner != first.FunctionOwner || operand.Profile != first.Profile ||
			operand.SyntaxPolicy.Revision() != first.SyntaxPolicy.Revision() || operand.NamePolicy.Revision() != first.NamePolicy.Revision() {
			return false
		}
		sourceText, found := operand.EvaluationSources.LookupEvaluationSource(statement)
		operandDigest, operandIdentity, present := numericEvaluationContext(operand, statement)
		if !found || !present || sourceText != text || operandDigest != digest || operandIdentity != identity ||
			syntax.TrimSpace(parts[i+1], first.SyntaxPolicy) != syntax.TrimSpace(operand.Source, first.SyntaxPolicy) ||
			!expr.CertifiesExpressionConstruction(operand) {
			return false
		}
		if kind, known := expr.ZeroDivisionActualKind(operand, operand.Root); !known || kind != expr.IntegerValue {
			return false
		}
	}
	candidate, parsed := syntax.Parse(syntax.NewArena(), parts[index], first.NamePolicy, first.SyntaxPolicy)
	if !parsed {
		return false
	}
	value, state := syntax.EvaluateConstant(candidate, nil, first.NamePolicy)
	return state == syntax.ConstantKnown && value.Constant() && (value.Min < 0 || value.Min > 63)
}

// numericSourceAuthentic checks the source catalog independently from the
// certificate's evaluation reader, which may have been supplied by a caller.
func numericSourceAuthentic(authority *graph.CFGAuthority, certificate ExprCertificate, statement uint32, text, digest string) bool {
	if authority == nil || !authority.Valid() || authority.SourceDigest() != digest || authority.Profile() != certificate.Profile ||
		!authority.SyntaxMatches(certificate.SyntaxPolicy) || authority.PolicyRevision() != certificate.NamePolicy.Revision() {
		return false
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	snapshot, found := catalog.InspectFunctionSnapshot(certificate.FunctionOwner)
	if !found {
		snapshot, found = catalog.InspectEventStatementSnapshot(certificate.FunctionOwner, uint64(statement))
	}
	if !found || !snapshot.Valid() {
		return false
	}
	line, present := snapshot.Statement(uint64(statement))
	return present && line.Active && !line.Ambiguous && line.Text == text
}
