package expr

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type SystemSlotProof = evidence.SystemSlotProof

func scalarMutationTarget(c ExprCertificate, update ExprNode) (ExprNode, bool) {
	if update.Kind != ExprUnary || update.Symbol != "++" && update.Symbol != "--" && update.Symbol != "++post" && update.Symbol != "--post" ||
		update.Left == 0 || int(update.Left) >= len(c.Nodes) {
		return ExprNode{}, false
	}
	target := c.Nodes[update.Left]
	if target.Kind != ExprFact || target.Provenance != MutableFactProvenance || !target.Present || mutationTargetMayBeUnwritable(c, target) {
		return ExprNode{}, false
	}
	return target, true
}

func authenticatedScalarMutation(c ExprCertificate, target ExprNode, requireArray bool) bool {
	if c.ArrayDeclarations == nil || c.EvaluationSources == nil {
		return false
	}
	name, known := orderedScalarName(c, target.Symbol)
	if !requireArray && known {
		base, _, _ := strings.Cut(name, "@")
		if spec, system := contracts.SystemVariable(base); system {
			if !c.UseVerifierContracts || c.FunctionOwner == "" || spec.Value != contracts.VariableInteger ||
				spec.Rank != 1 || spec.Storage != contracts.VariableLocal && spec.Storage != contracts.VariableGlobal ||
				mutationTargetMayBeUnwritable(c, target) {
				return false
			}
			return validSystemSlotProof(c, name)
		}
	}
	if requireArray {
		declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(target.Symbol)
		if !ok || !arrayDeclarationProofMatches(c, target.Symbol, declaration) || declaration.StringType || declaration.CharacterData || len(declaration.Dimensions) != 1 || declaration.Dimensions[0] < 1 {
			return false
		}
	}
	shape, ok := boundShape(c, target.Symbol)
	return ok && !shape.IsConstant() && shape.IsNumericScalar() && shape.CatalogDigest() == c.ArrayCatalogDigest
}

func validSystemSlotProof(c ExprCertificate, name string) bool {
	return verifySystemSlotProof(c, name, -1)
}

func validSystemSlotIndex(c ExprCertificate, name string, index int) bool {
	return index >= 0 && verifySystemSlotProof(c, name, index)
}

func verifySystemSlotProof(c ExprCertificate, name string, index int) bool {
	reader, ok := c.ArrayDeclarations.(interface {
		SystemSlotProof(string) (SystemSlotProof, bool)
	})
	context, bound := c.EvaluationSources.(EvaluationContextReader)
	if !ok || !bound {
		return false
	}
	proof, available := reader.SystemSlotProof(name)
	if !available {
		return false
	}
	statement := proof.Statement()
	digest, identity, contextValid := context.LookupEvaluationContext(statement)
	source, sourceValid := c.EvaluationSources.LookupEvaluationSource(statement)
	if !contextValid || !sourceValid || digest != c.ArrayCatalogDigest {
		return false
	}
	input := evidence.SystemSlotProofInput{
		Name: name, Owner: c.FunctionOwner, Identity: identity, StorageIdentity: proof.StorageIdentity(), SourceDigest: digest,
		StatementDigest: evidence.DigestText(source),
		NameRevision:    c.NamePolicy.Revision(), SyntaxRevision: c.SyntaxPolicy.Revision(),
		Statement: statement, Profile: uint8(c.Profile),
	}
	if index < 0 {
		return proof.Matches(input)
	}
	return proof.MatchesIndex(input, index)
}

func CertifiesSystemSlot(c ExprCertificate, name string) bool {
	name, ok := c.NamePolicy.Normalize(NameVariables, name)
	return ok && name != "" && validSystemSlotProof(c, name)
}

func scalarMutationPost(operator string, initial Value) (Value, bool) {
	switch operator {
	case "++post":
		operator = "++"
	case "--post":
		operator = "--"
	}
	return replayUnaryValue(operator, initial, true)
}

// CertifiesScalarIncrement verifies one source-bound increment or decrement of
// a uniquely declared writable numeric scalar.
func CertifiesScalarIncrement(c ExprCertificate) (Value, bool) {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" ||
		!verifySourceExpression(c.Source, c) {
		return Unknown(), false
	}
	target, ok := scalarMutationTarget(c, c.Nodes[c.Root])
	if !ok || !authenticatedScalarMutation(c, target, false) {
		return Unknown(), false
	}
	return Verify(c)
}

// CertifiesStableBitOperand binds a constant or non-reference scalar read to its source.
func CertifiesStableBitOperand(c ExprCertificate) (Value, bool) {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.Source == "" || !verifySourceExpression(c.Source, c) {
		return Unknown(), false
	}
	node := c.Nodes[c.Root]
	if node.Kind == ExprFact {
		if node.Provenance != MutableFactProvenance || !authenticatedScalarMutation(c, node, false) {
			return Unknown(), false
		}
	} else if !literalZeroExpression(c, c.Root, make([]bool, len(c.Nodes))) {
		return Unknown(), false
	}
	result, ok := Verify(c)
	return result, ok && result.Constant() && CertificatePrefixCompletes(c, c.Root)
}

// BitOperandConstructionSafe verifies construction of a bit argument and checks
// an eagerly reduced literal against the native bit range.
func BitOperandConstructionSafe(c ExprCertificate) bool {
	if !CertifiesExpressionConstruction(c) {
		return false
	}
	if !literalZeroExpression(c, c.Root, make([]bool, len(c.Nodes))) {
		return true
	}
	value, ok := Verify(c)
	return ok && value.Constant() && value.Min >= 0 && value.Max < 64
}
