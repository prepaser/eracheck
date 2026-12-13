package lineage

import (
	"strings"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func OptionalStringActualInner(source string, names NamePolicy, syntax SyntaxPolicy) (string, bool) {
	source = strings.TrimSpace(source)
	ref, parsed := pksyntax.ParseExecution(pksyntax.NewArena(), source, names, syntax)
	if !parsed || ref.Kind() != pksyntax.Call || ref.Node().Count != 1 || !names.Equal(NameFunctions, ref.Symbol(), "TOSTR") {
		return "", false
	}
	open := strings.IndexByte(source, '(')
	if open < 0 || !strings.HasSuffix(source, ")") {
		return "", false
	}
	return source[open+1 : len(source)-1], true
}

func OptionalLiteralStringActual(source string, names NamePolicy, syntax SyntaxPolicy) bool {
	source = strings.TrimSpace(source)
	if strings.Contains(source, `@"`) {
		return false
	}
	ref, parsed := pksyntax.ParseExecution(pksyntax.NewArena(), source, names, syntax)
	return parsed && ref.Kind() == pksyntax.String
}

func CertifiesAbsentOptionalCallPreserves(source string, authority *CFGAuthority, policy NamePolicy, syntax SyntaxPolicy, profile EngineProfile, functionIdentity string, shapes []proofsource.VariableShapeCapability) bool {
	command, operands := sourceCommandWithPolicy(source, syntax)
	if command != "TRYCALL" && command != "TRYCCALL" && command != "TRYCALLF" && command != "TRYJUMP" && command != "TRYCJUMP" || authority == nil || !authority.Valid() ||
		authority.PolicyRevision() != policy.Revision() || !authority.SyntaxMatches(syntax) {
		return false
	}
	target := engine.SourceTargetWithPolicy(operands, policy)
	operands = strings.TrimLeft(operands, " \t,:")
	if target == "" || !strings.HasPrefix(operands, target) {
		return false
	}
	if !optionalTargetMissing(authority, target, command, profile, policy, syntax, operands[len(target):]) {
		return false
	}
	return absentOptionalActualsPreserve(operands[len(target):], authority, policy, syntax, profile, functionIdentity, shapes)
}

func CertifiesAbsentOptionalFormCallPreserves(source string, authority *CFGAuthority, policy NamePolicy, syntax SyntaxPolicy, profile EngineProfile, target string, proof *application.FormTargetProof, sourceHash [32]byte, node int, functionIdentity string, shapes []proofsource.VariableShapeCapability) bool {
	command, operands := sourceCommandWithPolicy(source, syntax)
	if command != "TRYCALLFORM" && command != "TRYCCALLFORM" && command != "TRYCALLFORMF" && command != "TRYJUMPFORM" && command != "TRYCJUMPFORM" || authority == nil || !authority.Valid() ||
		authority.PolicyRevision() != policy.Revision() || !authority.SyntaxMatches(syntax) || proof == nil || proof.FunctionIdentity() != functionIdentity ||
		!proof.Binding().MatchesNode(sourceHash, source, node) || !application.VerifyFormTargetProofWithProfile(operands, target, proof, profile, policy) {
		return false
	}
	form := pksyntax.FormName(operands, syntax)
	if form == "" || !strings.HasPrefix(operands, form) {
		return false
	}
	if strings.ContainsAny(form, "{}%") {
		if len(form) < 3 || form[0] != '%' || form[len(form)-1] != '%' || !withSourceExpressionNamePolicy(form[1:len(form)-1], policy, syntax, func(ref summaryExprRef) bool {
			return ref.node().kind == sourceIdentifier
		}) {
			return false
		}
	}
	if !optionalTargetMissing(authority, target, command, profile, policy, syntax, operands[len(form):]) {
		return false
	}
	if strings.ContainsAny(form, "{}%") {
		present, known := authority.FunctionAvailability().Resolve(NameFunctions, target)
		if !known || present {
			return false
		}
	}
	return absentOptionalActualsPreserve(operands[len(form):], authority, policy, syntax, profile, functionIdentity, shapes)
}

func optionalTargetMissing(authority *CFGAuthority, target, command string, profile EngineProfile, policy NamePolicy, syntax SyntaxPolicy, actualSource string) bool {
	present, known := authority.FunctionAvailability().Resolve(NameFunctions, target)
	if !known {
		return false
	}
	if !present {
		return true
	}
	if profile != EngineEmueraEM || command != "TRYCALLF" && command != "TRYCALLFORMF" {
		return false
	}
	signature, valid := engine.SourceCallAdmissionSignature(authority, target)
	if !valid {
		return false
	}
	if !signature.Method {
		return true
	}
	actuals, parsed := engine.CallSiteActualParts(actualSource)
	if !parsed {
		return false
	}
	if len(actuals) > len(signature.Kinds) {
		return true
	}
	for index, actual := range actuals {
		if signature.Refs[index] || signature.Kinds[index] != pkvalue.IntegerValue {
			continue
		}
		if OptionalLiteralStringActual(actual, policy, syntax) {
			return true
		}
		if _, ok := OptionalStringActualInner(actual, policy, syntax); ok {
			present, known := authority.FunctionAvailability().Resolve(NameFunctions, "TOSTR")
			return known && !present
		}
	}
	return false
}

func absentOptionalActualsPreserve(actualSource string, authority *CFGAuthority, policy NamePolicy, syntax SyntaxPolicy, profile EngineProfile, functionIdentity string, shapes []proofsource.VariableShapeCapability) bool {
	owner, valid := application.CallSiteFunctionOwner(functionIdentity, policy)
	if !valid || authority.Catalog() == nil || authority.Catalog().SourceIndex() == nil {
		return false
	}
	shapeFor := func(name string, numeric, writable bool) bool {
		for _, shape := range shapes {
			if shape.CatalogDigest() != authority.Catalog().SourceIndex().SourceDigest() || shape.FunctionIdentity() != "" && shape.FunctionIdentity() != functionIdentity ||
				!shape.ValidFor(owner, name, policy.Revision(), syntax.Revision(), profile) || writable && shape.IsConstant() {
				continue
			}
			return shape.IsNumericScalar() || !numeric && shape.IsStringScalar()
		}
		return false
	}
	actuals, ok := engine.CallSiteActualParts(actualSource)
	if !ok {
		return false
	}
	for _, actual := range actuals {
		if inner, ok := OptionalStringActualInner(actual, policy, syntax); ok {
			present, known := authority.FunctionAvailability().Resolve(NameFunctions, "TOSTR")
			if !known || present {
				return false
			}
			actual = inner
		}
		if !withSourceExpressionNamePolicy(actual, policy, syntax, func(ref summaryExprRef) bool {
			root := ref.node()
			switch root.kind {
			case sourceInteger, sourceString:
				return !strings.Contains(actual, `@"`)
			case sourceIdentifier:
				return shapeFor(ref.symbol(), false, false)
			case sourceUnary:
				target := ref.child(root.left)
				return target.valid() && target.node().kind == sourceIdentifier && shapeFor(target.symbol(), true, true) && (ref.symbol() == "++" || ref.symbol() == "--" || ref.symbol() == "++post" || ref.symbol() == "--post")
			case sourceBinary:
				left, right := ref.child(root.left), ref.child(root.right)
				return ref.symbol() == "/" && left.valid() && right.valid() && left.node().kind == sourceInteger && right.node().kind == sourceIdentifier && shapeFor(right.symbol(), true, false)
			}
			return false
		}) {
			return false
		}
	}
	return true
}
