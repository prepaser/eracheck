package lineage

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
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

func CertifiesAbsentOptionalCallPreserves(source string, authority *CFGAuthority, policy NamePolicy, syntax SyntaxPolicy, profile EngineProfile) bool {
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
	return optionalTargetMissing(authority, target, command, profile, policy, syntax, operands[len(target):])
}

func CertifiesAbsentOptionalFormCallPreserves(source string, authority *CFGAuthority, policy NamePolicy, syntax SyntaxPolicy, profile EngineProfile, target string, proof *application.FormTargetProof, sourceHash [32]byte, node int, functionIdentity string, slots map[string]pkexpr.SystemSlotProof) bool {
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
	if !absentFormTargetSafe(source, form, authority, policy, syntax, profile, functionIdentity, proof.Facts, slots) {
		return false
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
	return true
}

func absentFormTargetSafe(source, form string, authority *CFGAuthority, names NamePolicy, syntax SyntaxPolicy, profile EngineProfile, identity string, facts []application.FormFact, slots map[string]pkexpr.SystemSlotProof) bool {
	parts, end, valid := runtimelex.ParseFormTarget(form)
	if !valid || end != len(form) {
		return false
	}
	dynamic := false
	for _, part := range parts {
		if part.Kind != runtimelex.FormLiteral {
			dynamic = true
			break
		}
	}
	if !dynamic {
		return true
	}
	owner, ok := application.CallSiteFunctionOwner(identity, names)
	if !ok || authority.Catalog() == nil || authority.Catalog().SourceIndex() == nil {
		return false
	}
	shapes, ok := authority.VariableShapes()
	if !ok {
		return false
	}
	known := make(map[string]pkvalue.Value, len(facts))
	for _, fact := range facts {
		if fact.Present {
			known[fact.Name] = fact.Value
		}
	}
	slotInBounds := func(name string, index int) bool {
		slot, found := slots[name]
		if !found {
			return false
		}
		statement := slot.Statement()
		current, valid := engine.CurrentStatementSource(authority, owner, identity, uint64(statement))
		if !valid || current != source {
			return false
		}
		return slot.MatchesIndex(evidence.SystemSlotProofInput{
			Name: name, Owner: owner, Identity: identity, StorageIdentity: slot.StorageIdentity(), SourceDigest: authority.SourceDigest(),
			StatementDigest: evidence.DigestText(source), NameRevision: names.Revision(), SyntaxRevision: syntax.Revision(),
			Statement: statement, Profile: uint8(profile),
		}, index)
	}
	var resolve func(pksyntax.Ref) (pkvalue.Value, bool)
	resolve = func(ref pksyntax.Ref) (pkvalue.Value, bool) {
		name, valid := storage.ScopedName(names, ref.Symbol(), owner)
		if !valid || name == "" {
			return pkvalue.Unknown(), false
		}
		switch ref.Kind() {
		case pksyntax.Identifier:
			if name == "RAND" {
				return pkvalue.Unknown(), false
			}
			if name == "__FUNCTION__" {
				if _, shadowed := known[name]; !shadowed {
					v, found := known["$CONTEXT:FUNCTION_VARIABLE"]
					return v, found
				}
			}
			base, _, qualified := storage.SplitQualifiedName(name)
			if !qualified {
				base = name
			}
			if spec, system := contracts.SystemVariable(base); system {
				if spec.Storage == contracts.VariableCharacter || spec.Rank != 0 && !slotInBounds(name, 0) {
					return pkvalue.Unknown(), false
				}
			} else if shape, found := shapes.LookupAt(owner, name, identity); qualified || !found || !shape.IsOrdinaryRankOne() {
				return pkvalue.Unknown(), false
			}
			v, found := known[name]
			return v, found
		case pksyntax.Array:
			if ref.Node().Count == 0 {
				return pkvalue.Unknown(), false
			}
			indexes := make([]int, int(ref.Node().Count))
			for i := range indexes {
				index := pksyntax.EvaluateResolved(ref.Arg(i), resolve)
				if index.State != pksyntax.ConstantKnown || !index.Value.Constant() || index.Value.Min < 0 {
					return pkvalue.Unknown(), false
				}
				indexes[i] = index.Value.Min
			}
			if !(len(indexes) == 1 && slotInBounds(name, indexes[0])) && !absentFormArrayIndexInBounds(authority, owner, name, identity, indexes, shapes) {
				return pkvalue.Unknown(), false
			}
			v, found := known[storage.ArrayFact(name, indexes)]
			if !found && len(indexes) == 1 && indexes[0] == 0 {
				v, found = known[name]
			}
			return v, found
		}
		return pkvalue.Unknown(), false
	}
	var safeExpr func(pksyntax.Ref) bool
	safeExpr = func(ref pksyntax.Ref) bool {
		if !ref.Valid() {
			return false
		}
		node := ref.Node()
		switch ref.Kind() {
		case pksyntax.Integer, pksyntax.String:
			return true
		case pksyntax.Identifier:
			_, valid := resolve(ref)
			return valid
		case pksyntax.Array:
			if node.Count == 0 {
				return false
			}
			for i := range int(node.Count) {
				if !safeExpr(ref.Arg(i)) {
					return false
				}
			}
			_, valid := resolve(ref)
			return valid
		case pksyntax.Unary:
			switch ref.Symbol() {
			case "+", "-", "!", "~":
				return safeExpr(ref.Child(node.Left)) && pksyntax.EvaluateResolved(ref, resolve).State == pksyntax.ConstantKnown
			}
		case pksyntax.Binary:
			return safeExpr(ref.Child(node.Left)) && safeExpr(ref.Child(node.Right)) && pksyntax.EvaluateResolved(ref, resolve).State == pksyntax.ConstantKnown
		case pksyntax.Conditional:
			return safeExpr(ref.Child(node.Left)) && safeExpr(ref.Child(node.Right)) && safeExpr(ref.Child(node.Third)) && pksyntax.EvaluateResolved(ref, resolve).State == pksyntax.ConstantKnown
		}
		return false
	}
	checkExpression := func(text string) (pksyntax.Ref, bool) {
		if strings.Contains(text, `@"`) {
			return pksyntax.Ref{}, false
		}
		ref, valid := pksyntax.Parse(pksyntax.NewArena(), text, names, syntax)
		return ref, valid && safeExpr(ref)
	}
	var checkParts func([]runtimelex.FormPart) bool
	checkParts = func(parts []runtimelex.FormPart) bool {
		for _, part := range parts {
			switch part.Kind {
			case runtimelex.FormLiteral:
			case runtimelex.FormNumeric, runtimelex.FormString:
				args, valid := pksyntax.SplitTopLevel(part.Text)
				if !valid || len(args) == 0 {
					return false
				}
				for _, arg := range args {
					if _, ok := checkExpression(arg); !ok {
						return false
					}
				}
			case runtimelex.FormConditional:
				ref, valid := checkExpression(part.Text)
				if !valid || part.Choice == nil {
					return false
				}
				test := pksyntax.EvaluateResolved(ref, resolve)
				if test.State != pksyntax.ConstantKnown || !test.Value.Constant() {
					return false
				}
				branch := part.Choice.Yes
				if test.Value.Min == 0 {
					branch = part.Choice.No
				}
				if !checkParts(branch) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return checkParts(parts)
}

func absentFormArrayIndexInBounds(authority *CFGAuthority, owner, name, identity string, indexes []int, shapes *proofsource.VariableShapeIndex) bool {
	if _, ok := shapes.LookupAt(owner, name, identity); !ok {
		return false
	}
	source := authority.Catalog().SourceIndex()
	declarations := source.Declarations(proofsource.DeclarationArray, owner, name)
	if len(declarations) == 0 {
		declarations = source.Declarations(proofsource.DeclarationArray, "", name)
	}
	count := 0
	valid := false
	for _, declaration := range declarations {
		if declaration.Scope != "" {
			prefix := fmt.Sprintf("%s:%d:", declaration.File, declaration.OwnerSourceLine)
			if !strings.HasPrefix(identity, prefix) || proofsource.TextDigest(strings.TrimPrefix(identity, prefix)) != declaration.OwnerDigest {
				continue
			}
		}
		count++
		valid = !declaration.Ambiguous && !declaration.CharacterData && len(declaration.Dimensions) == len(indexes)
		for axis, index := range indexes {
			if !valid || index < 0 || index >= declaration.Dimensions[axis] {
				valid = false
				break
			}
		}
	}
	return count == 1 && valid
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
	actuals, parsed := engine.CallSiteActualParts(actualSource, syntax)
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
