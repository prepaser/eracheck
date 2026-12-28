package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// RuntimeFactKind identifies a small source transition that can establish an
// exact mutable fact. Unsupported transitions deliberately fail closed.
type RuntimeFactKind uint8

const (
	RuntimeFactDirectAssignment RuntimeFactKind = iota + 1
	RuntimeFactNamedMutation
	RuntimeFactNamedResult
	RuntimeFactCharacterReset
	RuntimeFactCharacterAdd
	RuntimeFactNestedIncrement
	RuntimeFactVarSet
	RuntimeFactMethodResult
	RuntimeFactLineCountPrint
)

// RuntimeFactWitness binds one abstract fact to source and independently
// authenticated runtime evidence. Previous binds stateful transitions.
type RuntimeFactWitness struct {
	copyInput            *runtimeCopyInput
	SourceValue          *RuntimeFactLineageWitness
	SourceConstant       *proofsource.ConstDeclarationAuthority
	ConstantValue        Value
	Selector             *RuntimeSelectorBindingWitness
	CharacterDataElement *RuntimeCharacterArrayElementWitness
	NestedIncrement      *RuntimeNestedIncrementWitness
	SystemSlot           *pkexpr.SystemSlotProof
	Kind                 RuntimeFactKind
	Source               string
	Fact                 string
	Value                Value
	Previous             Value
	Target               string
	MutationKind         RuntimeMutationKind
	Declarations         []MutationDeclaration
	Command              string
	IDs                  []int64
	Catalog              CharacterCatalog
	FunctionIdentity     string
	FunctionOwner        string
	NamePolicy           NamePolicy
	SyntaxPolicy         SyntaxPolicy
	Profile              EngineProfile
	Authority            *CFGAuthority
}

// VerifyRuntimeFact accepts only exact source transitions whose resulting
// value can be replayed without analyzer state.
func VerifyRuntimeFact(w RuntimeFactWitness) bool {
	if w.SystemSlot != nil && w.Kind != RuntimeFactDirectAssignment {
		return false
	}
	if !runtimeFactSourceSyntaxValid(w.Source, w.SyntaxPolicy) {
		if w.Kind != RuntimeFactNestedIncrement || w.CharacterDataElement != nil || w.NestedIncrement == nil ||
			!runtimeFactSourceFullWidthAllowed(w.Source, w.SyntaxPolicy.Effective().AllowFullWidthSpace) {
			return false
		}
		left, right, op, assigned := summarySourceAssignmentParts(w.Source)
		_, _, formatted := sourceFormattedIncrementCall(right, w.NamePolicy, w.SyntaxPolicy)
		return assigned && op == "=" && verifyRuntimeNestedIncrement(w) &&
			(formatted || verifyAssignmentIndexIncrement(w, w.NestedIncrement.Statement, left, right) || verifyRuntimeOrderedIncrement(w, w.NestedIncrement.Statement))
	}
	if w.NestedIncrement != nil && w.Kind != RuntimeFactNestedIncrement {
		return false
	}
	if w.CharacterDataElement != nil {
		if w.Kind != RuntimeFactDirectAssignment {
			return false
		}
		return verifyRuntimeCharacterArrayElementOuter(w, *w.CharacterDataElement)
	}
	switch w.Kind {
	case RuntimeFactDirectAssignment:
		return verifyDirectAssignmentFact(w)
	case RuntimeFactVarSet:
		return verifyRuntimeVarSetFact(w)
	case RuntimeFactMethodResult:
		return verifyRuntimeMethodResult(w)
	case RuntimeFactLineCountPrint:
		return verifyRuntimeLineCountPrint(w)
	case RuntimeFactNamedMutation:
		return verifyNamedMutationFact(w)
	case RuntimeFactNamedResult:
		return verifyNamedResultFact(w)
	case RuntimeFactCharacterReset:
		return verifyCharacterResetFact(w)
	case RuntimeFactCharacterAdd:
		return verifyCharacterAddFact(w)
	case RuntimeFactNestedIncrement:
		return verifyRuntimeNestedIncrement(w)
	default:
		return false
	}
}

func verifyRuntimeLineCountPrint(w RuntimeFactWitness) bool {
	if canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) != "LINECOUNT" || w.Previous != Constant(0) || w.Value != Constant(1) || w.Authority == nil || !w.Authority.Valid() ||
		w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) || w.FunctionOwner == "" {
		return false
	}
	command, text := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if command != "PRINTL" || strings.ContainsAny(text, "\r\n\\{}%$") {
		return false
	}
	function, ok := engine.CurrentSourceFunction(w.Authority, w.FunctionOwner)
	return ok && runtimeSourceSkipStateForFunction(function, w.Source, w.NamePolicy, w.SyntaxPolicy) == runtimeSkipOff
}

func verifyRuntimeMethodResult(w RuntimeFactWitness) bool {
	command, rest := sourceCommandWithPolicy(w.Source, w.SyntaxPolicy)
	if command == "SKIPDISP" {
		if canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) != "RESULT" {
			return false
		}
		return withSourceExpressionNamePolicy(rest, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
			value, ok := evalCompactSourceConstant(expression)
			if !ok && w.SourceConstant != nil && w.Authority != nil && w.Authority.Valid() &&
				w.Authority.Profile() == w.Profile && w.Authority.PolicyRevision() == w.NamePolicy.Revision() &&
				w.Authority.SyntaxMatches(w.SyntaxPolicy) && expression.node().kind == sourceIdentifier &&
				w.ConstantValue.Constant() && w.ConstantValue.Kind == IntegerValue &&
				(w.SourceConstant.Valid(w.Authority.Catalog(), w.FunctionOwner, expression.symbol(), w.ConstantValue) ||
					w.SourceConstant.Valid(w.Authority.Catalog(), "", expression.symbol(), w.ConstantValue)) {
				value, ok = w.ConstantValue, true
			}
			if !ok && w.SourceValue != nil && expression.node().kind == sourceIdentifier &&
				w.NamePolicy.Equal(NameVariables, expression.symbol(), w.SourceValue.Fact) && w.SourceValue.Value.Constant() &&
				VerifyRuntimeFactLineage(*w.SourceValue) {
				value, ok = w.SourceValue.Value, true
			}
			if !ok || value.Kind != IntegerValue || !value.Constant() {
				return false
			}
			if value.Min != 0 {
				return w.Value == Constant(1)
			}
			return w.Value == Constant(0)
		})
	}
	args, ok := runtimeMutationArguments(rest)
	if !ok {
		return false
	}
	for _, variant := range contracts.LookupVerifierContracts(command, contracts.VerifierCommandKind) {
		if contracts.VariantAvailable(variant.Availability, w.Profile) {
			return false
		}
	}
	contract, ok := contracts.VerifierContractForCall(command, contracts.VerifierMethodKind, w.Profile, len(args))
	if !ok || contract.Disposition != "modeled" || contract.ArgumentPolicy != "eager" {
		return false
	}
	if command == "OUTPUTLOG" && w.Profile == EngineEmueraEM && len(args) == 0 {
		return canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) == "RESULT" && contract.Result == contracts.ResultExact && contract.Minimum == 1 && contract.Maximum == 1 && w.Value == Constant(1)
	}
	if contract.Effect != "pure-or-read" {
		return false
	}
	cert := pkexpr.ExprCertificate{Nodes: []pkexpr.ExprNode{{}}, Profile: w.Profile, NamePolicy: w.NamePolicy, SyntaxPolicy: w.SyntaxPolicy, UseVerifierContracts: true}
	for _, arg := range args {
		value, known := runtimeFactLiteral(arg)
		if !known || !value.Tracked() {
			return false
		}
		node := pkexpr.ExprNode{Provenance: pkexpr.LiteralProvenance, Value: value}
		switch value.Kind {
		case IntegerValue:
			if !value.Constant() {
				return false
			}
			node.Kind = pkexpr.ExprInteger
		case StringValue:
			node.Kind = pkexpr.ExprString
			node.Symbol = value.Text
		default:
			return false
		}
		cert.Nodes = append(cert.Nodes, node)
		cert.Args = append(cert.Args, uint32(len(cert.Nodes)-1))
	}
	cert.Nodes = append(cert.Nodes, pkexpr.ExprNode{Kind: pkexpr.ExprCall, Provenance: pkexpr.BuiltinProvenance, Symbol: command, Count: uint32(len(args))})
	cert.Root = uint32(len(cert.Nodes) - 1)
	result, known := pkexpr.Verify(cert)
	if !known || result != w.Value {
		return false
	}
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy)
	return result.Kind == IntegerValue && fact == "RESULT" || result.Kind == StringValue && fact == "RESULTS"
}

func verifyRuntimeVarSetFact(w RuntimeFactWitness) bool {
	name, args, ok := mutation.Call(w.Source)
	if !ok || name != "VARSET" || len(args) < 1 || len(args) > 4 {
		return false
	}
	fact := canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy)
	base, array := runtimeFactArrayBase(fact)
	indexes := []int{0}
	if array {
		parts := strings.Split(strings.TrimPrefix(fact, runtimeFactArrayPrefix+base+":"), ":")
		indexes = make([]int, len(parts))
		for i, part := range parts {
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 {
				return false
			}
			indexes[i] = index
		}
	} else {
		base = fact
		if strings.ContainsAny(base, ":@$ ") {
			return false
		}
	}
	target, ok := runtimeMutationCanonicalTargetWithPolicyAndSyntax(args[0], w.NamePolicy, w.SyntaxPolicy)
	if !ok {
		return false
	}
	targetParts := strings.Split(target, ":")
	if !w.NamePolicy.Equal(NameVariables, targetParts[0], base) {
		return false
	}
	var declaration *MutationDeclaration
	for i := range w.Declarations {
		if w.NamePolicy.Equal(NameVariables, w.Declarations[i].Name, base) {
			if declaration != nil {
				return false
			}
			declaration = &w.Declarations[i]
		}
	}
	var dimensions []int
	if declaration != nil {
		command, rest := sourceCommand(trimSyntaxSpace(declaration.Source, defaultSyntaxPolicy()))
		parts, parsed := runtimeMutationArguments(rest)
		if command != "#DIM" || !parsed || len(parts) < 2 || len(parts) > 4 {
			return false
		}
		fields := sourceSyntaxFields(parts[0])
		if len(fields) != 1 || !w.NamePolicy.Equal(NameVariables, fields[0], base) {
			return false
		}
		for _, part := range parts[1:] {
			size, known := runtimeFactLiteral(part)
			if !known || size.Kind != IntegerValue || !size.Constant() || size.Min <= 0 {
				return false
			}
			dimensions = append(dimensions, size.Min)
		}
		if len(indexes) != len(dimensions) {
			return false
		}
		for i, index := range indexes {
			if index >= dimensions[i] {
				return false
			}
		}
		if len(targetParts) > 1 && len(targetParts)-1 != len(dimensions) {
			return false
		}
		if len(dimensions) > 1 && len(targetParts) == 1 && len(args) > 2 {
			return false
		}
		for i, part := range targetParts[1:] {
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= dimensions[i] {
				return false
			}
		}
	} else {
		normalized, valid := w.NamePolicy.Normalize(NameVariables, base)
		spec, known := contracts.SystemVariable(normalized)
		if !valid || !known || !spec.Modeled || !spec.EmueraEM || !spec.Emuera1824 || spec.Storage != contracts.VariableGlobal || spec.Value != contracts.VariableInteger || spec.Rank != 1 || !spec.Writable || spec.Constant || len(args) != 4 || len(indexes) != 1 || len(targetParts) > 2 {
			return false
		}
	}
	value := Constant(0)
	if len(args) > 1 {
		value, ok = runtimeFactLiteral(args[1])
		if !ok {
			return false
		}
	}
	if value.Kind != IntegerValue || value != w.Value {
		return false
	}
	if len(dimensions) > 1 {
		for _, arg := range args[2:] {
			v, ok := runtimeFactLiteral(arg)
			if !ok || v.Kind != IntegerValue || !v.Constant() {
				return false
			}
		}
		return true
	}
	length := -1
	if len(dimensions) == 1 {
		length = dimensions[0]
	}
	if len(args) <= 2 {
		return length >= 0
	}
	start, known := runtimeFactLiteral(args[2])
	if !known || start.Kind != IntegerValue || !start.Constant() {
		return false
	}
	low, high := int(int32(start.Min)), length
	if len(args) == 4 {
		end, known := runtimeFactLiteral(args[3])
		if !known || end.Kind != IntegerValue || !end.Constant() {
			return false
		}
		high = int(int32(end.Min))
	}
	if low > high {
		low, high = high, low
	}
	return low >= 0 && (length < 0 || high <= length) && indexes[0] >= low && indexes[0] < high
}

func verifyDirectAssignmentFact(w RuntimeFactWitness) bool {
	if w.SystemSlot != nil {
		return verifyRemoteLocalDirectAssignment(w)
	}
	if _, qualified := qualifiedLocalFactTarget(w.Target, w.FunctionOwner, w.NamePolicy); qualified {
		return verifyQualifiedLocalDirectAssignment(w)
	}
	if w.Selector != nil {
		binding := w.Selector
		if !VerifyRuntimeSelectorBinding(*binding) || canonicalRuntimeFactLineageWithPolicy(binding.Fact, w.NamePolicy) != canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) ||
			binding.CFG.Nodes[binding.UseNode].Source != w.Source || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
			return false
		}
		base, _ := runtimeFactArrayBase(canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy))
		if runtimeMutationHasDeclarationWithPolicy(base, w.Declarations, w.NamePolicy) {
			return false
		}
		_, right, operator, assignment := summarySourceAssignmentParts(w.Source)
		value, literal := runtimeFactLiteral(right)
		return assignment && (operator == "=" || operator == "'=") && literal && value == w.Value
	}
	verification := VerifyRuntimeMutationDetail(RuntimeMutationClaim{
		Source: w.Source, Target: w.Target, Kind: RuntimeMutationDirectAssignment, NamePolicy: w.NamePolicy,
	}, w.Declarations)
	if verification.Status != RuntimeMutationCertified {
		return false
	}
	if !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		target := canonicalRuntimeFactTargetWithPolicy(w.Target, w.NamePolicy)
		if w.Authority == nil || w.Authority.PolicyRevision() != w.NamePolicy.Revision() ||
			w.Authority.Profile() != w.Profile || !w.Authority.SyntaxMatches(w.SyntaxPolicy) ||
			!runtimeFactFunctionOwnerValid(w) || !w.Authority.OrdinaryZeroAlias(w.FunctionIdentity, w.Fact, target) {
			return false
		}
	}
	_, right, operator, ok := summarySourceAssignmentParts(w.Source)
	if !ok {
		return false
	}
	if operator == "=" && verification.TargetTypeKnown && verification.TargetString {
		text, plain := runtimelex.PlainFormText(right)
		return plain && w.Value == String(text)
	}
	if operator == "=" || operator == "'=" {
		value, exact := runtimeFactLiteral(right)
		if !exact && operator == "=" && verification.TargetTypeKnown && !verification.TargetString &&
			w.copyInput != nil && w.copyInput.validFor(w) {
			if w.copyInput.ordered {
				return w.copyInput.value == w.Value
			}
			return withSourceExpressionNamePolicy(right, w.NamePolicy, w.SyntaxPolicy, func(expression summaryExprRef) bool {
				result := syntax.EvaluateResolved(expression.ref, func(read syntax.Ref) (Value, bool) {
					node := read.Node()
					if node.Kind == syntax.Identifier || node.Kind == syntax.Array && node.Count == 1 && read.Arg(0).Valid() && read.Arg(0).Node().Kind == syntax.Integer && read.Arg(0).Node().Value == 0 {
						target := read.Symbol()
						if node.Kind == syntax.Array {
							target = runtimeFactArrayPrefix + target + ":0"
						}
						if w.NamePolicy.Equal(NameVariables, target, w.copyInput.fact) || w.copyInput.cfg.Authority != nil && w.copyInput.cfg.Authority.OrdinaryZeroAlias(w.copyInput.cfg.FunctionIdentity, w.copyInput.fact, target) {
							return w.copyInput.value, true
						}
					}
					return Unknown(), false
				})
				return result.State == syntax.ConstantKnown && result.Value == w.Value
			})
		}
		if !exact && operator == "=" && verification.TargetTypeKnown && !verification.TargetString {
			return runtimeRandomAssignmentMatches(right, w)
		}
		return exact && value == w.Value
	}
	if !w.Previous.Tracked() {
		return false
	}
	if operator == "++" || operator == "--" {
		delta := Constant(1)
		if operator == "--" {
			delta = Constant(-1)
		}
		return runtimeAssignmentMatches("+", w.Previous, delta, w.Value)
	}
	rightValue, exact := runtimeFactLiteral(right)
	if !exact || len(operator) < 2 || operator[len(operator)-1] != '=' {
		return false
	}
	return runtimeAssignmentMatches(operator[:len(operator)-1], w.Previous, rightValue, w.Value)
}

func runtimeAssignmentMatches(operator string, left, right, want Value) bool {
	result := syntax.BinaryResult(operator, syntax.KnownConstant(left), syntax.KnownConstant(right))
	return result.State == syntax.ConstantKnown && result.Value == want
}

func verifyRemoteLocalDirectAssignment(w RuntimeFactWitness) bool {
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile ||
		w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) || !runtimeFactFunctionOwnerValid(w) ||
		w.FunctionOwner == "" || w.FunctionIdentity == "" || w.SystemSlot == nil {
		return false
	}
	base, suffix, indexed := strings.Cut(w.Target, ":")
	name, qualifier, qualified := storage.SplitQualifiedLocal(base)
	name, known := w.NamePolicy.Normalize(NameVariables, name)
	qualifier, ownerKnown := w.NamePolicy.Normalize(NameFunctions, qualifier)
	if !qualified || !known || !ownerKnown || qualifier == "" || !storage.IsLocalBase(name) ||
		w.NamePolicy.Equal(NameFunctions, qualifier, w.FunctionOwner) || indexed && suffix != "0" {
		return false
	}
	qualifiedName := name + "@" + qualifier
	if !w.SystemSlot.Matches(evidence.SystemSlotProofInput{
		Name: qualifiedName, Owner: w.FunctionOwner, Identity: w.FunctionIdentity, StorageIdentity: w.SystemSlot.StorageIdentity(),
		SourceDigest: w.Authority.SourceDigest(), StatementDigest: evidence.DigestText(w.Source), NameRevision: w.NamePolicy.Revision(),
		SyntaxRevision: w.SyntaxPolicy.Revision(), Statement: w.SystemSlot.Statement(), Profile: uint8(w.Profile),
	}) || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) &&
		!w.Authority.OrdinaryZeroAlias(w.FunctionIdentity, w.Fact, canonicalRuntimeFactTargetWithPolicy(w.Target, w.NamePolicy)) {
		return false
	}
	left, right, operator, assignment := summarySourceAssignmentParts(w.Source)
	if !assignment || operator != "=" && operator != "'=" || !sameRuntimeStorageTarget(left, w.Target, w.NamePolicy) {
		return false
	}
	if (name == "LOCALS" || name == "ARGS") && operator == "=" {
		text, plain := runtimelex.PlainFormText(right)
		return plain && String(text) == w.Value
	}
	value, exact := runtimeFactLiteral(right)
	return exact && (value.Kind == StringValue) == (name == "LOCALS" || name == "ARGS") && value == w.Value
}

func runtimeRandomAssignmentMatches(source string, w RuntimeFactWitness) bool {
	if !strings.Contains(source, ":") || !w.Value.Known() || w.Value.Min != 0 {
		return false
	}
	term, ok := syntax.Parse(syntax.NewArena(), source, w.NamePolicy, w.SyntaxPolicy)
	if !ok || term.Kind() != syntax.Array || term.Node().Count != 1 || !w.NamePolicy.Equal(NameVariables, term.Symbol(), "RAND") {
		return false
	}
	bound := term.Arg(0)
	return bound.Kind() == syntax.Integer && bound.Value() > 0 && w.Value == Interval(0, bound.Value()-1)
}

func verifyQualifiedLocalDirectAssignment(w RuntimeFactWitness) bool {
	canonical, ok := qualifiedLocalFactTarget(w.Target, w.FunctionOwner, w.NamePolicy)
	if !ok || !runtimeFactFunctionOwnerValid(w) {
		return false
	}
	if canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) != canonical &&
		(w.Authority == nil || w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() ||
			!w.Authority.SyntaxMatches(w.SyntaxPolicy) || !w.Authority.OrdinaryZeroAlias(w.FunctionIdentity, w.Fact, canonical)) {
		return false
	}
	left, right, operator, assignment := summarySourceAssignmentParts(w.Source)
	if !assignment || operator != "=" && operator != "'=" ||
		!sameRuntimeStorageTarget(left, w.Target, w.NamePolicy) {
		return false
	}
	mutationTarget := strings.TrimPrefix(canonical, runtimeFactArrayPrefix)
	if runtimeMutationHasDeclaration(mutationTarget, w.Declarations) || runtimeMutationHasDeclaration(w.Target, w.Declarations) ||
		runtimeMutationSystemStatus(mutationTarget) != RuntimeMutationCertified ||
		!runtimeMutationOperatorMatches(operator, nil, mutationTarget) {
		return false
	}
	value, exact := runtimeFactLiteral(right)
	stringTarget, typeKnown := runtimeMutationDeclarationString(mutationTarget, nil)
	return exact && typeKnown && stringTarget == (value.Kind == StringValue) && value == w.Value
}

func sameRuntimeStorageTarget(left, right string, policy NamePolicy) bool {
	left, leftOK := runtimeMutationCanonicalTargetWithPolicy(left, policy)
	right, rightOK := runtimeMutationCanonicalTargetWithPolicy(right, policy)
	return leftOK && rightOK && left == right
}

func qualifiedLocalFactTarget(target, owner string, policy NamePolicy) (string, bool) {
	raw := trimSyntaxSpace(target, defaultSyntaxPolicy())
	rawBase, _, _ := strings.Cut(raw, ":")
	local, qualifier, qualified := storage.SplitQualifiedLocal(rawBase)
	if !qualified || owner == "" ||
		!policy.Equal(NameFunctions, qualifier, owner) {
		return "", false
	}
	canonical, ok := runtimeMutationCanonicalTargetWithPolicy(raw, policy)
	if !ok {
		return "", false
	}
	_, suffix, indexed := strings.Cut(canonical, ":")
	local, ok = policy.Normalize(NameVariables, local)
	if !ok || local == "" {
		return "", false
	}
	if indexed {
		return runtimeFactArrayPrefix + local + ":" + suffix, true
	}
	return local, true
}

func runtimeFactFunctionOwnerValid(w RuntimeFactWitness) bool {
	if w.FunctionOwner == "" || w.FunctionIdentity == "" {
		return false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	return ok && w.NamePolicy.Equal(NameFunctions, owner, w.FunctionOwner)
}

func verifyNamedMutationFact(w RuntimeFactWitness) bool {
	if w.MutationKind != RuntimeMutationNamedSetVar {
		return false
	}
	if VerifyRuntimeMutation(RuntimeMutationClaim{
		Source: w.Source, Target: w.Target, Kind: w.MutationKind, NamePolicy: w.NamePolicy,
	}, w.Declarations) != RuntimeMutationCertified || !runtimeFactMatchesTargetWithPolicy(w.Fact, w.Target, w.NamePolicy) {
		return false
	}
	if _, found := runtimeExactMutationTarget(w.Target, w.Declarations); !found {
		return false
	}
	value, ok := runtimeFactMutationValue(w.Source, w.MutationKind)
	return ok && value == w.Value
}

func verifyNamedResultFact(w RuntimeFactWitness) bool {
	verified := VerifyRuntimeMutation(
		RuntimeMutationClaim{Source: w.Source, Target: w.Target, Kind: w.MutationKind, NamePolicy: w.NamePolicy}, w.Declarations,
	) == RuntimeMutationCertified
	return canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) == "RESULT" && verified && w.Value == Constant(1)
}

func verifyCharacterResetFact(w RuntimeFactWitness) bool {
	command, rest := sourceCommandWithPolicy(strings.TrimSpace(w.Source), w.SyntaxPolicy)
	return canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) == "CHARANUM" && command == "DELALLCHARA" && strings.TrimSpace(rest) == "" && w.Value == Constant(0)
}

func verifyCharacterAddFact(w RuntimeFactWitness) bool {
	if w.Command == "ADDVOIDCHARA" {
		command, _ := sourceCommandWithPolicy(strings.TrimSpace(w.Source), w.SyntaxPolicy)
		return command == w.Command && canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) == "CHARANUM" && len(w.IDs) == 0 &&
			VerifyCharacterCount(CharacterCountWitness{Source: w.Source, Previous: w.Previous, Value: w.Value})
	}
	if canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) != "CHARANUM" || !w.Previous.Constant() ||
		VerifyCharacterEffect(CharacterEffectWitness{Source: w.Source, Command: w.Command, IDs: w.IDs, Catalog: w.Catalog}) != CharacterEffectCertified {
		return false
	}
	next, ok := runtimeFactAdd(w.Previous.Min, len(w.IDs))
	return ok && w.Value == Constant(next)
}

func runtimeFactSourceSyntaxValid(source string, syntax SyntaxPolicy) bool {
	syntax = syntax.Effective()
	if !runtimeFactSourceFullWidthAllowed(source, syntax.AllowFullWidthSpace) {
		return false
	}
	command, operand := sourceCommandWithPolicy(source, syntax)
	if command == "WHILE" || command == "LOOP" || command == "SIF" {
		if command == "LOOP" && strings.TrimSpace(operand) == "" {
			return true
		}
		return runtimeFactExpressionSyntaxValid(operand, syntax)
	}
	if left, right, operator, assignment := summarySourceAssignmentParts(source); assignment {
		if operator == "++" || operator == "--" {
			return runtimeFactExpressionSyntaxValid(left, syntax)
		}
		return runtimeFactExpressionSyntaxValid(left, syntax) && runtimeFactExpressionSyntaxValid(right, syntax)
	}
	if !syntax.CaseSensitive && !syntax.CommandCaseSensitive {
		return true
	}
	command, _ = sourceCommandWithPolicy(runtimeFactCommandSource(source), syntax)
	defaultCommand, _ := sourceCommand(source)
	if command == "" {
		return defaultCommand == ""
	}
	return command == defaultCommand
}

func runtimeFactExpressionSyntaxValid(source string, syntax SyntaxPolicy) bool {
	return withSourceExpressionNamePolicy(source, defaultNamePolicy(), syntax, func(expression summaryExprRef) bool {
		return expression.valid()
	})
}

func runtimeFactSourceFullWidthAllowed(source string, allow bool) bool {
	if allow {
		return true
	}
	quoted, escaped := false, false
	for _, character := range source {
		if quoted {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quoted = false
			}
			continue
		}
		switch character {
		case '"':
			quoted = true
		case '\u3000':
			return false
		}
	}
	return true
}

func runtimeFactCommandSource(source string) string {
	var builder strings.Builder
	quoted, escaped := false, false
	for _, character := range source {
		if quoted {
			if escaped {
				escaped = false
			} else if character == '\\' {
				escaped = true
			} else if character == '"' {
				quoted = false
			}
			if character == '\u3000' {
				builder.WriteByte(' ')
			} else {
				builder.WriteRune(character)
			}
			continue
		}
		if character == '"' {
			quoted = true
		}
		builder.WriteRune(character)
	}
	return builder.String()
}

func canonicalRuntimeFactTarget(source string) string {
	return canonicalRuntimeFactTargetWithPolicy(source, NamePolicy{})
}

func canonicalRuntimeFactTargetWithPolicy(source string, policy NamePolicy) string {
	result := ""
	ok := withSourceExpressionNamePolicy(source, policy, defaultSyntaxPolicy(), func(expression summaryExprRef) bool {
		node := expression.node()
		switch node.kind {
		case sourceIdentifier:
			result = canonicalRuntimeFactLineageWithPolicy(expression.symbol(), policy)
		case sourceArray:
			target, valid := runtimeMutationCanonicalTargetWithPolicy(source, policy)
			if valid {
				result = runtimeFactArrayPrefix + target
			}
		}
		return result != ""
	})
	if !ok {
		return ""
	}
	return result
}

func runtimeFactMatchesTargetWithPolicy(fact, target string, policy NamePolicy) bool {
	canonicalTarget := canonicalRuntimeFactTargetWithPolicy(target, policy)
	if canonicalTarget == "" {
		return false
	}
	factTarget, factOK := runtimeMutationCanonicalTargetWithPolicy(fact, policy)
	targetTarget, targetOK := runtimeMutationCanonicalTargetWithPolicy(target, policy)
	return canonicalRuntimeFactLineageWithPolicy(fact, policy) == canonicalTarget ||
		factOK && targetOK && factTarget == targetTarget
}

func runtimeFactMutationValue(source string, kind RuntimeMutationKind) (Value, bool) {
	name, arguments, ok := mutation.Call(source)
	if !ok || name != runtimeMutationCommand(kind) || len(arguments) < 2 {
		return Unknown(), false
	}
	return runtimeFactLiteral(arguments[1])
}

func runtimeFactLiteral(source string) (Value, bool) {
	var value Value
	ok := withSourceExpression(source, func(expression summaryExprRef) bool {
		var known bool
		value, known = evalCompactSourceConstant(expression)
		return known && (value.Constant() || value.Kind == StringValue)
	})
	return value, ok
}

func runtimeFactAdd(previous, count int) (int, bool) {
	if count <= 0 || previous < 0 || previous > int(^uint(0)>>1)-count {
		return 0, false
	}
	return previous + count, true
}
