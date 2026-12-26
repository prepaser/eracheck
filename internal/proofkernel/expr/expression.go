package expr

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ExprNodeKind uint8

const (
	ExprInvalid ExprNodeKind = iota
	ExprInteger
	ExprString
	ExprFact
	ExprArray
	ExprUnary
	ExprBinary
	ExprConditional
	ExprCall
	ExprSubstitution
)

type Provenance uint8

const (
	NoProvenance Provenance = iota
	LiteralProvenance
	MutableFactProvenance
	ImmutableFactProvenance
	SummaryProvenance
	BuiltinProvenance
)

type ExprNode struct {
	Kind       ExprNodeKind
	Provenance Provenance
	Symbol     string
	Value      Value
	Auth       string
	First      uint32
	Count      uint32
	Left       uint32
	Right      uint32
	Third      uint32
	Present    bool
	ExistVar   *ExistVarCapability
	GameBase   *GameBaseCapability
	ERDName    *ERDNameCapability
}

type ExprCertificate struct {
	SourceRoot             uint32
	EvaluationSources      EvaluationSourceReader
	ArrayDeclarations      ArrayDeclarationReader
	ArrayCatalogDigest     string
	Nodes                  []ExprNode
	Args                   []uint32
	Root                   uint32
	Source                 string
	Facts                  FactReader
	Contracts              map[string]Contract
	Profile                EngineProfile
	NamePolicy             NamePolicy
	SyntaxPolicy           SyntaxPolicy
	FontSize               int
	FontSizeKnown          bool
	RandCompatibility      bool
	RandCompatibilityKnown bool
	Summaries              SummaryCallReader
	SummaryActuals         map[uint32]map[int]evidence.SummaryActualProof
	SummaryApplications    map[uint32]evidence.SummaryApplicationProof
	AggregateProofs        map[uint32]evidence.AggregateProof
	DataTableColumns       map[uint32]evidence.DataTableColumnProof
	Alignment              *evidence.AlignmentProof
	AlignmentNode          uint32
	UseVerifierContracts   bool
	TripleSymbolMode       policy.TripleSymbolMode
	// FunctionOwner binds qualified LOCAL/ARG source names to canonical facts.
	FunctionOwner      string
	zeroDivisionMemo   *zeroDivisionMemo
	zeroDivisionArrays *zeroDivisionArrays
	verifiedSource     *verifiedExpressionSource
	arithmeticFailures bool
}

func Verify(certificate ExprCertificate) (Value, bool) {
	return verifyExpression(certificate, nil)
}

func VerifyWithFailure(certificate ExprCertificate) (Value, bool, ExpressionFailure) {
	failure := ExpressionFailure{}
	value, ok := verifyExpression(certificate, &failure)
	return value, ok, failure
}

func verifyExpression(certificate ExprCertificate, failure *ExpressionFailure) (Value, bool) {
	if certificate.Root == 0 || int(certificate.Root) >= len(certificate.Nodes) {
		recordExpressionFailure(failure, "certificate", "invalid-root", certificate.Root)
		return Unknown(), false
	}
	sourceCertificate := certificate
	if certificate.SourceRoot != 0 {
		sourceCertificate.Root = certificate.SourceRoot
	}
	if certificate.Source != "" && !verifySourceExpression(certificate.Source, sourceCertificate) {
		recordExpressionFailure(failure, "source", "source-expression-mismatch", certificate.Root)
		return Unknown(), false
	}
	if certificate.Source != "" {
		certificate.verifiedSource = &verifiedExpressionSource{text: certificate.Source, root: sourceCertificate.Root}
	}
	if certificate.zeroDivisionMemo == nil && hasUnsafeMutationTarget(certificate, sourceCertificate.Root) {
		recordExpressionFailure(failure, "source", "unverified-mutation-target", certificate.Root)
		return Unknown(), false
	}
	if certificate.zeroDivisionMemo == nil && expressionHasMutableFactAfterStatefulCall(certificate) {
		recordExpressionFailure(failure, "application", "mutable-fact-after-stateful-call", certificate.Root)
		return Unknown(), false
	}
	var values []Value
	var valid []bool
	if certificate.zeroDivisionMemo != nil {
		values = certificate.zeroDivisionMemo.values
		valid = certificate.zeroDivisionMemo.valid
	} else {
		values = make([]Value, len(certificate.Nodes))
		valid = make([]bool, len(certificate.Nodes))
	}
	var visiting []bool
	if certificate.zeroDivisionMemo != nil {
		visiting = certificate.zeroDivisionMemo.visiting
	} else {
		visiting = make([]bool, len(certificate.Nodes))
	}
	var replay func(uint32) (Value, bool)
	replay = func(id uint32) (Value, bool) {
		if id == 0 || int(id) >= len(certificate.Nodes) || visiting[id] {
			recordExpressionFailure(failure, "certificate", "invalid-or-cyclic-node", id)
			return Unknown(), false
		}
		if valid[id] {
			return values[id], true
		}
		visiting[id] = true
		value, ok := replayNode(certificate, id, certificate.Nodes[id], replay, failure)
		visiting[id] = false
		if ok {
			values[id], valid[id] = value, true
		} else {
			recordNodeFailure(failure, certificate, id)
		}
		return value, ok
	}
	return replay(certificate.Root)
}

func expressionHasMutableFactAfterStatefulCall(c ExprCertificate) bool {
	_, found := scanExpressionEvaluation(c, c.Root, false, map[uint32]bool{})
	return found
}

func scanExpressionEvaluation(c ExprCertificate, id uint32, afterCall bool, visiting map[uint32]bool) (bool, bool) {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return afterCall, false
	}
	visiting[id] = true
	defer delete(visiting, id)
	node := c.Nodes[id]
	scan := func(child uint32, current bool) (bool, bool) {
		return scanExpressionEvaluation(c, child, current, visiting)
	}
	switch node.Kind {
	case ExprFact:
		return afterCall, afterCall && node.Provenance == MutableFactProvenance
	case ExprInteger, ExprString:
		return afterCall, false
	case ExprSubstitution:
		return scan(node.Left, afterCall)
	case ExprUnary:
		current, found := scan(node.Left, afterCall)
		if found {
			return current, true
		}
		if node.Symbol == "++" || node.Symbol == "--" || node.Symbol == "++post" || node.Symbol == "--post" {
			return true, false
		}
		return current, false
	case ExprArray:
		current := afterCall
		for index := uint32(0); index < node.Count; index++ {
			if uint64(node.First)+uint64(index) >= uint64(len(c.Args)) {
				return current, true
			}
			var found bool
			current, found = scan(c.Args[node.First+index], current)
			if found {
				return current, true
			}
		}
		if node.Left != 0 {
			return scan(node.Left, current)
		}
		return current, false
	case ExprBinary:
		first, second := node.Left, node.Right
		if contracts.BinaryFor(node.Symbol).DivisorFirst {
			first, second = second, first
		}
		current, found := scan(first, afterCall)
		if found {
			return current, true
		}
		if expressionAlwaysShortCircuits(c, first, node.Symbol) {
			return current, false
		}
		return scan(second, current)
	case ExprConditional:
		current, found := scan(node.Left, afterCall)
		if found {
			return current, true
		}
		if condition, ok := expressionLiteralCondition(c, node.Left); ok {
			if condition {
				return scan(node.Right, current)
			}
			return scan(node.Third, current)
		}
		leftAfter, leftFound := scan(node.Right, current)
		rightAfter, rightFound := scan(node.Third, current)
		return leftAfter || rightAfter, leftFound || rightFound
	case ExprCall:
		current := afterCall
		args, ok := nodeArgs(c, node)
		if !ok {
			return current, true
		}
		for _, child := range expressionCallEvaluationArguments(c, node, args) {
			var found bool
			current, found = scan(child, current)
			if found {
				return current, true
			}
		}
		if node.Left != 0 {
			var found bool
			current, found = scan(node.Left, current)
			if found {
				return current, true
			}
		}
		if current && expressionCallReadsNamedVariable(c, node) {
			return current, true
		}
		if current && expressionCallReadsMutableDependency(c, node) {
			return current, true
		}
		return current || expressionCallStateful(c, node), false
	default:
		return afterCall, false
	}
}

func expressionCallReadsMutableDependency(c ExprCertificate, node ExprNode) bool {
	if node.Kind != ExprCall || node.Provenance != SummaryProvenance || c.Summaries == nil {
		return false
	}
	bundle, ok := c.summary(node.Symbol)
	if !ok {
		return false
	}
	return bundle.ReadGlobal || bundle.ReadGlobalElement
}

func expressionCallReadsNamedVariable(c ExprCertificate, node ExprNode) bool {
	if node.Provenance != BuiltinProvenance {
		return false
	}
	name, ok := c.NamePolicy.Normalize(NameFunctions, node.Symbol)
	return ok && (name == "GETVAR" || name == "GETVARS")
}

func expressionAlwaysShortCircuits(c ExprCertificate, id uint32, operator string) bool {
	v, known := expressionLiteralCondition(c, id)
	_, skip := contracts.BinaryFor(operator).ShortCircuit(known && !v, known && v)
	return skip
}

func expressionLiteralCondition(c ExprCertificate, id uint32) (bool, bool) {
	if id == 0 || int(id) >= len(c.Nodes) {
		return false, false
	}
	node := c.Nodes[id]
	if node.Kind != ExprInteger || node.Provenance != LiteralProvenance || !node.Value.Constant() {
		return false, false
	}
	return node.Value.Min != 0, true
}

func expressionCallEvaluationArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	if len(args) == 0 || node.Provenance != BuiltinProvenance || certificateSummaryCapability(c, node.Symbol) {
		return args
	}
	args = runtimeEvaluatedBuiltinArguments(node, args)
	if node.Symbol == "ARRAYMSORTEX" {
		return arrayMSortExArguments(c, node, args, true)
	}
	if node.Symbol == "SAVETEXT" || node.Symbol == "LOADTEXT" || node.Symbol == "REGEXPMATCH" || node.Symbol == "ENUMFILES" {
		return expressionConditionalArguments(c, node, args, true)
	}
	if builtinHasIdentifierOnlyArgument(node.Symbol, len(args)) {
		return identifierOnlyCallArguments(c, node, args)
	}
	contract, ok := expressionCallContract(c, node)
	if !ok || contract.ArgumentPolicy != "eager-prefix" {
		return args
	}
	return expressionConditionalArguments(c, node, args, true)
}

func expressionCallStateful(c ExprCertificate, node ExprNode) bool {
	switch node.Provenance {
	case SummaryProvenance:
		if c.Summaries == nil {
			return true
		}
		bundle, ok := c.summary(node.Symbol)
		return !ok || !bundle.CertifiesPureCall()
	case BuiltinProvenance:
		contract, ok := expressionCallContract(c, node)
		return !ok || contract.Disposition != "modeled" || contract.Effect != "pure-or-read" || len(contract.MutationTargets) != 0
	default:
		return false
	}
}

func expressionCallContract(c ExprCertificate, node ExprNode) (Contract, bool) {
	if !c.UseVerifierContracts {
		contract, ok := c.Contracts[node.Symbol]
		return contract, ok
	}
	args, ok := nodeArgs(c, node)
	if !ok {
		return Contract{}, false
	}
	types := make([]string, len(args))
	for index, child := range args {
		types[index] = "unknown"
		if int(child) >= len(c.Nodes) {
			continue
		}
		switch c.Nodes[child].Kind {
		case ExprInteger:
			types[index] = "integer"
		case ExprString:
			types[index] = "string"
		case ExprFact, ExprArray:
			types[index] = "unknown|variable"
		}
	}
	variants := ApplicableVerifierContracts(node.Symbol, VerifierMethodKind, c.Profile, len(args), types)
	return JoinVerifierContracts(variants)
}

func replayNode(c ExprCertificate, id uint32, node ExprNode, replay func(uint32) (Value, bool), failure *ExpressionFailure) (Value, bool) {
	switch node.Kind {
	case ExprInteger:
		return node.Value, node.Provenance == LiteralProvenance && node.Value.Constant()
	case ExprString:
		return String(node.Symbol), node.Provenance == LiteralProvenance
	case ExprFact:
		return replayFact(c, node)
	case ExprSubstitution:
		return replay(node.Left)
	case ExprArray:
		return replayArray(c, node, replay)
	case ExprUnary:
		if node.Symbol == "-" && expressionContainsStatefulCall(c, node.Left, map[uint32]bool{}) {
			return Unknown(), false
		}
		value, ok := replay(node.Left)
		return replayUnaryValue(node.Symbol, value, ok)
	case ExprBinary:
		return replayBinary(c, node, replay)
	case ExprConditional:
		return replayConditional(node, replay)
	case ExprCall:
		return replayCall(c, id, node, replay, failure)
	}
	return Unknown(), false
}

func expressionContainsStatefulCall(c ExprCertificate, id uint32, visiting map[uint32]bool) bool {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return false
	}
	visiting[id] = true
	defer delete(visiting, id)
	node := c.Nodes[id]
	if node.Kind == ExprUnary && (node.Symbol == "++" || node.Symbol == "--" || node.Symbol == "++post" || node.Symbol == "--post") {
		return true
	}
	if node.Kind == ExprCall && expressionCallStateful(c, node) {
		return true
	}
	switch node.Kind {
	case ExprUnary, ExprSubstitution:
		return expressionContainsStatefulCall(c, node.Left, visiting)
	case ExprBinary:
		return expressionContainsStatefulCall(c, node.Left, visiting) || expressionContainsStatefulCall(c, node.Right, visiting)
	case ExprConditional:
		return expressionContainsStatefulCall(c, node.Left, visiting) ||
			expressionContainsStatefulCall(c, node.Right, visiting) ||
			expressionContainsStatefulCall(c, node.Third, visiting)
	case ExprArray, ExprCall:
		children, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		for _, child := range children {
			if expressionContainsStatefulCall(c, child, visiting) {
				return true
			}
		}
	}
	return false
}

func replayFact(c ExprCertificate, node ExprNode) (Value, bool) {
	if (node.Provenance != MutableFactProvenance && node.Provenance != ImmutableFactProvenance) || c.Facts == nil {
		return Unknown(), false
	}
	fact, ok := c.Facts.Lookup(node.Symbol)
	if ok != node.Present {
		return Unknown(), false
	}
	if !ok {
		return Unknown(), !node.Value.Tracked()
	}
	if node.Present && (node.Auth == "" || fact.Auth == "") {
		return Unknown(), false
	}
	if node.Symbol == "GAMEBASE_DEFAULTCHARA" {
		if node.GameBase == nil {
			return Unknown(), false
		}
		value, valid := node.GameBase.Value()
		if !valid || node.Value != Constant(int(value)) {
			return Unknown(), false
		}
	}
	return fact.Value, fact.Auth == node.Auth && fact.Value == node.Value
}

func replayArray(c ExprCertificate, node ExprNode, replay func(uint32) (Value, bool)) (Value, bool) {
	children, ok := nodeArgs(c, node)
	if !ok {
		return Unknown(), false
	}
	values, allConstant, valid := replayArrayChildren(children, replay)
	if !valid {
		return Unknown(), false
	}
	if !allConstant {
		return Unknown(), node.Left == 0 && !node.Value.Tracked()
	}
	if node.Left == 0 {
		return Unknown(), !node.Value.Tracked()
	}
	if !arrayFactBindingMatches(c, node, children, values) {
		return Unknown(), false
	}
	return replay(node.Left)
}

func replayArrayChildren(children []uint32, replay func(uint32) (Value, bool)) ([]Value, bool, bool) {
	values := make([]Value, len(children))
	allConstant := true
	for index, child := range children {
		value, valid := replay(child)
		if !valid {
			return nil, false, false
		}
		values[index] = value
		allConstant = allConstant && value.Constant()
	}
	return values, allConstant, true
}

func arrayFactBindingMatches(c ExprCertificate, node ExprNode, children []uint32, values []Value) bool {
	if node.Left == 0 || int(node.Left) >= len(c.Nodes) || len(children) != len(values) {
		return false
	}
	binding := c.Nodes[node.Left]
	if binding.Kind != ExprFact ||
		(binding.Provenance != MutableFactProvenance && binding.Provenance != ImmutableFactProvenance) {
		return false
	}
	for _, candidate := range arrayFactBindingNames(c, node, children, values) {
		if binding.Symbol == candidate {
			return true
		}
	}
	return false
}

func expressionFactNameWithOwner(policy NamePolicy, name, owner string) string {
	base, qualifier, ok := strings.Cut(strings.TrimSpace(name), "@")
	if !ok || strings.Contains(qualifier, "@") || owner == "" ||
		!policy.Equal(NameFunctions, qualifier, owner) {
		return name
	}
	switch key(base) {
	case "LOCAL", "LOCALS", "ARG", "ARGS":
		return base
	default:
		return name
	}
}

func arrayFactBindingNames(c ExprCertificate, node ExprNode, children []uint32, values []Value) []string {
	if len(children) != len(values) {
		return nil
	}
	base, ok := c.NamePolicy.Normalize(NameVariables, expressionFactNameWithOwner(c.NamePolicy, node.Symbol, c.FunctionOwner))
	if !ok || base == "" {
		return nil
	}
	coordinates := make([]int, len(values))
	for index, value := range values {
		if !value.Constant() {
			return nil
		}
		coordinates[index] = value.Min
	}
	candidates := []string{arrayFactName(base, coordinates)}
	if rank, character := RuntimeCharacterVariableRankWithPolicy(base, c.NamePolicy); character && len(coordinates) == rank {
		if selector, found := lookupConstantFact(c, "TARGET"); found {
			candidates = append(candidates, arrayFactName(base, append([]int{selector}, coordinates...)))
		}
	}
	if rank, character := RuntimeCharacterVariableRankWithPolicy(base, c.NamePolicy); character && len(coordinates) == rank+1 {
		first := c.Nodes[children[0]]
		selector := coordinates[0]
		selectorName := "TARGET"
		if first.Kind == ExprFact {
			switch {
			case c.NamePolicy.Equal(NameVariables, first.Symbol, "TARGET"):
				selectorName = "TARGET"
			case c.NamePolicy.Equal(NameVariables, first.Symbol, "ARG"):
				selectorName = "ARG"
			default:
				return candidates
			}
		} else if first.Kind != ExprInteger {
			return candidates
		}
		if selectorName == "TARGET" || selectorName == "ARG" {
			target, targetOK := lookupConstantFact(c, "TARGET")
			argument, argumentOK := lookupConstantFact(c, "ARG")
			if targetOK && target == selector && (selectorName != "ARG" || argumentOK && argument == target) {
				candidates = append(candidates, arrayFactName(base, coordinates[1:]))
			}
		}
	}
	return candidates
}

func lookupConstantFact(c ExprCertificate, name string) (int, bool) {
	if c.Facts == nil {
		return 0, false
	}
	for _, node := range c.Nodes {
		if node.Kind != ExprFact || !c.NamePolicy.Equal(NameVariables, expressionFactNameWithOwner(c.NamePolicy, node.Symbol, c.FunctionOwner), name) || !node.Present {
			continue
		}
		value, ok := replayFact(c, node)
		if ok && value.Constant() && value.Kind == IntegerValue {
			return value.Min, true
		}
	}
	return 0, false
}

func arrayFactName(base string, coordinates []int) string {
	name := "$ARRAY:" + base
	for _, coordinate := range coordinates {
		name += ":" + strconv.Itoa(coordinate)
	}
	return name
}

func replayBinary(c ExprCertificate, node ExprNode, replay func(uint32) (Value, bool)) (Value, bool) {
	if hasCurrentAlignmentComparison(c, node) {
		return authenticatedStringComparison(c, node, replay)
	}
	if contracts.BinaryFor(node.Symbol).DivisorFirst {
		right, ok := replay(node.Right)
		if !ok {
			return Unknown(), false
		}
		if right.Constant() && right.Min == 0 {
			return Unknown(), false
		}
		left, ok := replay(node.Left)
		if !ok {
			return Unknown(), false
		}
		return replayBinaryValues(node.Symbol, left, true, right, true)
	}
	left, ok := replay(node.Left)
	if !ok {
		return Unknown(), false
	}
	if value, short := pksyntax.ShortCircuit(node.Symbol, left); short {
		return value, true
	}
	right, ok := replay(node.Right)
	if !ok {
		return Unknown(), false
	}
	return replayBinaryValues(node.Symbol, left, true, right, true)
}

func hasCurrentAlignmentComparison(c ExprCertificate, node ExprNode) bool {
	if node.Symbol != "==" && node.Symbol != "!=" ||
		int(node.Left) >= len(c.Nodes) || int(node.Right) >= len(c.Nodes) {
		return false
	}
	left, right := c.Nodes[node.Left], c.Nodes[node.Right]
	return (left.Kind == ExprCall && left.Symbol == "CURRENTALIGN" && right.Kind == ExprString) ||
		(right.Kind == ExprCall && right.Symbol == "CURRENTALIGN" && left.Kind == ExprString)
}

func replayConditional(node ExprNode, replay func(uint32) (Value, bool)) (Value, bool) {
	condition, ok := replay(node.Left)
	if !ok {
		return Unknown(), false
	}
	if condition.Constant() {
		if condition.Min != 0 {
			return replay(node.Right)
		}
		return replay(node.Third)
	}
	left, leftOK := replay(node.Right)
	right, rightOK := replay(node.Third)
	return join(left, right), leftOK && rightOK
}

func replayCall(c ExprCertificate, id uint32, node ExprNode, replay func(uint32) (Value, bool), failure *ExpressionFailure) (Value, bool) {
	args, ok := replayCallArgs(c, node, replay)
	if !ok {
		return Unknown(), false
	}
	if node.Provenance == BuiltinProvenance && certificateSummaryCapability(c, node.Symbol) {
		return Unknown(), false
	}
	if node.ERDName != nil {
		return replayERDNameCall(node, args, c, failure)
	}
	if aggregateName(node.Symbol) && node.Provenance == BuiltinProvenance {
		proof, ok := authenticatedAggregateProof(c, id, node)
		if !ok {
			return Unknown(), false
		}
		projection, ok := proof.Result()
		if !ok {
			return Unknown(), false
		}
		return valueFromProjection(projection)
	}
	if node.Provenance == SummaryProvenance {
		if certificateSummaryCapability(c, node.Symbol) || !certificateBuiltinMethod(c, node.Symbol) {
			bundle, found := c.summary(node.Symbol)
			if !found {
				return Unknown(), false
			}
			if node.Right != 0 {
				if int(node.Right) >= len(c.Nodes) || c.Nodes[node.Right].Kind != ExprFact ||
					c.Nodes[node.Right].Symbol != "$SUMMARY:"+node.Symbol {
					return Unknown(), false
				}
				if _, valid := replay(node.Right); !valid {
					return Unknown(), false
				}
			}
			hasRef := false
			for _, ref := range bundle.RefParameters {
				hasRef = hasRef || ref
			}
			if c.Source == "" && hasRef {
				recordExpressionFailure(failure, "source", "ref-evaluation-source-missing", id)
				return Unknown(), false
			}
			for parameter, ref := range bundle.RefParameters {
				if !ref {
					continue
				}
				proofs, exists := c.SummaryActuals[id]
				proof, proofExists := proofs[parameter]
				if !exists || !proofExists || !proof.Matches(node.Symbol, parameter, id, evidence.DigestText(c.Source)) ||
					!summaryActualEvaluationMatches(c, proof) {
					recordExpressionFailure(failure, "application", "summary-actual-proof-missing", id)
					return Unknown(), false
				}
			}
			var value Value
			var valid bool
			if proof, exists := c.SummaryApplications[id]; exists {
				value, valid = replaySummaryApplicationProof(c, id, node, bundle, args, proof)
			} else {
				value, valid = evaluateSummaryCall(bundle, args, c)
			}
			if !valid {
				return Unknown(), false
			}
			if node.Left != 0 {
				expanded, valid := replay(node.Left)
				if !valid || expanded != value {
					return Unknown(), false
				}
			}
			return value, true
		}
		return replayBuiltinSummaryFact(c, node, args, replay)
	}
	return replayBuiltinCall(c, node, args, replay)
}

func replayCallArgs(c ExprCertificate, node ExprNode, replay func(uint32) (Value, bool)) ([]Value, bool) {
	children, ok := nodeArgs(c, node)
	if !ok || (node.Provenance != SummaryProvenance && node.Provenance != BuiltinProvenance) {
		return nil, false
	}
	args := make([]Value, len(children))
	for i, child := range children {
		if node.Provenance == BuiltinProvenance && i == 0 && (node.Symbol == "ERDNAME" || node.Symbol == "GETNUM") {
			continue
		}
		var valid bool
		args[i], valid = replay(child)
		if !valid {
			return nil, false
		}
	}
	return args, true
}

func replayBuiltinCall(c ExprCertificate, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	if node.Symbol == "STRFORM" && len(args) == 1 && args[0].Kind == StringValue {
		if c.TripleSymbolMode == policy.TripleSymbolLiteral {
			return args[0], true
		}
		if c.TripleSymbolMode == policy.TripleSymbolExpand {
			return Unknown(), false
		}
	}
	contract, ok := certificateMethodContract(c, node, args)
	if !ok {
		if certificateBuiltinMethod(c, node.Symbol) {
			return Unknown(), false
		}
		return Unknown(), !node.Value.Tracked()
	}
	if contract.Disposition != "modeled" || !validArity(contract.MinArity, contract.MaxArity, len(args)) {
		return Unknown(), false
	}
	if builtinPreconditionRelevant(node.Symbol) {
		matrix, matrixKnown := builtinPreconditionMatrixValidity(c, node, args, replay)
		if !matrixKnown {
			return Unknown(), false
		}
		fontSize := -1
		if c.FontSizeKnown {
			fontSize = c.FontSize
		}
		if definitelyInvalidBuiltinCallWithState(node.Symbol, args, c.Profile, builtinPreconditionResourceState(c, node, replay), matrix, fontSize) {
			return Unknown(), false
		}
	}
	if node.Symbol == "CURRENTALIGN" {
		if !c.UseVerifierContracts {
			return Unknown(), false
		}
		if c.Alignment == nil || !c.Alignment.Valid() || c.AlignmentNode != 0 && c.Alignment.Node() != int(c.AlignmentNode) {
			return Unknown(), true
		}
		cfg := c.Alignment.CFG()
		if cfg.SourceSHA256() != evidence.DigestText(c.Source) || cfg.PolicyRevision() != c.NamePolicy.Revision() ||
			cfg.SyntaxRevision() != c.SyntaxPolicy.Revision() || cfg.Profile() != uint8(c.Profile) || cfg.NodeCount() != len(c.Nodes) {
			return Unknown(), false
		}
		if c.Alignment.Statement() != 0 {
			if c.EvaluationSources == nil || c.Alignment.StatementSourceSHA256() == "" {
				return Unknown(), false
			}
			source, found := c.EvaluationSources.LookupEvaluationSource(c.Alignment.Statement())
			if !found || evidence.DigestText(source) != c.Alignment.StatementSourceSHA256() {
				return Unknown(), false
			}
		}
		projection, ok := c.Alignment.Value()
		if !ok {
			return Unknown(), false
		}
		return valueFromProjection(projection)
	}
	if node.Symbol == "REPLACE" && len(args) == 3 && literalStringCallArgs(c, node, args) {
		if value, exact := ExactReplaceLiteral(args[0].Text, args[1].Text, args[2].Text); exact {
			return String(value), true
		}
	}
	if node.Symbol == "EXISTVAR" && c.Profile == EngineEmueraEM && node.Left != 0 {
		if value, exact := replayExistVar(c, node, args, replay); exact {
			return value, true
		}
	}
	if node.Symbol == "EXISTCSV" {
		if value, exact := replayExistCSV(c, node, args); exact {
			return value, true
		}
	}
	if value, exact := BuiltinResultForProfile(c.Profile, node.Symbol, args); exact {
		return value, true
	}
	return replayContractResult(c, contract, node, args, replay)
}

func replayExistCSV(c ExprCertificate, node ExprNode, args []Value) (Value, bool) {
	reader, ok := c.Facts.(ExistCSVReader)
	if !ok || len(args) < 1 || len(args) > 2 || len(c.Args) < int(node.First)+int(node.Count) {
		return Unknown(), false
	}
	children := c.Args[int(node.First) : int(node.First)+int(node.Count)]
	for _, child := range children {
		if int(child) >= len(c.Nodes) || c.Nodes[child].Kind != ExprInteger || c.Nodes[child].Provenance != LiteralProvenance {
			return Unknown(), false
		}
	}
	isSP := len(args) == 2 && args[1].Constant() && args[1].Min != 0
	if len(args) == 2 && !args[1].Constant() {
		return Unknown(), false
	}
	capability, ok := reader.LookupExistCSV()
	if !ok {
		return Unknown(), false
	}
	return capability.Query(c.Profile, int64(args[0].Min), isSP)
}

func replayExistVar(c ExprCertificate, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	children, ok := nodeArgs(c, node)
	if c.Profile != EngineEmueraEM || c.NamePolicy.Effective().Variables != NameMatchFold || !ok || len(children) != 1 || len(args) != 1 ||
		args[0].Kind != StringValue || int(children[0]) >= len(c.Nodes) ||
		c.Nodes[children[0]].Kind != ExprString || node.Left == 0 || int(node.Left) >= len(c.Nodes) {
		return Unknown(), false
	}
	fact := c.Nodes[node.Left]
	value, ok := replay(node.Left)
	if !ok || fact.Kind != ExprFact || fact.ExistVar == nil ||
		fact.Symbol != "$EXISTVAR:"+OrdinalIgnoreCaseFold(args[0].Text) || !value.Constant() ||
		!fact.ExistVar.Matches(args[0].Text, value.Min) {
		return Unknown(), false
	}
	return value, true
}

func replayContractResult(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	if value, ok := replayNamedVariableRead(c, contract, args); ok {
		return value, true
	}
	if value, ok, handled := replayStatefulContractResult(c, contract, node, args, replay); handled {
		return value, ok
	}
	return replayDeclaredContractResult(c, contract, node, args, replay)
}

func replayStatefulContractResult(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool, bool) {
	if contract.StateResults.Absent.Kind != StateResultUnknown || contract.StateResults.Present.Kind != StateResultUnknown {
		value, ok := replayResourceStateResult(c, contract, node, args, replay)
		return value, ok, true
	}
	if contract.ResourceFamily == "datatable" && (contract.Transfer == "" || contract.Transfer == "none") && node.Left != 0 {
		return Unknown(), false, true
	}
	if strings.HasPrefix(contract.Transfer, "resource-map-") && node.Left != 0 {
		if !resourceStateFactMatches(c, contract, node, args, replay) {
			return Unknown(), false, true
		}
		if !resourceStateExactEligible(c, contract, node, args, replay) {
			if contract.Result != ResultBounded {
				return Unknown(), false, true
			}
			return Interval(contract.Minimum, contract.Maximum), true, true
		}
		current, valid := replayBoundResourceState(c, contract, node, args, replay)
		if !valid {
			return Unknown(), false, true
		}
		if value, exact := replayMapResourceResult(c, node, args, contract.Transfer, current, replay); exact {
			return value, true, true
		}
		if contract.Result == ResultBounded {
			return Interval(contract.Minimum, contract.Maximum), true, true
		}
	}
	return Unknown(), false, false
}

func replayDeclaredContractResult(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	switch contract.Result {
	case ResultExact:
		if validArity(contract.ResultMinArity, contract.ResultMaxArity, len(args)) && contract.Minimum == contract.Maximum {
			return Constant(contract.Minimum), true
		}
		return Unknown(), false
	case ResultBounded:
		if contract.Transfer != "none" && node.Left != 0 {
			current, valid := replay(node.Left)
			if !valid {
				return Unknown(), false
			}
			if resourceTransferRequiresState(contract.Transfer) {
				if !resourceStateFactMatches(c, contract, node, args, replay) {
					return Unknown(), false
				}
				if !resourceStateExactEligible(c, contract, node, args, replay) {
					return Interval(contract.Minimum, contract.Maximum), true
				}
				current, valid = replayBoundResourceState(c, contract, node, args, replay)
				if !valid {
					return Unknown(), false
				}
			}
			if strings.HasPrefix(contract.Transfer, "resource-map-") {
				return Interval(contract.Minimum, contract.Maximum), true
			}
			return resourceResult(contract.ResourceFamily, contract.Transfer, current), true
		}
		return Interval(contract.Minimum, contract.Maximum), true
	}
	return Unknown(), !node.Value.Tracked()
}

func resourceTransferRequiresState(transfer string) bool {
	switch transfer {
	case "resource-create", "resource-exist", "resource-release":
		return true
	default:
		return false
	}
}

func replayBoundResourceState(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	children, ok := nodeArgs(c, node)
	if len(args) == 0 || !ok || len(children) == 0 || !resourceStateCallArg(c, children[0], args[0], replay) ||
		node.Left == 0 || int(node.Left) >= len(c.Nodes) {
		return Unknown(), false
	}
	stateKey, ok := resourceStateResultFactKey(contract.ResourceFamily, args[0], c.Profile)
	if !ok {
		return Unknown(), false
	}
	stateNode := c.Nodes[node.Left]
	if stateNode.Kind != ExprFact || stateNode.Provenance != MutableFactProvenance || !stateNode.Present ||
		stateNode.Symbol != stateKey || !stateNode.Value.Constant() ||
		(stateNode.Value.Min != 0 && stateNode.Value.Min != 1) {
		return Unknown(), false
	}
	state, ok := replay(node.Left)
	if !ok || state != stateNode.Value {
		return Unknown(), false
	}
	return state, true
}

func resourceStateExactEligible(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) bool {
	children, ok := nodeArgs(c, node)
	if !ok || len(children) == 0 || len(children) != len(args) || len(args) == 0 {
		return false
	}
	for index, child := range children {
		if !resourceStateCallArg(c, child, args[index], replay) {
			return false
		}
	}
	_, ok = resourceStateResultFactKey(contract.ResourceFamily, args[0], c.Profile)
	return ok
}

func resourceStateFactMatches(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) bool {
	if node.Left == 0 {
		return true
	}
	if len(args) == 0 || int(node.Left) >= len(c.Nodes) {
		return false
	}
	stateKey, known := resourceStateResultFactKey(contract.ResourceFamily, args[0], c.Profile)
	stateNode := c.Nodes[node.Left]
	if stateNode.Kind != ExprFact || stateNode.Provenance != MutableFactProvenance || !stateNode.Present ||
		!stateNode.Value.Constant() || (stateNode.Value.Min != 0 && stateNode.Value.Min != 1) ||
		!resourceStateFamilyPrefix(contract.ResourceFamily, stateNode.Symbol) || (known && stateNode.Symbol != stateKey) {
		return false
	}
	state, ok := replay(node.Left)
	return ok && state == stateNode.Value
}

func resourceStateFamilyPrefix(family, symbol string) bool {
	var prefix string
	switch family {
	case "map":
		prefix = "$STATE:MAP:"
	case "xml":
		prefix = "$STATE:XML:"
	case "datatable":
		prefix = "$STATE:DT:"
	case "graphics":
		prefix = "$STATE:GRAPHICS:"
	case "sprite":
		prefix = "$STATE:SPRITE:"
	}
	return prefix != "" && strings.HasPrefix(symbol, prefix) && len(symbol) > len(prefix)
}

func resourceStateArgumentPure(c ExprCertificate, child uint32, visiting map[uint32]bool) bool {
	if int(child) >= len(c.Nodes) || visiting[child] {
		return false
	}
	visiting[child] = true
	defer delete(visiting, child)
	node := c.Nodes[child]
	switch node.Kind {
	case ExprInteger, ExprString:
		return node.Provenance == LiteralProvenance
	case ExprFact:
		return node.Present && node.Auth != "" &&
			(node.Provenance == MutableFactProvenance || node.Provenance == ImmutableFactProvenance)
	case ExprSubstitution, ExprUnary:
		return resourceStateArgumentPure(c, node.Left, visiting)
	case ExprBinary:
		return resourceStateArgumentPure(c, node.Left, visiting) && resourceStateArgumentPure(c, node.Right, visiting)
	case ExprConditional:
		return resourceStateArgumentPure(c, node.Left, visiting) && resourceStateArgumentPure(c, node.Right, visiting) &&
			resourceStateArgumentPure(c, node.Third, visiting)
	case ExprArray:
		if node.Left == 0 || !resourceStateArgumentPure(c, node.Left, visiting) {
			return false
		}
		children, ok := nodeArgs(c, node)
		if !ok {
			return false
		}
		for _, argument := range children {
			if !resourceStateArgumentPure(c, argument, visiting) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func resourceStateCallArg(c ExprCertificate, child uint32, value Value, replay func(uint32) (Value, bool)) bool {
	if int(child) >= len(c.Nodes) || c.Facts == nil || !resourceStateArgumentPure(c, child, make(map[uint32]bool)) {
		return false
	}
	resolved, ok := replay(child)
	return ok && resolved == value
}

func replayResourceStateResult(c ExprCertificate, contract Contract, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (Value, bool) {
	if !stateResultProfileSupported(contract.StateResults.Profiles, c.Profile) ||
		!literalResourceStateCallArgs(c, node, args) || node.Left == 0 || int(node.Left) >= len(c.Nodes) {
		return Unknown(), false
	}
	result := contract.StateResults.Absent
	stateNode := c.Nodes[node.Left]
	stateKey, keyOK := resourceStateResultFactKey(contract.ResourceFamily, args[0], c.Profile)
	if stateNode.Kind != ExprFact || stateNode.Provenance != MutableFactProvenance ||
		!stateNode.Present || !stateNode.Value.Constant() ||
		(stateNode.Value.Min != 0 && stateNode.Value.Min != 1) ||
		!keyOK || stateNode.Symbol != stateKey {
		return Unknown(), false
	}
	state, ok := replayBoundResourceState(c, contract, node, args, replay)
	if !ok {
		return Unknown(), false
	}
	if state.Min == 1 {
		result = contract.StateResults.Present
	}
	return stateResultValue(result)
}

func replayMapResourceResult(c ExprCertificate, node ExprNode, args []Value, transfer string, current Value, replay func(uint32) (Value, bool)) (Value, bool) {
	if c.Profile != EngineEmueraEM || !current.Constant() || (current.Min != 0 && current.Min != 1) ||
		!literalStringCallArgs(c, node, args) {
		return Unknown(), false
	}
	if current.Min == 0 {
		switch transfer {
		case "resource-map-get":
			return String(""), true
		case "resource-map-has", "resource-map-set", "resource-map-remove", "resource-map-size", "resource-map-clear":
			return Constant(-1), true
		}
	}
	if current.Min == 1 {
		switch transfer {
		case "resource-map-has":
			return Interval(0, 1), true
		case "resource-map-set", "resource-map-remove", "resource-map-clear":
			return Constant(1), true
		case "resource-map-size":
			return Interval(0, maxInt()), true
		}
	}
	return Unknown(), false
}

func literalStringCallArgs(c ExprCertificate, node ExprNode, args []Value) bool {
	children, ok := nodeArgs(c, node)
	if !ok || len(children) != len(args) {
		return false
	}
	for i, child := range children {
		if int(child) >= len(c.Nodes) || c.Nodes[child].Kind != ExprString ||
			c.Nodes[child].Provenance != LiteralProvenance || args[i].Kind != StringValue {
			return false
		}
	}
	return true
}

func literalResourceStateCallArgs(c ExprCertificate, node ExprNode, args []Value) bool {
	children, ok := nodeArgs(c, node)
	if !ok || len(children) != len(args) || len(args) == 0 {
		return false
	}
	for i, child := range children {
		if !literalResourceStateCallArg(c, child, args[i]) {
			return false
		}
	}
	return true
}

func literalResourceStateCallArg(c ExprCertificate, child uint32, value Value) bool {
	if int(child) >= len(c.Nodes) || c.Nodes[child].Provenance != LiteralProvenance {
		return false
	}
	node := c.Nodes[child]
	switch node.Kind {
	case ExprString:
		return value.Kind == StringValue && value.Text == node.Symbol
	case ExprInteger:
		return value.Constant() && value == node.Value
	default:
		return false
	}
}

func resourceStateResultFactKey(family string, value Value, profiles ...EngineProfile) (string, bool) {
	switch family {
	case "map":
		if value.Kind == StringValue {
			return "$STATE:MAP:" + value.Text, true
		}
	case "xml":
		if value.Kind == StringValue {
			return "$STATE:XML:" + value.Text, true
		}
		if value.Constant() {
			return "$STATE:XML:" + strconv.Itoa(value.Min), true
		}
	case "datatable":
		if value.Kind == StringValue {
			return "$STATE:DT:" + value.Text, true
		}
	case "graphics":
		if value.Constant() {
			return "$STATE:GRAPHICS:" + strconv.Itoa(value.Min), true
		}
	case "sprite":
		if value.Kind == StringValue {
			profile := EngineCommon
			if len(profiles) != 0 {
				profile = profiles[0]
			}
			key, ok := SpriteResourceKey(value.Text, profile)
			if ok {
				return "$STATE:SPRITE:" + key, true
			}
		}
	}
	return "", false
}

func replayNamedVariableRead(c ExprCertificate, contract Contract, args []Value) (Value, bool) {
	if contract.NamedVariable != "read-int" && contract.NamedVariable != "read-string" ||
		len(args) != 1 || args[0].Kind != StringValue || c.Facts == nil {
		return Unknown(), false
	}
	target, ok := canonicalTarget(args[0].Text, c.NamePolicy, c.SyntaxPolicy)
	if !ok {
		return Unknown(), false
	}
	fact := target
	if strings.Contains(target, ":") {
		fact = "$ARRAY:" + target
	}
	value, ok := c.Facts.Lookup(fact)
	if !ok || value.Auth == "" || contract.NamedVariable == "read-string" != (value.Value.Kind == StringValue) {
		return Unknown(), false
	}
	return value.Value, true
}

func nodeArgs(c ExprCertificate, node ExprNode) ([]uint32, bool) {
	end := int(node.First) + int(node.Count)
	if int(node.First) > len(c.Args) || end > len(c.Args) {
		return nil, false
	}
	return c.Args[int(node.First):end:end], true
}

func validArity(minimum, maximum, count int) bool {
	return count >= minimum && (maximum < 0 || count <= maximum)
}

func builtinResultUnprofiled(name string, args []Value) (Value, bool) {
	if result, ok := builtinResultFunctions[name]; ok {
		return result(args)
	}
	return pkvalue.IntegerBuiltinRange(name, args)
}

var builtinResultFunctions = map[string]func([]Value) (Value, bool){
	"TOSTR": builtinTOSTR, "TOINT": builtinTOINT,
	"POWER": builtinPOWER, "HTML_STRINGLEN": builtinHTMLStringLen,
	"ISNUMERIC": builtinIsNumeric,
	"TOUPPER":   builtinTOUPPER, "TOLOWER": builtinTOLOWER, "GETDISPLAYLINE": builtinDisplayLine,
	"GETBIT": builtinGetBit, "GROUPMATCH": builtinGroupMatch, "NOSAMES": builtinNoSames, "ALLSAMES": builtinAllSames,
}

func oneConstant(args []Value) (Value, bool) {
	if len(args) != 1 || !args[0].Constant() {
		return Unknown(), false
	}
	return args[0], true
}
func builtinTOSTR(args []Value) (Value, bool) {
	value, ok := oneConstant(args)
	if !ok {
		return Unknown(), false
	}
	return String(strconv.Itoa(value.Min)), true
}
func builtinTOINT(args []Value) (Value, bool) {
	if len(args) != 1 || args[0].Kind != StringValue {
		return Unknown(), false
	}
	value, ok := verifierToInt(args[0].Text)
	return Constant(value), ok
}
func builtinPOWER(args []Value) (Value, bool) {
	if len(args) != 2 || !args[0].Constant() || !args[1].Constant() {
		return Unknown(), false
	}
	base, exponent := args[0].Min, args[1].Min
	switch {
	case exponent == 0:
		return Constant(1), true
	case base == 0:
		if exponent > 0 {
			return Constant(0), true
		}
		return Unknown(), false
	case base == 1:
		return Constant(1), true
	case base == -1:
		if exponent < -(1<<53) || exponent > 1<<53 {
			return Unknown(), false
		}
		if exponent&1 == 0 {
			return Constant(1), true
		}
		return Constant(-1), true
	case exponent < 0:
		return Constant(0), true
	}
	return Unknown(), false
}
func builtinHTMLStringLen(args []Value) (Value, bool) {
	if len(args) < 1 || len(args) > 2 || args[0].Kind != StringValue || args[0].Text != "" {
		return Unknown(), false
	}
	return Constant(0), true
}
func builtinIsNumeric(args []Value) (Value, bool) {
	if len(args) != 1 || args[0].Kind != StringValue {
		return Unknown(), false
	}
	value, ok := verifierIsNumeric(args[0].Text)
	if !ok {
		return Unknown(), false
	}
	return Constant(boolean(value)), true
}
func builtinTOUPPER(args []Value) (Value, bool) { return builtinTextCase(args, strings.ToUpper) }
func builtinTOLOWER(args []Value) (Value, bool) { return builtinTextCase(args, strings.ToLower) }
func builtinTextCase(args []Value, transform func(string) string) (Value, bool) {
	if len(args) != 1 || args[0].Kind != StringValue || !verifierASCII(args[0].Text) {
		return Unknown(), false
	}
	return String(transform(args[0].Text)), true
}
func builtinDisplayLine(_ []Value) (Value, bool) {
	return Unknown(), false
}
func builtinGetBit(args []Value) (Value, bool) {
	if len(args) != 2 || !args[0].Constant() || !args[1].Constant() || args[1].Min < 0 || args[1].Min >= 64 {
		return Unknown(), false
	}
	return Constant((args[0].Min >> args[1].Min) & 1), true
}

func homogeneousValues(args []Value) bool {
	if len(args) < 2 {
		return false
	}
	for _, arg := range args {
		if arg.Kind != args[0].Kind || arg.Kind != StringValue && !arg.Constant() {
			return false
		}
	}
	return true
}
func sameBuiltinValue(left, right Value) bool {
	if left.Kind == StringValue {
		return left.Text == right.Text
	}
	return left.Min == right.Min
}
func builtinGroupMatch(args []Value) (Value, bool) {
	if !homogeneousValues(args) {
		return Unknown(), false
	}
	matches := 0
	for _, arg := range args[1:] {
		if sameBuiltinValue(args[0], arg) {
			matches++
		}
	}
	return Constant(matches), true
}
func builtinAllSames(args []Value) (Value, bool) {
	if !homogeneousValues(args) {
		return Unknown(), false
	}
	for _, arg := range args[1:] {
		if !sameBuiltinValue(args[0], arg) {
			return Constant(0), true
		}
	}
	return Constant(1), true
}
func builtinNoSames(args []Value) (Value, bool) {
	if !homogeneousValues(args) {
		return Unknown(), false
	}
	if args[0].Kind == StringValue {
		seen := make(map[string]struct{}, len(args))
		for _, arg := range args {
			if _, exists := seen[arg.Text]; exists {
				return Constant(0), true
			}
			seen[arg.Text] = struct{}{}
		}
	} else {
		seen := make(map[int]struct{}, len(args))
		for _, arg := range args {
			if _, exists := seen[arg.Min]; exists {
				return Constant(0), true
			}
			seen[arg.Min] = struct{}{}
		}
	}
	return Constant(1), true
}

func verifierASCII(text string) bool {
	for i := range len(text) {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}

func authenticatedStringComparison(c ExprCertificate, node ExprNode, replay func(uint32) (Value, bool)) (Value, bool) {
	if node.Symbol != "==" && node.Symbol != "!=" ||
		int(node.Left) >= len(c.Nodes) || int(node.Right) >= len(c.Nodes) {
		return Unknown(), false
	}
	call, literal := c.Nodes[node.Left], c.Nodes[node.Right]
	callID, literalID := node.Left, node.Right
	if call.Kind != ExprCall || literal.Kind != ExprString {
		call, literal = literal, call
		callID, literalID = literalID, callID
	}
	if call.Kind != ExprCall || call.Provenance != BuiltinProvenance || call.Symbol != "CURRENTALIGN" || call.Count != 0 ||
		literal.Kind != ExprString || literal.Provenance != LiteralProvenance {
		return Unknown(), false
	}
	contract, contractOK := certificateMethodContract(c, call, nil)
	if !contractOK || contract.Disposition != "modeled" || !validArity(contract.MinArity, contract.MaxArity, 0) {
		return Unknown(), false
	}
	callValue, callOK := replay(callID)
	literalValue, literalOK := replay(literalID)
	if !callOK || !literalOK || literalValue.Kind != StringValue {
		return Unknown(), false
	}
	if !callValue.Tracked() {
		switch literalValue.Text {
		case "LEFT", "CENTER", "RIGHT":
			return Unknown(), false
		default:
			return Constant(boolean(node.Symbol != "==")), true
		}
	}
	if callValue.Kind != StringValue {
		return Unknown(), false
	}
	return stringBinary(node.Symbol, callValue, literalValue), true
}

func verifierToInt(text string) (int, bool) {
	if text == "" || strings.TrimSpace(text) != text {
		return 0, true
	}
	integer := text
	if dot := strings.IndexByte(text, '.'); dot >= 0 {
		integer = text[:dot]
		for _, character := range text[dot+1:] {
			if character < '0' || character > '9' {
				return 0, false
			}
		}
	}
	base := 10
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") ||
		strings.HasPrefix(text, "0b") || strings.HasPrefix(text, "0B") {
		if separator := strings.IndexByte(text, '_'); separator >= 0 {
			base = 16
			if text[1] == 'b' || text[1] == 'B' {
				base = 2
			}
			if separator == 2 {
				return 0, true
			}
			if _, err := strconv.ParseUint(text[2:separator], base, 64); err == nil {
				return 0, true
			}
			return 0, false
		}
		if integer != text {
			return 0, false
		}
		base = 0
	}
	value, err := strconv.ParseInt(integer, base, 64)
	return int(value), err == nil
}

func verifierIsNumeric(text string) (bool, bool) {
	if !verifierASCII(text) || text == "" {
		return false, text == ""
	}
	start := 0
	if text[0] == '+' || text[0] == '-' {
		start++
	}
	if start == len(text) || text[start] < '0' || text[start] > '9' {
		return false, true
	}
	if text[start] == '0' && start+1 < len(text) && (text[start+1] == 'x' || text[start+1] == 'X' || text[start+1] == 'b' || text[start+1] == 'B') {
		return false, false
	}
	end := start
	for end < len(text) && text[end] >= '0' && text[end] <= '9' {
		end++
	}
	if end-start > 18 {
		return false, false
	}
	if end == len(text) {
		return true, true
	}
	if text[end] == 'e' || text[end] == 'E' || text[end] == 'p' || text[end] == 'P' {
		return false, false
	}
	if text[end] != '.' {
		return false, true
	}
	for _, character := range text[end+1:] {
		if character < '0' || character > '9' {
			return false, true
		}
	}
	return true, true
}

func HasZeroDivision(c ExprCertificate) bool {
	return hasZeroDivision(c, false)
}

// HasZeroDivisionWithArraySnapshot is for readers backed by an immutable source snapshot.
func HasZeroDivisionWithArraySnapshot(c ExprCertificate) bool {
	return hasZeroDivision(c, true)
}

func hasZeroDivision(c ExprCertificate, arraySnapshot bool) bool {
	if c.Root == 0 || int(c.Root) >= len(c.Nodes) || c.SourceRoot != 0 && c.SourceRoot != c.Root {
		return false
	}
	source := c
	if c.SourceRoot != 0 {
		source.Root = c.SourceRoot
	}
	if c.Source != "" && !verifySourceExpression(c.Source, source) {
		return false
	}
	if c.Source != "" {
		c.verifiedSource = &verifiedExpressionSource{text: c.Source, root: source.Root}
	}
	var textFacts *zeroDivisionFacts
	if textIOHasEarlyMutation(c) && c.Facts != nil {
		textFacts = &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
		c.Facts = textFacts
	}
	if hasUnsafeMutationTarget(c, source.Root) {
		return false
	}
	if arraySnapshot {
		if arrays := newZeroDivisionArrays(c); arrays != nil {
			c.zeroDivisionArrays = arrays
			c.ArrayDeclarations = arrays
		}
	}
	var sortFacts *zeroDivisionFacts
	if arrayMSortHasOptionMutation(c) && c.Facts != nil {
		sortFacts = &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
		c.Facts = sortFacts
	}
	if memo := newZeroDivisionMemo(c); memo != nil {
		c.zeroDivisionMemo = memo
		if c.Facts != nil {
			memo.facts = &zeroDivisionFacts{source: c.Facts, values: make(map[string]zeroDivisionFact)}
			c.Facts = memo.facts
		}
	} else if c.zeroDivisionArrays != nil {
		c.ArrayDeclarations = c.zeroDivisionArrays.source
		c.zeroDivisionArrays = nil
	}
	if c.Source != "" && !literalZeroDivisionConstructionValid(c, source.Root, make([]bool, len(c.Nodes))) {
		return false
	}

	if c.Source != "" {
		issue := literalReductionFirstIssue(c, source.Root, make([]bool, len(c.Nodes)), make([]uint8, len(c.Nodes)*2), true)
		if (issue == otherReductionIssue || issue == overflowReductionIssue || issue == unknownReductionIssue) && !HasLiteralZeroDivision(c) {
			return false
		}
	}
	if characterAggregateZeroAfterIncrement(c) || characterAggregateSelectorZeroAfterIncrement(c) {
		return (c.zeroDivisionMemo == nil || c.zeroDivisionMemo.facts == nil || c.zeroDivisionMemo.facts.unchanged()) && (c.zeroDivisionArrays == nil || c.zeroDivisionArrays.unchanged(c))
	}
	if mapSetHasStatefulKey(c) {
		return mapSetZeroAfterKey(c) && (c.zeroDivisionMemo == nil || c.zeroDivisionMemo.facts == nil || c.zeroDivisionMemo.facts.unchanged()) &&
			(c.zeroDivisionArrays == nil || c.zeroDivisionArrays.unchanged(c))
	}
	if textIOHasEarlyMutation(c) {
		return (textIOPrefixZero(c) || replayTextIOZero(c)) && (textFacts == nil || textFacts.unchanged()) && (c.zeroDivisionMemo == nil || c.zeroDivisionMemo.facts == nil || c.zeroDivisionMemo.facts.unchanged()) && (c.zeroDivisionArrays == nil || c.zeroDivisionArrays.unchanged(c))
	}
	if arrayMSortHasOptionMutation(c) {
		return (arrayMSortFirstOptionZero(c) || replayArrayMSortZero(c)) && (sortFacts == nil || sortFacts.unchanged())
	}
	result := validateZeroDivisionNode(c, c.Root, make([]bool, len(c.Nodes)))
	return result.valid && result.fault && (c.zeroDivisionMemo == nil || c.zeroDivisionMemo.facts == nil || c.zeroDivisionMemo.facts.unchanged()) && (c.zeroDivisionArrays == nil || c.zeroDivisionArrays.unchanged(c))
}

type zeroDivisionValidation struct {
	value      Value
	valid      bool
	fault      bool
	arithmetic ArithmeticFailure
}

func validateZeroDivisionNode(c ExprCertificate, id uint32, visiting []bool) zeroDivisionValidation {
	if id == 0 || int(id) >= len(c.Nodes) || visiting[id] {
		return zeroDivisionValidation{}
	}
	visiting[id] = true
	defer func() { visiting[id] = false }()
	node := c.Nodes[id]
	if node.Kind == ExprBinary {
		if !validZeroDivisionBinaryOperator(node.Symbol) {
			return zeroDivisionValidation{}
		}
		if contracts.BinaryFor(node.Symbol).DivisorFirst {
			right := validateZeroDivisionNode(c, node.Right, visiting)
			if !right.valid || right.fault {
				return right
			}
			if !certificatePrefixCompletes(c, node.Right) {
				return zeroDivisionValidation{}
			}
			if right.value.Constant() && right.value.Min == 0 {
				if kind, known := zeroDivisionActualKind(c, node.Left); known && kind != IntegerValue {
					return zeroDivisionValidation{}
				}
				if !preflightZeroDivisionNode(c, node.Left, visiting) {
					return zeroDivisionValidation{}
				}
				return zeroDivisionValidation{valid: true, fault: true}
			}
			if !certificateDivisorAllowsNumerator(c, node) {
				return zeroDivisionValidation{}
			}
			left := validateZeroDivisionNode(c, node.Left, visiting)
			if !left.valid || left.fault {
				return left
			}
			if c.arithmeticFailures && right.value.Constant() && right.value.Min == -1 && left.value.Constant() && left.value.Min == minInt() &&
				zeroDivisionBinaryTypesValid(c, node) && certificatePrefixCompletes(c, node.Left) {
				return zeroDivisionValidation{valid: true, fault: true, arithmetic: DivisionOverflow}
			}
			value, valid := verifyRoot(c, id)
			return zeroDivisionValidation{value: value, valid: valid}
		}
		left := validateZeroDivisionNode(c, node.Left, visiting)
		if !left.valid || left.fault {
			return left
		}
		if !certificatePrefixCompletes(c, node.Left) {
			return zeroDivisionValidation{}
		}
		if skippedBinaryRight(node.Symbol, left.value) {
			value, valid := verifyRoot(c, id)
			return zeroDivisionValidation{value: value, valid: valid}
		}
		if summaryShortCircuitOperator(node.Symbol) {
			canFalse, canTrue := truth(left.value)
			if canFalse && canTrue {
				return zeroDivisionValidation{}
			}
		}
		right := validateZeroDivisionNode(c, node.Right, visiting)
		if !right.valid {
			return right
		}
		if right.fault {
			return right
		}
		if (node.Symbol == "/" || node.Symbol == "%") && right.value.Constant() && right.value.Min == 0 {
			return zeroDivisionValidation{valid: true, fault: true}
		}
		value, valid := verifyRoot(c, id)
		return zeroDivisionValidation{value: value, valid: valid}
	}
	if node.Kind == ExprConditional {
		condition := validateZeroDivisionNode(c, node.Left, visiting)
		if !condition.valid || condition.fault {
			return condition
		}
		if !certificatePrefixCompletes(c, node.Left) {
			return zeroDivisionValidation{}
		}
		if condition.value.Constant() {
			branch := node.Third
			if condition.value.Min != 0 {
				branch = node.Right
			}
			selected := validateZeroDivisionNode(c, branch, visiting)
			if !selected.valid || selected.fault {
				return selected
			}
		} else {
			left := validateZeroDivisionNode(c, node.Right, visiting)
			right := validateZeroDivisionNode(c, node.Third, visiting)
			if !left.valid || !right.valid {
				return zeroDivisionValidation{}
			}
			if left.fault || right.fault {
				if c.arithmeticFailures && left.arithmetic != right.arithmetic {
					return zeroDivisionValidation{}
				}
				return zeroDivisionValidation{valid: left.fault && right.fault, fault: left.fault && right.fault, arithmetic: left.arithmetic}
			}
		}
		value, valid := verifyRoot(c, id)
		return zeroDivisionValidation{value: value, valid: valid}
	}
	if node.Kind == ExprCall || node.Kind == ExprArray {
		if node.Kind == ExprCall && !validZeroDivisionCallNodeAt(c, id, node) {
			return zeroDivisionValidation{}
		}
		if node.Kind == ExprCall && node.Symbol == "MAP_SET" {
			call := c
			call.Root = id
			if mapSetHasStatefulKey(call) {
				fault := mapSetZeroAfterKey(call)
				return zeroDivisionValidation{valid: fault, fault: fault}
			}
		}
		if node.Kind == ExprArray && node.Symbol == "" {
			return zeroDivisionValidation{}
		}
		children, ok := nodeArgs(c, node)
		if !ok {
			return zeroDivisionValidation{}
		}
		if node.Kind == ExprCall {
			if node.Provenance == BuiltinProvenance && aggregateName(node.Symbol) {
				proof, exists := c.AggregateProofs[id]
				if !exists || !proof.Valid() || !aggregateFactsMatch(c, proof) || proof.Node() != id || proof.CallName() != node.Symbol || proof.SourceSHA256() != evidence.DigestText(c.Source) {
					if len(children) == 0 || children[0] == 0 || int(children[0]) >= len(c.Nodes) {
						return zeroDivisionValidation{}
					}
					reference := c.Nodes[children[0]]
					if !characterAggregateReference(c, node.Symbol, reference) {
						switch node.Symbol {
						case "MAXARRAY", "MINARRAY", "SUMARRAY":
							if reference.Kind != ExprArray && reference.Kind != ExprFact {
								return zeroDivisionValidation{}
							}
							reference.Kind = ExprFact
							if !arrayReferenceValid(c, reference, false, node.Symbol == "SUMARRAY", node.Symbol != "SUMARRAY") {
								return zeroDivisionValidation{}
							}
						default:
							return zeroDivisionValidation{}
						}
					}
				}
				children, ok = aggregateEvaluationArguments(c, children)
				if !ok {
					return zeroDivisionValidation{}
				}
			} else if node.Provenance == BuiltinProvenance && node.Symbol == "STRJOIN" && len(children) > 0 && children[0] != 0 && int(children[0]) < len(c.Nodes) && c.Nodes[children[0]].Kind == ExprArray {
				reference := c.Nodes[children[0]]
				selectors, valid := nodeArgs(c, reference)
				reference.Kind = ExprFact
				if !valid || !arrayReferenceValid(c, reference, false, false, false) && !arrayReferenceValid(c, reference, true, false, false) {
					return zeroDivisionValidation{}
				}
				children = append(append([]uint32(nil), children[1:]...), selectors...)
			} else {
				children = evaluatedCallArguments(c, node, children)
			}
		}
		preflight := make([]bool, len(c.Nodes))
		for _, child := range children {
			if !preflightZeroDivisionNode(c, child, preflight) {
				return zeroDivisionValidation{}
			}
		}
		ordered := node.Kind == ExprCall && node.Provenance == BuiltinProvenance && HasResourceArgumentGuards(node.Symbol)
		var writes map[string]Value
		for index, child := range children {
			if ordered && (len(writes) != 0 || index+1 < len(children) && expressionContainsStatefulCall(c, child, map[uint32]bool{})) {
				part := c
				part.Root = child
				value, next, complete, failure := replayOrderedNumericExpression(part, writes)
				if failure.Kind == OrderedZeroDivisor {
					return zeroDivisionValidation{valid: true, fault: true}
				}
				if !complete || !value.Constant() {
					if len(writes) == 0 {
						if result := validateZeroDivisionNode(c, child, visiting); result.fault {
							return result
						}
					}
					return zeroDivisionValidation{}
				}
				writes = next
				continue
			}
			result := validateZeroDivisionNode(c, child, visiting)
			if !result.valid || result.fault {
				return result
			}
			if !certificatePrefixCompletes(c, child) {
				return zeroDivisionValidation{}
			}
			if node.Kind == ExprArray && index+1 < len(children) {
				if kind, known := zeroDivisionActualKind(c, child); !known || kind != IntegerValue {
					return zeroDivisionValidation{}
				}
			}
		}
		if c.arithmeticFailures && node.Kind == ExprCall && node.Provenance == BuiltinProvenance && runtimeNumericDomainFailure(c, node, children) {
			return zeroDivisionValidation{valid: true, fault: true, arithmetic: NumericDomainFailure}
		}
		value, valid := verifyRoot(c, id)
		return zeroDivisionValidation{value: value, valid: valid}
	}
	if node.Kind == ExprUnary || node.Kind == ExprSubstitution {
		if node.Kind == ExprUnary && !validZeroDivisionUnaryOperator(node.Symbol) {
			return zeroDivisionValidation{}
		}
		result := validateZeroDivisionNode(c, node.Left, visiting)
		if !result.valid || result.fault {
			return result
		}
		value, valid := verifyRoot(c, id)
		return zeroDivisionValidation{value: value, valid: valid}
	}
	value, valid := verifyRoot(c, id)
	return zeroDivisionValidation{value: value, valid: valid}
}
