// Package application binds certified summaries to source calls, actual arguments, and FORM targets.
package application

import (
	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	"slices"
	"sort"
	"strconv"
	"strings"

	engine "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type SummaryApplicationReader interface {
	LookupSummary(string) (engine.SummaryCallCapability, bool)
}

type summaryApplicationArgument struct {
	value   value2.Value
	witness *SummaryActualWitness
}

type SummaryApplicationMap map[string]engine.SummaryCallCapability

func (m SummaryApplicationMap) LookupSummary(name string) (engine.SummaryCallCapability, bool) {
	value, ok := m[name]
	return value, ok
}

// BindApplications installs all reachable summary actual and application
// proofs into a lower expression certificate. It evaluates actuals against
// the partially bound DAG, so forward references and nested summary calls do
// not depend on node order.
func BindApplications(certificate *pkexpr.ExprCertificate, summaries SummaryApplicationReader, witnesses map[uint32]SummaryActualWitness) bool {
	if certificate == nil || summaries == nil || certificate.Root == 0 || int(certificate.Root) >= len(certificate.Nodes) {
		return false
	}
	certificate.Summaries = ProofReader(summaries)
	applications := make(map[uint32]evidence.SummaryApplicationProof, len(certificate.SummaryApplications))
	for id, proof := range certificate.SummaryApplications {
		applications[id] = proof
	}
	base := *certificate
	if certificate.Source == "" {
		base.SourceRoot = 0
	} else {
		base.SourceRoot = certificate.Root
	}
	base.SummaryApplications = applications
	reachable := expressionReachableNodes(*certificate)
	pending := make(map[uint32]bool)
	for id := range reachable {
		node := certificate.Nodes[id]
		if node.Kind == pkexpr.ExprCall && node.Provenance == pkexpr.SummaryProvenance {
			pending[id] = true
		}
	}
	for len(pending) != 0 {
		progress := false
		for id := range pending {
			node := certificate.Nodes[id]
			children, ok := expressionCallChildren(*certificate, node)
			if !ok {
				delete(pending, id)
				progress = true
				continue
			}
			actuals := make([]value2.Value, len(children))
			valid := true
			for index, child := range children {
				candidate := base
				candidate.Root = child
				candidate.SummaryApplications = applications
				actuals[index], valid = pkexpr.Verify(candidate)
				if !valid {
					break
				}
			}
			if !valid {
				continue
			}
			if witness, exists := witnesses[id]; exists {
				if !BindSummaryActuals(certificate, id, witness) {
					delete(pending, id)
					progress = true
					continue
				}
			}
			proof, issued := IssueSummaryApplicationProof(SummaryApplicationContext{
				Certificate: *certificate, Summaries: summaries, Witnesses: witnesses,
			}, id, node.Symbol, actuals)
			if !issued {
				delete(pending, id)
				progress = true
				continue
			}
			applications[id] = proof
			delete(pending, id)
			progress = true
		}
		if !progress {
			break
		}
	}
	certificate.SummaryApplications = applications
	return true
}

func expressionReachableNodes(c pkexpr.ExprCertificate) map[uint32]bool {
	seen := map[uint32]bool{}
	var visit func(uint32)
	visit = func(id uint32) {
		if id == 0 || int(id) >= len(c.Nodes) || seen[id] {
			return
		}
		seen[id] = true
		node := c.Nodes[id]
		if node.Kind == pkexpr.ExprArray || node.Kind == pkexpr.ExprCall {
			if int(node.First) <= len(c.Args) && uint64(node.First)+uint64(node.Count) <= uint64(len(c.Args)) {
				for index := uint32(0); index < node.Count; index++ {
					visit(c.Args[node.First+index])
				}
			}
		}
		visit(node.Left)
		visit(node.Right)
		visit(node.Third)
	}
	visit(c.Root)
	return seen
}

func expressionCallChildren(c pkexpr.ExprCertificate, node pkexpr.ExprNode) ([]uint32, bool) {
	if node.Kind != pkexpr.ExprCall || uint64(node.First)+uint64(node.Count) > uint64(len(c.Args)) {
		return nil, false
	}
	return append([]uint32(nil), c.Args[node.First:node.First+node.Count]...), true
}

// BindSummaryActuals authenticates REF witnesses into the lower expression
// certificate. Callers must bind the witness before expression verification;
// mutating the source witness afterwards cannot alter the issued tokens.
func BindSummaryActuals(certificate *pkexpr.ExprCertificate, node uint32, witness SummaryActualWitness) bool {
	if certificate == nil || node == 0 || certificate.Source == "" || witness.Site.Target == "" ||
		!summaryActualContextMatches(*certificate, node, witness) {
		return false
	}
	if certificate.Summaries == nil {
		return false
	}
	capability, ok := certificate.Summaries.LookupSummaryProof(witness.Site.Target)
	if !ok || !capability.Valid() {
		return false
	}
	parameters := capability.Parameters()
	proofs := make(map[int]evidence.SummaryActualProof, len(witness.Site.Actuals))
	for parameter := range witness.Site.Actuals {
		if parameter >= len(parameters) || !parameters[parameter].Ref {
			continue
		}
		if !VerifySummaryActualWitness(witness, witness.Site.Target, parameter) {
			return false
		}
		proof, ok := evidence.IssueSummaryActualProof(evidence.SummaryActualProofInput{
			Function: witness.Site.Target, Parameter: parameter, Node: node,
			CertificateSourceSHA256: evidence.DigestText(certificate.Source),
			ExpressionSHA256:        evidence.DigestText(witness.Expression), CallSourceSHA256: evidence.DigestText(witness.Site.Source),
			DeclarationSHA256: evidence.DigestText(summaryActualDeclarationDigest(witness)),
			EvaluationSHA256:  evidence.DigestText(summaryActualEvaluationDigest(witness)),
			Statement:         witness.Evaluation.Statement, StatementSourceSHA256: witness.Evaluation.SourceDigest,
		})
		if !ok {
			return false
		}
		proofs[parameter] = proof
	}
	if certificate.SummaryActuals == nil {
		certificate.SummaryActuals = make(map[uint32]map[int]evidence.SummaryActualProof)
	}
	certificate.SummaryActuals[node] = proofs
	return true
}

func summaryActualContextMatches(certificate pkexpr.ExprCertificate, node uint32, witness SummaryActualWitness) bool {
	if node == 0 || int(node) >= len(certificate.Nodes) || certificate.Source == "" || witness.Evaluation == nil ||
		witness.Site.NamePolicy.Revision() != certificate.NamePolicy.Revision() || witness.Site.SyntaxPolicy.Revision() != certificate.SyntaxPolicy.Revision() || witness.Site.Profile != certificate.Profile {
		return false
	}
	nodeValue := certificate.Nodes[node]
	if nodeValue.Kind != pkexpr.ExprCall || nodeValue.Provenance != pkexpr.SummaryProvenance ||
		!certificate.NamePolicy.Equal(policy2.NameFunctions, nodeValue.Symbol, witness.Site.Target) {
		return false
	}
	if !withSourceExpressionNamePolicy(certificate.Source, certificate.NamePolicy, certificate.SyntaxPolicy, func(expression syntax.Ref) bool {
		return summaryExpressionCallCount(expression) == 1
	}) || !pkexpr.VerifyStatementEvaluation(certificate, witness.Evaluation) {
		return false
	}
	callCertificate := certificate
	callCertificate.Root = node
	return engine.VerifySourceExpression(witness.Expression, callCertificate)
}

func summaryActualDeclarationDigest(witness SummaryActualWitness) string {
	keys := make([]int, 0, len(witness.Declarations))
	for parameter := range witness.Declarations {
		keys = append(keys, parameter)
	}
	sort.Ints(keys)
	var builder strings.Builder
	for _, parameter := range keys {
		declaration := witness.Declarations[parameter]
		builder.WriteString(declaration.Name)
		builder.WriteByte(0)
		builder.WriteString(declaration.Digest)
		builder.WriteByte(0)
	}
	return builder.String()
}

func summaryActualEvaluationDigest(witness SummaryActualWitness) string {
	if witness.Evaluation == nil {
		return witness.Expression
	}
	return witness.Expression + "\x00" + witness.Evaluation.SourceDigest + "\x00" +
		strconv.Itoa(int(witness.Evaluation.Statement)) + ":" + strconv.Itoa(witness.Evaluation.Operand) + ":" +
		strconv.Itoa(witness.Evaluation.Start) + ":" + strconv.Itoa(witness.Evaluation.End)
}

// SummaryApplicationContext is the issuer-side view used after the summary
// verifier has authenticated a call. It contains no caller-controlled proof
// flags; each capability is revalidated before application.
type SummaryApplicationContext struct {
	Certificate pkexpr.ExprCertificate
	Summaries   SummaryApplicationReader
	Witnesses   map[uint32]SummaryActualWitness
}

type summaryApplicationContext struct {
	SummaryApplicationContext
	facts map[string]bool
}

func certificateBuiltinMethod(c pkexpr.ExprCertificate, name string) bool {
	if c.UseVerifierContracts {
		return len(engine.LookupVerifierContracts(name, contracts.VerifierMethodKind)) != 0
	}
	_, ok := c.Contracts[name]
	return ok
}

// IssueSummaryApplicationProof evaluates one summary call with the original
// source-bound application rules and seals its result for expr consumers.
func IssueSummaryApplicationProof(context SummaryApplicationContext, node uint32, name string, actuals []value2.Value) (evidence.SummaryApplicationProof, bool) {
	if node == 0 || context.Summaries == nil {
		return evidence.SummaryApplicationProof{}, false
	}
	normalizedName, normalized := context.Certificate.NamePolicy.Normalize(policy2.NameFunctions, name)
	if !normalized || normalizedName == "" {
		return evidence.SummaryApplicationProof{}, false
	}
	capability, exists := context.Summaries.LookupSummary(normalizedName)
	if !exists || !capability.ValidRevision() {
		return evidence.SummaryApplicationProof{}, false
	}
	state, ok := capability.StateSnapshot()
	if !ok {
		return evidence.SummaryApplicationProof{}, false
	}
	normalCompletion := capability.Completes(normalizedName, actuals)
	for index, ref := range state.RefParameters {
		if !ref {
			continue
		}
		witness, bound := context.Witnesses[node]
		if index >= len(actuals) || !bound || !summaryActualContextMatches(context.Certificate, node, witness) {
			return evidence.SummaryApplicationProof{}, false
		}
	}
	runtime := &summaryApplicationContext{SummaryApplicationContext: context, facts: map[string]bool{}}
	arguments := make([]summaryApplicationArgument, len(actuals))
	if witness, ok := context.Witnesses[node]; ok {
		if !summaryActualContextMatches(context.Certificate, node, witness) {
			return evidence.SummaryApplicationProof{}, false
		}
		for index := range arguments {
			arguments[index].witness = &witness
		}
	}
	value, applied := applyCertifiedSummary(runtime, normalizedName, argumentsWithValues(arguments, actuals), map[string]bool{})
	if !applied && !normalCompletion {
		return evidence.SummaryApplicationProof{}, false
	}
	if !applied {
		value = engine.Unknown()
	}
	if applied && !normalCompletion && hasSummaryRefParameterState(state) {
		normalCompletion = refReturnApplicationCompletes(runtime, node, capability, actuals)
	}
	facts := make([]evidence.SummaryApplicationFact, 0, len(runtime.facts))
	for name := range runtime.facts {
		if context.Certificate.Facts == nil {
			return evidence.SummaryApplicationProof{}, false
		}
		fact, exists := context.Certificate.Facts.Lookup(name)
		if !exists || fact.Auth == "" {
			return evidence.SummaryApplicationProof{}, false
		}
		facts = append(facts, evidence.SummaryApplicationFact{Name: name, Auth: fact.Auth, Value: evidence.ValueProjection{Kind: uint8(fact.Value.Kind), Min: fact.Value.Min, Max: fact.Value.Max, Text: fact.Value.Text}})
	}
	callSource := evidence.DigestText(context.Certificate.Source)
	if context.Certificate.Source == "" {
		for _, ref := range state.RefParameters {
			if ref {
				return evidence.SummaryApplicationProof{}, false
			}
		}
	}
	values := make([]evidence.ValueProjection, len(actuals))
	for index, argument := range actuals {
		if index < len(state.RefParameters) && state.RefParameters[index] {
			argument = engine.Unknown()
		}
		values[index] = evidence.ValueProjection{Kind: uint8(argument.Kind), Min: argument.Min, Max: argument.Max, Text: argument.Text}
	}
	return evidence.IssueSummaryApplicationProof(evidence.SummaryApplicationProofInput{
		Function: normalizedName, Node: node, CertificateSourceSHA256: callSource, CallSourceSHA256: callSource,
		Capability: capability.CallProof(), Actuals: values, Facts: facts,
		ResultKnown: applied, NormalCompletion: normalCompletion,
		Result: evidence.ValueProjection{Kind: uint8(value.Kind), Min: value.Min, Max: value.Max, Text: value.Text},
	})
}

func refReturnApplicationCompletes(runtime *summaryApplicationContext, node uint32, capability engine.SummaryCallCapability, actuals []value2.Value) bool {
	context := runtime.SummaryApplicationContext
	state, ok := capability.StateSnapshot()
	if !ok {
		return false
	}
	const required = engine.SummaryReturnExpression | engine.SummaryDependencies | engine.SummaryPurity
	expressionSource := capability.CallProof().Expression()
	if !capability.HasBranchReturn() && (!state.DirectRefReturn || !state.Pure || state.Fields&required != required || expressionSource == "") {
		return false
	}
	children, ok := expressionCallChildren(context.Certificate, context.Certificate.Nodes[node])
	if !ok || len(children) != len(state.Parameters) || len(actuals) != len(children) {
		return false
	}
	for index, child := range children {
		if index < len(state.RefParameters) && state.RefParameters[index] {
			witness, exists := context.Witnesses[node]
			if !exists || !summaryActualContextMatches(context.Certificate, node, witness) {
				return false
			}
			continue
		}
		if !pkexpr.CertificatePrefixCompletes(context.Certificate, child) {
			return false
		}
		value, valid := pkexpr.VerifyRoot(context.Certificate, child)
		if !valid || !value.Constant() || value != actuals[index] {
			return false
		}
	}
	args := make([]summaryApplicationArgument, len(actuals))
	values := append([]value2.Value(nil), actuals...)
	for index := range args {
		args[index].value = values[index]
		if index < len(state.RefParameters) && state.RefParameters[index] {
			values[index] = engine.Unknown()
			witness := context.Witnesses[node]
			args[index].witness = &witness
		}
	}
	if capability.HasBranchReturn() {
		normalized, valid := capability.BranchReturnActuals(values)
		if !valid {
			return false
		}
		refs, valid := branchReturnWitnessFacts(runtime, capability, args, normalized)
		if !valid {
			return false
		}
		value, valid := capability.BranchReturnWithRefs(normalized, refs)
		return valid && value.Constant()
	}
	var value value2.Value
	valid := withSourceExpressionNamePolicy(expressionSource, state.Policy, state.Syntax, func(expression syntax.Ref) bool {
		if !refCompletionExpression(expression, state) {
			return false
		}
		var ok bool
		value, ok = evaluateSummaryApplication(runtime, expression, state, args, map[string]bool{})
		return ok
	})
	return valid && value.Constant()
}

func hasSummaryRefParameterState(state engine.CapabilityState) bool {
	for _, ref := range state.RefParameters {
		if ref {
			return true
		}
	}
	return false
}

func refCompletionExpression(expression syntax.Ref, state engine.CapabilityState) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		index := engine.SummaryParameterIndex(state.ParameterTargets, expression.Symbol(), state.Policy)
		return index >= 0 && index < len(state.ParameterKinds) && state.ParameterKinds[index] == value2.IntegerValue
	case syntax.Array:
		parameter := summaryArrayParameterIndex(state, expression.Symbol())
		if parameter < 0 || !engine.SummaryReadOnlyRef(state, parameter) {
			return false
		}
		for index := range int(node.Count) {
			if !refCompletionExpression(expression.Arg(index), state) {
				return false
			}
		}
		return true
	case syntax.Unary:
		return pkexpr.ValidZeroDivisionUnaryOperator(expression.Symbol()) && refCompletionExpression(expression.Child(node.Left), state)
	case syntax.Binary:
		switch expression.Symbol() {
		case "+", "-", "*", "==", "!=", "<>", "<", "<=", ">", ">=", "&&", "||", "^^", "!&", "!|":
			return refCompletionExpression(expression.Child(node.Left), state) && refCompletionExpression(expression.Child(node.Right), state)
		default:
			return false
		}
	case syntax.Conditional:
		return refCompletionExpression(expression.Child(node.Left), state) && refCompletionExpression(expression.Child(node.Right), state) && refCompletionExpression(expression.Child(node.Third), state)
	default:
		return false
	}
}

func argumentsWithValues(arguments []summaryApplicationArgument, values []value2.Value) []summaryApplicationArgument {
	for index := range arguments {
		arguments[index].value = values[index]
	}
	return arguments
}

func applyCertifiedSummary(context *summaryApplicationContext, name string, actuals []summaryApplicationArgument, active map[string]bool) (value2.Value, bool) {
	c := context.Certificate
	name, ok := c.NamePolicy.Normalize(policy2.NameFunctions, name)
	if !ok || name == "" {
		return engine.Unknown(), false
	}
	if context.Summaries == nil || active[name] || len(active) >= 128 {
		return engine.Unknown(), false
	}
	bundle, ok := context.Summaries.LookupSummary(name)
	state, stateOK := bundle.StateSnapshot()
	if !ok || !stateOK || !bundle.ValidForProfile(c.Profile) || state.Name != name || state.Policy.Revision() != c.NamePolicy.Revision() || state.Syntax.Revision() != c.SyntaxPolicy.Revision() {
		return engine.Unknown(), false
	}
	if len(actuals) > len(state.Parameters) {
		return engine.Unknown(), false
	}
	for index, value := range actuals {
		if index < len(state.RefParameters) && state.RefParameters[index] {
			if value.witness == nil || !VerifySummaryActualWitness(*value.witness, name, index) ||
				!bundle.ReadOnlyRefParameter(index) || !SummaryRefActualRankMatches(state, *value.witness, index) {
				return engine.Unknown(), false
			}
			if bundle.BranchReturnRefIndex() == index && !bundle.RefIndexCallAllowed(value.witness.Expression) {
				return engine.Unknown(), false
			}
		}
		if index >= len(state.ParameterKinds) || state.ParameterKinds[index] == value2.UnknownValue ||
			value.value.Kind != value2.UnknownValue && value.value.Kind != state.ParameterKinds[index] {
			return engine.Unknown(), false
		}
	}
	for index := len(actuals); index < len(state.Parameters); index++ {
		if index >= len(state.ParameterOptional) || !state.ParameterOptional[index] ||
			index < len(state.RefParameters) && state.RefParameters[index] {
			return engine.Unknown(), false
		}
	}
	values := make([]value2.Value, len(actuals))
	for index, actual := range actuals {
		values[index] = actual.value
		if index < len(state.RefParameters) && state.RefParameters[index] {
			values[index] = engine.Unknown()
		}
	}
	if bundle.HasBranchReturn() {
		if normalized, branchOK := bundle.BranchReturnActuals(values); branchOK {
			refs, refsOK := branchReturnWitnessFacts(context, bundle, actuals, normalized)
			if refsOK {
				if value, ok := bundle.BranchReturnWithRefs(normalized, refs); ok {
					return value, true
				}
			}
			if value, ok := bundle.BranchReturn(normalized); ok {
				return value, true
			}
		}
	}
	if state.Fields&engine.SummaryReturnValue != 0 && state.ReturnKnown {
		return state.ReturnValue, true
	}
	if state.LiteralZeroReturn && len(actuals) == 1 && actuals[0].value == engine.Constant(0) {
		return engine.Constant(0), true
	}
	const required = engine.SummaryReturnExpression | engine.SummaryDependencies | engine.SummaryPurity
	if state.Fields&required != required || !state.Pure || state.Expression == "" {
		return engine.Unknown(), false
	}
	args := append([]summaryApplicationArgument(nil), actuals...)
	for index := len(args); index < len(state.Parameters); index++ {
		if index >= len(state.ParameterDefaults) || state.ParameterDefaults[index] == "" {
			return engine.Unknown(), false
		}
		var value value2.Value
		if !withSourceExpressionNamePolicy(state.ParameterDefaults[index], state.Policy, state.Syntax, func(expression syntax.Ref) bool {
			var valid bool
			value, valid = evalCompactSourceConstant(expression)
			return valid
		}) {
			return engine.Unknown(), false
		}
		args = append(args, summaryApplicationArgument{value: value})
		if index < len(state.ParameterKinds) && state.ParameterKinds[index] != value2.UnknownValue && value.Kind != state.ParameterKinds[index] {
			return engine.Unknown(), false
		}
	}
	active[name] = true
	defer delete(active, name)
	var value value2.Value
	ok = withSourceExpressionNamePolicy(state.Expression, state.Policy, state.Syntax, func(expression syntax.Ref) bool {
		var valid bool
		value, valid = evaluateSummaryApplication(context, expression, state, args, active)
		return valid
	})
	return value, ok
}

func branchReturnWitnessFacts(context *summaryApplicationContext, cap engine.SummaryCallCapability, actuals []summaryApplicationArgument, values []value2.Value) (map[int]map[string]value2.Value, bool) {
	c := context.Certificate
	index := cap.BranchReturnRefIndex()
	if index < 0 {
		return nil, true
	}
	if index >= len(actuals) || actuals[index].witness == nil {
		return nil, false
	}
	actualsAtSite := actuals[index].witness.Site.Actuals
	if index >= len(actualsAtSite) {
		return nil, false
	}
	actual := actualsAtSite[index]
	if actual.Name == "" || (actual.Kind != CallSiteActualName && actual.Kind != CallSiteActualWholeArray) {
		return nil, false
	}
	selected, suffix, ok := cap.SelectedBranchRef(values)
	if !ok {
		return nil, false
	}
	if selected < 0 {
		return nil, true
	}
	if selected != index {
		return nil, false
	}
	declaration, ok := actuals[index].witness.Declarations[index]
	if !ok || !concreteSummaryArrayDeclaration(declaration) {
		return nil, false
	}
	dimensions := proofsource.DeclarationDimensions(declaration)
	if !validSummaryArraySuffix(suffix, dimensions) || c.Facts == nil {
		return nil, false
	}
	base, baseOK := c.NamePolicy.Normalize(policy2.NameVariables, actual.Name)
	if !baseOK || base == "" {
		return nil, false
	}
	name := "$ARRAY:" + base + suffix
	fact, exists := actuals[index].witness.Facts[name]
	if !exists || fact.Auth == "" || !fact.Value.Constant() || fact.Value.Kind != value2.IntegerValue {
		return nil, false
	}
	stateFact, present := c.Facts.Lookup(name)
	if !present || stateFact != fact {
		return nil, false
	}
	context.facts[name] = true
	return map[int]map[string]value2.Value{index: {suffix: fact.Value}}, true
}

func SummaryRefActualRankMatches(state engine.CapabilityState, witness SummaryActualWitness, parameter int) bool {
	if parameter < 0 || parameter >= len(state.RefDimensions) {
		return false
	}
	declaration, ok := witness.Declarations[parameter]
	if !ok || !concreteSummaryArrayDeclaration(declaration) {
		return false
	}
	formal := state.RefDimensions[parameter]
	actual := proofsource.DeclarationDimensions(declaration)
	return len(formal) != 0 && len(formal) == len(actual)
}

func summaryArrayParameterIndex(state engine.CapabilityState, target string) int {
	return engine.SummaryArrayParameterIndex(state, target)
}

func evaluateSummaryApplication(context *summaryApplicationContext, expression syntax.Ref, state engine.CapabilityState, args []summaryApplicationArgument, active map[string]bool) (value2.Value, bool) {
	c := context.Certificate
	node := expression.Node()
	name := ""
	if node.Kind == syntax.Identifier || node.Kind == syntax.Array || node.Kind == syntax.Call {
		namespace := policy2.NameVariables
		if node.Kind == syntax.Call {
			namespace = policy2.NameFunctions
		}
		var ok bool
		name, ok = state.Policy.Normalize(namespace, expression.Symbol())
		if !ok || name == "" {
			return engine.Unknown(), false
		}
	}
	eval := func(child syntax.Ref) (value2.Value, bool) {
		return evaluateSummaryApplication(context, child, state, args, active)
	}
	switch node.Kind {
	case syntax.Integer:
		return engine.Constant(node.Value), true
	case syntax.String:
		return engine.String(expression.Symbol()), true
	case syntax.Identifier:
		if index := engine.SummaryParameterIndex(state.ParameterTargets, name, state.Policy); index >= 0 {
			if index >= len(args) {
				return engine.Unknown(), false
			}
			return args[index].value, args[index].value.Tracked()
		}
		if c.Facts != nil && slices.Contains(state.GlobalDependencies, name) {
			fact, ok := c.Facts.Lookup(name)
			if ok {
				context.facts[name] = true
			}
			return fact.Value, ok && fact.Value.Tracked()
		}
	case syntax.Unary:
		value, ok := eval(expression.Child(node.Left))
		return pkexpr.ReplayUnaryValue(expression.Symbol(), value, ok)
	case syntax.Binary:
		left, ok := eval(expression.Child(node.Left))
		if !ok {
			return engine.Unknown(), false
		}
		if value, done := syntax.ShortCircuit(expression.Symbol(), left); done {
			return value, true
		}
		right, ok := eval(expression.Child(node.Right))
		return pkexpr.ReplayBinaryValues(expression.Symbol(), left, true, right, ok)
	case syntax.Conditional:
		condition, ok := eval(expression.Child(node.Left))
		if !ok {
			return engine.Unknown(), false
		}
		if condition.Constant() {
			if condition.Min != 0 {
				return eval(expression.Child(node.Right))
			}
			return eval(expression.Child(node.Third))
		}
		left, leftOK := eval(expression.Child(node.Right))
		right, rightOK := eval(expression.Child(node.Third))
		return engine.JoinValues(left, right), leftOK && rightOK
	case syntax.Array, syntax.Call:
		values := make([]value2.Value, int(node.Count))
		for index := range values {
			var ok bool
			values[index], ok = eval(expression.Arg(index))
			if !ok {
				return engine.Unknown(), false
			}
		}
		if node.Kind == syntax.Array {
			factName := "$ARRAY:" + name
			for _, index := range values {
				if !index.Constant() {
					return engine.Unknown(), false
				}
				factName += ":" + strconv.Itoa(index.Min)
			}
			if index := summaryArrayParameterIndex(state, factName[len("$ARRAY:"):]); index >= 0 {
				if index >= len(args) {
					return engine.Unknown(), false
				}
				if index < len(state.RefParameters) && state.RefParameters[index] && args[index].witness != nil {
					for coordinate := range int(node.Count) {
						if _, _, formal := summaryRefIndexFormalOffset(expression.Arg(coordinate), state.ParameterTargets, state.RefParameters, state.Policy); formal &&
							!summaryRefIndexApplicationAllowed(state, args) {
							return engine.Unknown(), false
						}
					}
					target := state.ParameterTargets[index]
					if separator := strings.IndexByte(target, ':'); separator >= 0 {
						target = target[:separator]
					}
					value, valid := summaryActualFact(c, *args[index].witness, index, factName[len("$ARRAY:")+len(target):])
					if valid && index < len(args[index].witness.Site.Actuals) {
						actual := args[index].witness.Site.Actuals[index]
						if factKey := engine.CanonicalRuntimeFactLineage("$ARRAY:"+actual.Name+factName[len("$ARRAY:")+len(target):], c.NamePolicy); factKey != "" {
							context.facts[factKey] = true
						}
					}
					return value, valid
				}
				return args[index].value, true
			}
			if c.Facts != nil && slices.Contains(state.GlobalElementDependencies, factName) {
				fact, ok := c.Facts.Lookup(factName)
				if ok {
					context.facts[factName] = true
				}
				return fact.Value, ok
			}
		}
		if certificateBuiltinMethod(c, name) {
			contract, exists := engine.SummaryMethodContract(c, pkexpr.ExprNode{Symbol: name}, values)
			if !exists {
				return engine.Unknown(), false
			}
			if contract.Effect != "pure-or-read" || contract.Transfer != "none" {
				return engine.Unknown(), false
			}
			return pkexpr.ReplayBuiltinCall(c, pkexpr.ExprNode{Symbol: name}, values)
		}
		if node.Kind == syntax.Call {
			arguments := make([]summaryApplicationArgument, len(values))
			for index, value := range values {
				arguments[index].value = value
			}
			return applyCertifiedSummary(context, name, arguments, active)
		}
	}
	return engine.Unknown(), false
}

func withSourceExpressionNamePolicy(source string, names policy2.NamePolicy, policy policy2.SyntaxPolicy, use func(syntax.Ref) bool) bool {
	expression, ok := syntax.Parse(syntax.NewArena(), source, names, policy)
	return ok && use(expression)
}

func evalCompactSourceConstant(expression syntax.Ref) (value2.Value, bool) {
	value, state := syntax.EvaluateConstant(expression, nil, expression.Policy())
	return value, state == syntax.ConstantKnown
}

func summaryExpressionCallCount(expression syntax.Ref) int {
	node := expression.Node()
	count := 0
	if node.Kind == syntax.Call {
		count++
	}
	switch node.Kind {
	case syntax.Unary:
		count += summaryExpressionCallCount(expression.Child(node.Left))
	case syntax.Binary:
		count += summaryExpressionCallCount(expression.Child(node.Left)) + summaryExpressionCallCount(expression.Child(node.Right))
	case syntax.Conditional:
		count += summaryExpressionCallCount(expression.Child(node.Left)) + summaryExpressionCallCount(expression.Child(node.Right)) + summaryExpressionCallCount(expression.Child(node.Third))
	case syntax.Array, syntax.Call:
		for _, child := range expression.Args() {
			count += summaryExpressionCallCount(child)
		}
	}
	return count
}

func summaryRefIndexFormalOffset(expression syntax.Ref, parameters []string, refs []bool, policy policy2.NamePolicy) (int, int, bool) {
	slot := func(expr syntax.Ref) (int, bool) {
		node := expr.Node()
		target, ok := policy.Normalize(policy2.NameVariables, expr.Symbol())
		if !ok || target == "" {
			return -1, false
		}
		switch node.Kind {
		case syntax.Identifier:
		case syntax.Array:
			arg := expr.Arg(0).Node()
			if node.Count != 1 || arg.Kind != syntax.Integer || arg.Value < 0 {
				return -1, false
			}
			target += ":" + strconv.Itoa(arg.Value)
		default:
			return -1, false
		}
		index := engine.SummaryParameterIndex(parameters, target, policy)
		return index, index >= 0 && index < len(refs) && !refs[index]
	}
	if index, ok := slot(expression); ok {
		return index, 0, true
	}
	node := expression.Node()
	if node.Kind != syntax.Binary || expression.Symbol() != "+" && expression.Symbol() != "-" {
		return -1, 0, false
	}
	left, right := expression.Child(node.Left), expression.Child(node.Right)
	if index, ok := slot(left); ok {
		value, valid := evalCompactSourceConstant(right)
		if !valid || !value.Constant() || value.Kind != value2.IntegerValue || expression.Symbol() == "-" && value.Min == -int(^uint(0)>>1)-1 {
			return -1, 0, false
		}
		if expression.Symbol() == "-" {
			return index, -value.Min, true
		}
		return index, value.Min, true
	}
	if expression.Symbol() == "+" {
		if index, ok := slot(right); ok {
			value, valid := evalCompactSourceConstant(left)
			if valid && value.Constant() && value.Kind == value2.IntegerValue {
				return index, value.Min, true
			}
		}
	}
	return -1, 0, false
}

func summaryRefIndexApplicationAllowed(state engine.CapabilityState, args []summaryApplicationArgument) bool {
	if !engine.SummaryStateCallArity(state, uint16(len(args))) {
		return false
	}
	var witness *SummaryActualWitness
	for index, arg := range args {
		if index < len(state.RefParameters) && state.RefParameters[index] {
			witness = arg.witness
		} else if arg.value.Kind != value2.IntegerValue || !arg.value.Constant() {
			return false
		}
	}
	return witness != nil && engine.RefIndexStateAllowed(state, witness.Expression)
}
