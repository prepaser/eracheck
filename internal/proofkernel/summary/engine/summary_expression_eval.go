package engine

import (
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	contracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"

	"sort"
	"strconv"
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func summaryImpureCommand(command string) bool {
	if command == "" || command == "RETURNF" || strings.HasPrefix(command, "#") ||
		strings.HasPrefix(command, "PP") {
		return false
	}
	switch command {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "SIF":
		return false
	}
	return true
}

func evalSummaryExpression(expression summaryExprRef, params []string, states map[string]summaryState) (value2.Value, bool) {
	return evalSummaryExpressionWithArgs(expression, params, nil, nil, states)
}

func evalSummaryExpressionWithArgs(expression summaryExprRef, params []string, args []value2.Value, refs []bool, states map[string]summaryState, profiles ...value2.EngineProfile) (value2.Value, bool) {
	result := evalSummaryResult(expression, params, args, refs, states, profiles...)
	return result.Value, result.State == pksyntax.ConstantKnown
}

func evalSummaryResult(expression summaryExprRef, params []string, args []value2.Value, refs []bool, states map[string]summaryState, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	return evalSummaryResultIn(expression, params, args, refs, states, nil, profiles...)
}

func evalSummaryResultIn(expression summaryExprRef, params []string, args []value2.Value, refs []bool, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	if !expression.valid() {
		return pksyntax.UnknownConstant()
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger:
		return pksyntax.KnownConstant(Constant(node.value))
	case sourceString:
		return pksyntax.KnownConstant(String(expression.symbol()))
	case sourceIdentifier:
		policy := expression.arena.policy
		index := summaryParameterIndex(params, expression.symbol(), policy)
		if index >= 0 && index < len(args) && args[index].Tracked() {
			return pksyntax.KnownConstant(args[index])
		}
		name, _ := policy.Normalize(policy2.NameVariables, expression.symbol())
		if name == "" && !policy.Configured {
			name = key(expression.symbol())
		}
		if value, ok := environment[name]; ok && value.Tracked() {
			return pksyntax.KnownConstant(value)
		}
		return pksyntax.UnknownConstant()
	case sourceArray:
		return evalSummaryArrayIn(expression, node, params, refs, args, states, environment, profiles...)
	case sourceUnary:
		return pksyntax.UnaryResult(expression.symbol(), evalSummaryResultIn(expression.child(node.left), params, args, refs, states, environment, profiles...))
	case sourceBinary:
		return evalSummaryBinaryIn(expression, node, params, args, refs, states, environment, profiles...)
	case sourceConditional:
		return evalSummaryConditionalIn(expression, node, params, args, refs, states, environment, profiles...)
	case sourceCall:
		return evalSummaryCallIn(expression, node, params, args, refs, states, environment, profiles...)
	}
	return pksyntax.UnknownConstant()
}

func evalSummaryActualsIn(expression summaryExprRef, count int, params []string, refs []bool, args []value2.Value, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) ([]value2.Value, pksyntax.ConstantState) {
	actuals := make([]value2.Value, count)
	for i := range count {
		value := evalSummaryResultIn(expression.arg(i), params, args, refs, states, environment, profiles...)
		if value.State != pksyntax.ConstantKnown {
			return nil, value.State
		}
		actuals[i] = value.Value
	}
	return actuals, pksyntax.ConstantKnown
}
func evalSummaryArrayIn(expression summaryExprRef, node summaryExprNode, params []string, refs []bool, args []value2.Value, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	policy := expression.arena.policy
	name, _ := policy.Normalize(policy2.NameVariables, expression.symbol())
	if name == "" && !policy.Configured {
		name = key(expression.symbol())
	}
	if suffix, ok := summaryExactSuffixIn(expression, params, args, refs, states, environment, profiles...); ok {
		if value, exists := environment[summaryArrayPrefix+name+suffix]; exists && value.Tracked() {
			return pksyntax.KnownConstant(value)
		}
		if index := summaryArrayParameterIndexIn(params, refs, name+suffix, policy); index >= 0 && index < len(args) {
			return compactResult(args[index], args[index].Tracked())
		}
	}
	contract, builtin := verifierContractForCall(name, contracts.VerifierMethodKind, summaryEvaluationProfile(profiles), int(node.count))
	if !builtin || contract.Disposition != "modeled" || contract.ArgumentPolicy != "eager" {
		return pksyntax.UnknownConstant()
	}
	actuals, status := evalSummaryActualsIn(expression, int(node.count), params, refs, args, states, environment, profiles...)
	if status != pksyntax.ConstantKnown {
		return pksyntax.ConstantResult{State: status}
	}
	if value, ok := BuiltinResultForProfile(summaryEvaluationProfile(profiles), name, actuals); ok {
		return compactResult(value, true)
	}
	value, ok := summaryBuiltinResultWithPolicy(name, len(actuals), expression.arena.policy)
	return compactResult(value, ok)
}

func summaryExactSuffixIn(expression summaryExprRef, params []string, args []value2.Value, refs []bool, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) (string, bool) {
	node := expression.node()
	if node.count == 0 {
		return "", false
	}
	var out strings.Builder
	for index := range int(node.count) {
		value := evalSummaryResultIn(expression.arg(index), params, args, refs, states, environment, profiles...)
		if value.State != pksyntax.ConstantKnown || value.Value.Kind != value2.IntegerValue || !value.Value.Constant() {
			return "", false
		}
		out.WriteByte(':')
		out.WriteString(strconv.Itoa(value.Value.Min))
	}
	return out.String(), true
}
func evalSummaryBinaryIn(expression summaryExprRef, node summaryExprNode, params []string, args []value2.Value, refs []bool, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	if expression.symbol() == "/" || expression.symbol() == "%" {
		right := evalSummaryResultIn(expression.child(node.right), params, args, refs, states, environment, profiles...)
		if right.State == pksyntax.ConstantFault || right.State == pksyntax.ConstantKnown && right.Value == Constant(0) {
			return pksyntax.ConstantResult{State: pksyntax.ConstantFault}
		}
		left := evalSummaryResultIn(expression.child(node.left), params, args, refs, states, environment, profiles...)
		return pksyntax.BinaryResult(expression.symbol(), left, right)
	}
	left := evalSummaryResultIn(expression.child(node.left), params, args, refs, states, environment, profiles...)
	if left.State != pksyntax.ConstantKnown {
		return left
	}
	if value, short := pksyntax.ShortCircuit(expression.symbol(), left.Value); short {
		return pksyntax.KnownConstant(value)
	}
	right := evalSummaryResultIn(expression.child(node.right), params, args, refs, states, environment, profiles...)
	return pksyntax.BinaryResult(expression.symbol(), left, right)
}
func evalSummaryConditionalIn(expression summaryExprRef, node summaryExprNode, params []string, args []value2.Value, refs []bool, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	condition := evalSummaryResultIn(expression.child(node.left), params, args, refs, states, environment, profiles...)
	if condition.State != pksyntax.ConstantKnown {
		return condition
	}
	if !condition.Value.Constant() {
		return pksyntax.UnknownConstant()
	}
	if condition.Value.Min != 0 {
		return evalSummaryResultIn(expression.child(node.right), params, args, refs, states, environment, profiles...)
	}
	return evalSummaryResultIn(expression.child(node.third), params, args, refs, states, environment, profiles...)
}
func evalSummaryCallIn(expression summaryExprRef, node summaryExprNode, params []string, args []value2.Value, refs []bool, states map[string]summaryState, environment map[string]value2.Value, profiles ...value2.EngineProfile) pksyntax.ConstantResult {
	policy := expression.arena.policy
	name, nameOK := policy.Normalize(policy2.NameFunctions, expression.symbol())
	if !nameOK || name == "" {
		return pksyntax.UnknownConstant()
	}
	if _, user := states[name]; !user {
		if expression.arena.shadowed[name] {
			return pksyntax.UnknownConstant()
		}
		contract, ok := verifierContractForCall(name, contracts.VerifierMethodKind, summaryEvaluationProfile(profiles), int(node.count))
		if !ok || contract.Disposition != "modeled" || contract.ArgumentPolicy != "eager" {
			return pksyntax.UnknownConstant()
		}
	}
	actuals, status := evalSummaryActualsIn(expression, int(node.count), params, refs, args, states, environment, profiles...)
	if status != pksyntax.ConstantKnown {
		return pksyntax.ConstantResult{State: status}
	}
	if state, ok := states[name]; ok {
		if state.profile != summaryEvaluationProfile(profiles) {
			return pksyntax.UnknownConstant()
		}
		if state.returnKnown {
			return compactResult(state.returnValue, true)
		}
		if state.expression.valid() && len(actuals) == len(state.parameters) {
			targets := state.parameterTargets
			if len(targets) != len(state.parameters) {
				targets = state.parameters
			}
			return evalSummaryResult(state.expression, targets, actuals, state.refParameters, states, profiles...)
		}
		return pksyntax.UnknownConstant()
	}
	if value, ok := BuiltinResultForProfile(summaryEvaluationProfile(profiles), name, actuals); ok {
		return compactResult(value, true)
	}
	value, ok := summaryBuiltinResultWithPolicy(name, len(actuals), policy)
	return compactResult(value, ok)
}

func summaryEvaluationProfile(profiles []value2.EngineProfile) value2.EngineProfile {
	if len(profiles) == 1 {
		return profiles[0]
	}
	return value2.EngineCommon
}

func summaryBuiltinResultWithPolicy(name string, arity int, policy policy2.NamePolicy) (value2.Value, bool) {
	var ok bool
	name, ok = policy.Normalize(policy2.NameFunctions, name)
	if !ok || name == "" {
		return Unknown(), false
	}
	contract, ok := verifierMethodContractAnyRuntime(name, arity)
	if !ok || contract.Disposition != "modeled" ||
		!validArity(contract.ResultMinArity, contract.ResultMaxArity, arity) {
		return Unknown(), false
	}
	switch contract.Result {
	case contracts.ResultExact:
		if contract.Minimum == contract.Maximum {
			return Constant(contract.Minimum), true
		}
	case contracts.ResultBounded:
		return Interval(contract.Minimum, contract.Maximum), true
	}
	return Unknown(), false
}

func summaryExpressionShape(
	expression summaryExprRef,
	params []string,
	refs []bool,
	globals map[string]bool,
	states map[string]summaryState,
	policies ...policy2.NamePolicy,
) (bool, []uint64, []string, []string) {
	shape := newSummaryShape(params, refs, globals, states, policies...)
	ok := shape.visit(expression)
	return ok, summaryShapeResult(shape.dependencies), summaryShapeNames(shape.used), summaryShapeNames(shape.elements)
}

type summaryShape struct {
	policy       policy2.NamePolicy
	params       []string
	refs         []bool
	globals      map[string]bool
	states       map[string]summaryState
	index        map[string]int
	dependencies []uint64
	used         map[string]bool
	elements     map[string]bool
}

func newSummaryShape(params []string, refs []bool, globals map[string]bool, states map[string]summaryState, policies ...policy2.NamePolicy) *summaryShape {
	var policy policy2.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	index := make(map[string]int, len(params))
	for i, param := range params {
		target := normalizeParameterTargetWithPolicy(param, policy)
		if target == "" {
			continue
		}
		index[target] = i
		if base, ok := strings.CutSuffix(target, ":0"); ok {
			index[base] = i
		}
	}
	return &summaryShape{policy: policy, params: params, refs: refs, globals: globals, states: states, index: index, dependencies: make([]uint64, (len(params)+63)/64), used: map[string]bool{}, elements: map[string]bool{}}
}
func (s *summaryShape) visit(current summaryExprRef) bool {
	if !current.valid() {
		return false
	}
	node := current.node()
	if node.kind == sourceInteger || node.kind == sourceString {
		return true
	}
	if node.kind == sourceIdentifier {
		return s.identifier(current)
	}
	if node.kind == sourceUnary {
		if current.symbol() == "++" || current.symbol() == "--" || current.symbol() == "++post" || current.symbol() == "--post" {
			return false
		}
		return s.visit(current.child(node.left))
	}
	if node.kind == sourceBinary {
		return s.visit(current.child(node.left)) && s.visit(current.child(node.right))
	}
	if node.kind == sourceConditional {
		return s.visit(current.child(node.left)) && s.visit(current.child(node.right)) && s.visit(current.child(node.third))
	}
	if node.kind == sourceArray {
		return s.array(current, node)
	}
	if node.kind == sourceCall {
		return s.call(current, node)
	}
	return false
}
func (s *summaryShape) identifier(current summaryExprRef) bool {
	name, _ := s.policy.Normalize(policy2.NameVariables, current.symbol())
	if name == "" && !s.policy.Configured {
		name = key(current.symbol())
	}
	if index, ok := s.index[name]; ok {
		s.dependencies[index/64] |= uint64(1) << uint(index%64)
		return true
	}
	if s.globals[name] {
		s.used[name] = true
		return true
	}
	return false
}
func (s *summaryShape) array(current summaryExprRef, node summaryExprNode) bool {
	name, _ := s.policy.Normalize(policy2.NameVariables, current.symbol())
	if name == "" && !s.policy.Configured {
		name = key(current.symbol())
	}
	if suffix, ok := summaryExactSuffix(current, s.params, s.states); ok {
		if index, formal := s.index[name+suffix]; formal {
			s.dependencies[index/64] |= uint64(1) << uint(index%64)
			return s.arguments(current, node)
		}
		if index := summaryArrayParameterIndexIn(s.params, s.refs, name+suffix, s.policy); index >= 0 {
			s.dependencies[index/64] |= uint64(1) << uint(index%64)
			return s.arguments(current, node)
		}
	}
	if index, formal := s.index[name]; formal && index < len(s.refs) && s.refs[index] && node.count > 0 && node.count <= 2 && s.formalCoordinates(current) {
		s.dependencies[index/64] |= uint64(1) << uint(index%64)
		return true
	}
	if s.globals[name] {
		suffix, ok := summaryExactSuffix(current, s.params, s.states)
		if !ok {
			return false
		}
		s.elements["$ARRAY:"+name+suffix] = true
		return true
	}
	contract, ok := verifierMethodContractAnyRuntime(name, int(node.count))
	return ok && contract.Disposition == "modeled" && summaryPureBuiltin(name) && s.arguments(current, node)
}

func (s *summaryShape) formalCoordinates(expression summaryExprRef) bool {
	for index := range int(expression.node().count) {
		coordinate := expression.arg(index)
		switch coordinate.node().kind {
		case sourceInteger:
			if coordinate.node().value < 0 {
				return false
			}
		case sourceIdentifier, sourceArray, sourceBinary:
			formal, _, ok := summaryRefIndexFormalOffset(coordinate, s.params, s.refs, s.policy)
			if !ok {
				return false
			}
			s.dependencies[formal/64] |= uint64(1) << uint(formal%64)
		default:
			return false
		}
	}
	return true
}
func (s *summaryShape) call(current summaryExprRef, node summaryExprNode) bool {
	name, ok := s.policy.Normalize(policy2.NameFunctions, current.symbol())
	if !ok || name == "" {
		return false
	}
	state, function := s.states[name]
	if function {
		if !state.pure {
			return false
		}
		addSummaryDependencies(s, state)
	} else if current.arena.shadowed[name] {
		return false
	} else {
		_, builtin := verifierMethodContractAnyRuntime(name, int(node.count))
		if !builtin || !summaryPureBuiltinWithPolicy(name, s.policy) {
			return false
		}
	}
	return s.arguments(current, node)
}
func addSummaryDependencies(shape *summaryShape, state summaryState) {
	for _, dependency := range state.globalDependencies {
		shape.used[dependency] = true
	}
	for _, dependency := range state.globalElementDependencies {
		shape.elements[dependency] = true
	}
}
func (s *summaryShape) arguments(current summaryExprRef, node summaryExprNode) bool {
	for i := range int(node.count) {
		if !s.visit(current.arg(i)) {
			return false
		}
	}
	return true
}
func summaryShapeResult(dependencies []uint64) []uint64 {
	for len(dependencies) > 0 && dependencies[len(dependencies)-1] == 0 {
		dependencies = dependencies[:len(dependencies)-1]
	}
	return dependencies
}
func summaryShapeNames(values map[string]bool) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sameStringList(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func summaryPureBuiltin(name string) bool {
	return summaryPureBuiltinWithPolicy(name, defaultNamePolicy())
}

func summaryPureBuiltinWithPolicy(name string, policy policy2.NamePolicy) bool {
	var ok bool
	name, ok = policy.Normalize(policy2.NameFunctions, name)
	if !ok || name == "" {
		return false
	}
	auditPolicy, audited := LookupVerifierSummaryPolicy(name)
	contract, ok := verifierMethodMetadata(name)
	return audited && auditPolicy.Known && auditPolicy.ArgumentsOnly && ok &&
		contract.Disposition == "modeled" && contract.Effect == "pure-or-read" && !runtimeEvaluatesSource(name, contract)
}

func sameDependencies(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sameSourceExpr(left, right summaryExprRef) bool {
	if !left.valid() || !right.valid() {
		return left.valid() == right.valid()
	}
	leftNode, rightNode := left.node(), right.node()
	if leftNode.kind != rightNode.kind || left.symbol() != right.symbol() ||
		leftNode.value != rightNode.value || leftNode.count != rightNode.count {
		return false
	}
	if !sameSourceExpr(left.child(leftNode.left), right.child(rightNode.left)) ||
		!sameSourceExpr(left.child(leftNode.right), right.child(rightNode.right)) ||
		!sameSourceExpr(left.child(leftNode.third), right.child(rightNode.third)) {
		return false
	}
	for i := range int(leftNode.count) {
		if !sameSourceExpr(left.arg(i), right.arg(i)) {
			return false
		}
	}
	return true
}

func validArity(minimum, maximum, count int) bool {
	return count >= minimum && (maximum < 0 || count <= maximum)
}

func runtimeEvaluatesSource(name string, contract contracts.Contract) bool {
	if policy, known := LookupVerifierSummaryPolicy(name); known && policy.Known && policy.EvaluatesSource {
		return true
	}
	return name == "STRFORM" || strings.HasPrefix(name, "PRINTFORMS") || contract.NamedVariable == "read-int" || contract.NamedVariable == "read-string"
}
