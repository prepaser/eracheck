package engine

import (
	"strconv"
	"strings"

	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type summaryDetailedValues struct {
	refElements map[int]map[string]value2.Value
	globals     map[string]value2.Value
}

func transferSummaryDetailedOperation(
	op summaryOperation,
	operands []summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	if op.command == "REPEAT" {
		if len(operands) == 1 {
			value, known := evalCompactSourceConstant(operands[0])
			if known && value.Kind == value2.IntegerValue && value.Constant() && value.Min <= 0 {
				transferDetailedGlobal(environment, "COUNT", Constant(0), true)
			}
		}
		return
	}
	if op.assignment.valid {
		transferSummaryDetailedAssignmentOp(op.assignment, function, globals, environment, states)
		return
	}
	if op.command == "INC" || op.command == "DEC" {
		if len(operands) != 0 {
			transferSummaryDetailedCompound(operands[0], op.command == "INC", function, globals, environment, states)
		}
		return
	}
	if contract, ok := verifierCommandMetadata(op.command); ok {
		for _, index := range contract.MutationTargets {
			if index < 0 || index >= len(operands) {
				continue
			}
			invalidateSummaryDetailedTarget(operands[index], function, globals, environment, states)
		}
	}
}

func transferSummaryDetailedAssignmentOp(
	assignment summaryAssignmentOp,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	refIndex, suffix, global, classified := classifySummaryDetailedTarget(
		assignment.target, function, globals, states,
	)
	if !classified {
		return
	}
	if assignment.rawString {
		invalidateDetailedTarget(environment, refIndex, suffix, global)
		return
	}
	if assignment.operator == "=" {
		value, valueOK := evalSummaryDetailedExpression(assignment.value, function, *environment, states)
		transferDetailedTarget(environment, refIndex, suffix, global, value, valueOK)
		return
	}
	operator, ok := summaryDetailedCompoundOperator(assignment.operator)
	if !ok {
		invalidateDetailedTarget(environment, refIndex, suffix, global)
		return
	}
	left, leftOK := evalSummaryDetailedExpression(assignment.target, function, *environment, states)
	right, rightOK := evalSummaryDetailedExpression(assignment.value, function, *environment, states)
	if !leftOK || !rightOK {
		invalidateDetailedTarget(environment, refIndex, suffix, global)
		return
	}
	value := binary(operator, left, right)
	transferDetailedTarget(environment, refIndex, suffix, global, value, value.Tracked())
}

func transferSummaryDetailedCompound(
	target summaryExprRef,
	increment bool,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	refIndex, suffix, global, classified := classifySummaryDetailedTarget(target, function, globals, states)
	if !classified {
		return
	}
	left, leftOK := evalSummaryDetailedExpression(target, function, *environment, states)
	if !leftOK {
		invalidateDetailedTarget(environment, refIndex, suffix, global)
		return
	}
	operator := "-"
	if increment {
		operator = "+"
	}
	value := binary(operator, left, Constant(1))
	transferDetailedTarget(environment, refIndex, suffix, global, value, value.Tracked())
}

func summaryDetailedCompoundOperator(operator string) (string, bool) {
	if len(operator) != 2 || operator[1] != '=' {
		return "", false
	}
	switch operator[0] {
	case '+', '-', '*', '/', '%', '&', '|', '^':
		return operator[:1], true
	default:
		return "", false
	}
}

func transferDetailedTarget(environment *summaryDetailedValues, refIndex int, suffix, global string, value value2.Value, known bool) {
	if refIndex >= 0 {
		transferDetailedRef(environment, refIndex, suffix, value, known)
		return
	}
	transferDetailedGlobal(environment, global, value, known)
}

func invalidateSummaryDetailedTarget(
	target summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	refIndex, suffix, global, classified := classifySummaryDetailedTarget(target, function, globals, states)
	if classified {
		invalidateDetailedTarget(environment, refIndex, suffix, global)
	}
}

func invalidateDetailedTarget(environment *summaryDetailedValues, refIndex int, suffix, global string) {
	if refIndex >= 0 {
		if values := environment.refElements[refIndex]; values != nil {
			delete(values, suffix)
			if len(values) == 0 {
				delete(environment.refElements, refIndex)
			}
		}
		return
	}
	delete(environment.globals, global)
}

func transferDetailedRef(environment *summaryDetailedValues, index int, suffix string, value value2.Value, known bool) {
	if environment.refElements == nil {
		environment.refElements = map[int]map[string]value2.Value{}
	}
	if environment.refElements[index] == nil {
		environment.refElements[index] = map[string]value2.Value{}
	}
	if known && value.Tracked() {
		environment.refElements[index][suffix] = value
	} else {
		delete(environment.refElements[index], suffix)
	}
}
func transferDetailedGlobal(environment *summaryDetailedValues, name string, value value2.Value, known bool) {
	if environment.globals == nil {
		environment.globals = map[string]value2.Value{}
	}
	if known && value.Tracked() {
		environment.globals[name] = value
	} else {
		delete(environment.globals, name)
	}
	alias := ""
	for _, base := range []string{"COUNT", "TARGET"} {
		if name == base {
			alias = summaryArrayPrefix + base + ":0"
		} else if name == summaryArrayPrefix+base+":0" {
			alias = base
		}
	}
	if alias != "" {
		if known && value.Tracked() {
			environment.globals[alias] = value
		} else {
			delete(environment.globals, alias)
		}
	}
}

func classifySummaryDetailedTarget(
	target summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	states map[string]summaryState,
) (int, string, string, bool) {
	if !target.valid() {
		return -1, "", "", false
	}
	node := target.node()
	name, _ := function.NamePolicy.Normalize(policy.NameVariables, target.symbol())
	if name == "" && !function.NamePolicy.Configured {
		name = key(target.symbol())
	}
	parameters := summaryFunctionParameterTargets(function)
	index := summaryParameterIndex(parameters, name, function.NamePolicy)
	if node.kind == sourceArray {
		suffix, ok := summaryExactSuffix(target, parameters, states)
		if !ok {
			return -1, "", "", false
		}
		if index >= 0 && index < len(function.RefParameters) && function.RefParameters[index] {
			return index, suffix, "", true
		}
		if globals[name] {
			return -1, "", summaryArrayPrefix + name + suffix, true
		}
		return -1, "", "", false
	}
	if node.kind == sourceIdentifier && globals[name] {
		return -1, "", name, true
	}
	return -1, "", "", false
}

func summaryExactSuffix(expression summaryExprRef, parameters []string, states map[string]summaryState) (string, bool) {
	node := expression.node()
	if node.count == 0 {
		return "", false
	}
	var out strings.Builder
	for i := range int(node.count) {
		argument := expression.arg(i)
		value, ok := evalSummaryExpression(argument, parameters, states)
		if !ok || value.Kind != value2.IntegerValue || value.Min != value.Max {
			return "", false
		}
		out.WriteByte(':')
		out.WriteString(strconv.Itoa(value.Min))
	}
	return out.String(), true
}

func evalSummaryDetailedExpression(
	expression summaryExprRef,
	function SummaryFunction,
	environment summaryDetailedValues,
	states map[string]summaryState,
) (value2.Value, bool) {
	if !expression.valid() {
		return Unknown(), false
	}
	node := expression.node()
	switch node.kind {
	case sourceIdentifier:
		name, _ := function.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
		if name == "" && !function.NamePolicy.Configured {
			name = key(expression.symbol())
		}
		if value, ok := environment.globals[name]; ok {
			return value, true
		}
	case sourceArray:
		parameters := summaryFunctionParameterTargets(function)
		suffix, ok := summaryExactSuffix(expression, parameters, states)
		if !ok {
			return Unknown(), false
		}
		name, _ := function.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
		if name == "" && !function.NamePolicy.Configured {
			name = key(expression.symbol())
		}
		if index := summaryParameterIndex(parameters, name, function.NamePolicy); index >= 0 {
			value, exists := environment.refElements[index][suffix]
			return value, exists
		}
		value, exists := environment.globals[summaryArrayPrefix+name+suffix]
		return value, exists
	}
	return evalSummaryExpression(expression, summaryFunctionParameterTargets(function), states)
}

func transferSummaryDetailedOperationCalls(
	at int,
	op summaryOperation,
	operands []summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	transferSummaryDetailedCallList(function.Calls[at], op, operands, function, globals, environment, states)
}

func transferSummaryDetailedOperationCallsFromSource(
	at int,
	op summaryOperation,
	operands []summaryExprRef,
	program summaryProgram,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	calls := summaryExecutableCallsAt(program, at, function.NamePolicy)
	if len(calls) == 0 {
		return
	}
	callActuals := make(map[string][]summaryExprRef, len(program.callSites[at]))
	mandatory := summaryMustOperationCalls(op, operands, function, states)
	ambiguous := make(map[string]bool)
	for _, site := range program.callSites[at] {
		target := keyWithPolicy(site.target, function.NamePolicy, policy.NameFunctions)
		if !mandatory[target] || ambiguous[target] {
			continue
		}
		if _, exists := callActuals[target]; exists {
			delete(callActuals, target)
			ambiguous[target] = true
			continue
		}
		callActuals[target] = program.callSiteActuals(site)
	}
	transferSummaryDetailedCallListWithActuals(
		calls, op, operands, callActuals,
		function, globals, environment, states,
	)
}

func transferSummaryDetailedCallList(
	calls []SummaryCall,
	op summaryOperation,
	operands []summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	transferSummaryDetailedCallListWithActuals(calls, op, operands, nil, function, globals, environment, states)
}

func transferSummaryDetailedCallListWithActuals(
	calls []SummaryCall,
	op summaryOperation,
	operands []summaryExprRef,
	callActuals map[string][]summaryExprRef,
	function SummaryFunction,
	globals map[string]bool,
	environment *summaryDetailedValues,
	states map[string]summaryState,
) {
	if len(calls) == 0 {
		return
	}
	command := key(op.command)
	direct := summaryMandatoryDirectCall(command) || summaryKnownMandatoryFormCall(op, function, states)
	context := summaryDetailedCallContext{
		op: op, operands: operands, callActuals: callActuals, function: function,
		globals: globals, environment: environment, states: states,
	}
	if !direct {
		if len(calls) > 1 {
			invalidateSummaryDetailedCallList(calls, context)
			return
		}
		for _, call := range calls {
			applySummaryDetailedCall(call, context)
		}
		return
	}

	// Arguments are evaluated before a direct call is entered. The call
	// visitor records the direct target first, so replay nested calls first
	// even when the operation also contains a direct call.
	nested := make([]SummaryCall, 0, len(calls))
	directCalls := make([]SummaryCall, 0, 1)
	for _, call := range calls {
		if function.NamePolicy.Equal(policy.NameFunctions, op.target, call.Target) {
			directCalls = append(directCalls, call)
			continue
		}
		nested = append(nested, call)
	}
	if len(nested) > 1 {
		invalidateSummaryDetailedCallList(nested, context)
	} else {
		for _, call := range nested {
			applySummaryDetailedCall(call, context)
		}
	}
	context.direct = true
	for _, call := range directCalls {
		applySummaryDetailedCall(call, context)
	}
}

func invalidateSummaryDetailedCallList(calls []SummaryCall, context summaryDetailedCallContext) {
	for _, call := range calls {
		callee, ok := context.states[call.Target]
		if !ok || call.Optional {
			clear(context.environment.globals)
			clear(context.environment.refElements)
			return
		}
		invalidateSummaryDetailedCallState(callee, context.environment)
	}
}

type summaryDetailedCallContext struct {
	op          summaryOperation
	operands    []summaryExprRef
	callActuals map[string][]summaryExprRef
	function    SummaryFunction
	globals     map[string]bool
	environment *summaryDetailedValues
	states      map[string]summaryState
	direct      bool
}

func applySummaryDetailedCall(call SummaryCall, context summaryDetailedCallContext) {
	callee, ok := context.states[call.Target]
	if !ok {
		clear(context.environment.globals)
		clear(context.environment.refElements)
		return
	}
	if !context.direct {
		invalidateSummaryDetailedCallWrites(callee, context.environment)
		if call.Optional {
			clear(context.environment.globals)
			clear(context.environment.refElements)
			return
		}
		copySummaryCallGlobals(callee, context.globals, context.environment)
		if len(callee.refElements) != 0 || len(callee.refElementKnown) != 0 {
			clear(context.environment.refElements)
			applySummaryDetailedRefCallList(call, callee, context, false)
		}
		return
	}
	if !context.function.NamePolicy.Equal(policy.NameFunctions, context.op.target, call.Target) {
		return
	}
	if call.Optional {
		clear(context.environment.globals)
		clear(context.environment.refElements)
		return
	}
	invalidateSummaryDetailedCallWrites(callee, context.environment)
	copySummaryCallGlobals(callee, context.globals, context.environment)
	applySummaryDetailedRefCallList(call, callee, context, true)
}

func applySummaryDetailedRefCallList(call SummaryCall, callee summaryState, context summaryDetailedCallContext, direct bool) {
	operands, offset := context.operands, 1
	if actuals, ok := context.callActuals[keyWithPolicy(call.Target, context.function.NamePolicy, policy.NameFunctions)]; ok {
		operands, offset = actuals, 0
	} else if !direct {
		return
	}
	for formal, values := range callee.refElements {
		applySummaryDetailedRefCall(formal, values, callee, context, operands, offset)
	}
}

func invalidateSummaryDetailedCallWrites(callee summaryState, environment *summaryDetailedValues) {
	if callee.writes&1 != 0 {
		clear(environment.globals)
	}
	if callee.writes&(2|4) != 0 {
		clear(environment.refElements)
	}
}

func invalidateSummaryDetailedCallState(callee summaryState, environment *summaryDetailedValues) {
	if callee.writes&1 != 0 || len(callee.globalKnown) != 0 {
		clear(environment.globals)
	}
	if callee.writes&(2|4) != 0 || len(callee.refElements) != 0 || len(callee.refElementKnown) != 0 {
		clear(environment.refElements)
	}
}
func copySummaryCallGlobals(callee summaryState, globals map[string]bool, environment *summaryDetailedValues) {
	for name, known := range callee.globalKnown {
		if known && globals[summaryGlobalBase(name)] {
			environment.globals[name] = callee.globalValues[name]
		}
	}
}
func applySummaryDetailedRefCall(
	formal int,
	values map[string]value2.Value,
	callee summaryState,
	context summaryDetailedCallContext,
	operands []summaryExprRef,
	offset int,
) {
	actual := formal + offset
	if actual >= len(operands) || !operands[actual].valid() {
		return
	}
	actualOperand := operands[actual]
	callerRef, baseSuffix, global, ok := classifySummaryDetailedTarget(actualOperand, context.function, context.globals, context.states)
	if !ok && actualOperand.node().kind == sourceIdentifier {
		callerRef = summaryParameterIndex(summaryFunctionParameterTargets(context.function), actualOperand.symbol(), context.function.NamePolicy)
		ok = callerRef >= 0 && callerRef < len(context.function.RefParameters) && context.function.RefParameters[callerRef]
	}
	if !ok {
		return
	}
	for suffix, value := range values {
		if callee.refElementKnown[formal][suffix] {
			storeSummaryDetailedCallValue(context.environment, callerRef, baseSuffix, global, suffix, value)
		}
	}
}
func storeSummaryDetailedCallValue(environment *summaryDetailedValues, ref int, base, global, suffix string, value value2.Value) {
	if ref >= 0 {
		if environment.refElements[ref] == nil {
			environment.refElements[ref] = map[string]value2.Value{}
		}
		environment.refElements[ref][base+suffix] = value
		return
	}
	if global != "" && suffix != "" && !strings.HasPrefix(global, summaryArrayPrefix) {
		global = summaryArrayPrefix + global
	}
	environment.globals[global+suffix] = value
}

func summaryGlobalBase(name string) string {
	name = strings.TrimPrefix(name, summaryArrayPrefix)
	if index := strings.IndexByte(name, ':'); index >= 0 {
		name = name[:index]
	}
	return name
}
