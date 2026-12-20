package engine

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkresource "github.com/prepaser/eracheck/internal/proofkernel/resource"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func LiteralAssignmentCallCannotReturn(function SummaryFunction, index int) bool {
	authority := function.CFG.Authority
	if authority == nil || !authority.Valid() || index < 0 || index >= len(function.CFG.Nodes) {
		return false
	}
	left, right, operator, ok := syntax.AssignmentParts(function.CFG.Nodes[index].Source, function.SyntaxPolicy)
	if !ok || operator != "=" || !strings.Contains(right, "(") {
		return false
	}
	current, ok := CurrentSourceFunction(authority, function.Name)
	if !ok || current.CFG.FunctionIdentity != function.CFG.FunctionIdentity || index >= len(current.CFG.Nodes) || current.CFG.Nodes[index].Source != function.CFG.Nodes[index].Source {
		return false
	}
	var target string
	if !withSourceExpressionNamePolicy(left, current.NamePolicy, current.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		target, ok = current.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
		return ok && target != "" && !strings.ContainsAny(target, ":@$")
	}) {
		return false
	}
	declarations, complete := summaryFunctionSourceDeclarations(current)
	if !complete {
		return false
	}
	found := false
	for _, declaration := range declarations {
		if summaryDeclarationName(declaration.Source, current.NamePolicy) != target {
			continue
		}
		command, rest, known := summaryEffectiveDeclarationCommand(declaration.Source, current.Profile, current.SyntaxPolicy)
		fields := strings.Fields(rest)
		if found || !known || command != "#DIM" || len(fields) != 1 || !current.NamePolicy.Equal(policy.NameVariables, fields[0], target) {
			return false
		}
		found = true
	}
	if !found {
		return false
	}
	return withSourceExpressionNamePolicy(right, current.NamePolicy, current.SyntaxPolicy, func(call summaryExprRef) bool {
		if call.node().kind != sourceCall {
			return false
		}
		if _, builtin := verifierContractForCall(call.symbol(), contracts.VerifierMethodKind, current.Profile, int(call.node().count)); builtin {
			return false
		}
		callee, _, valid := CurrentCallee(authority, call.symbol())
		if !valid || len(callee.Parameters) != int(call.node().count) {
			return false
		}
		actuals := make([]int, int(call.node().count))
		for i := range actuals {
			value, state := syntax.EvaluateConstant(call.arg(i).syntaxRef(), nil, current.NamePolicy)
			if state != syntax.ConstantKnown || !value.Constant() || value.Kind != IntegerValue {
				return false
			}
			actuals[i] = value.Min
		}
		return terminalOutcome(callee, nil, actuals).Completion == expr.CompletionFailed && authority.Valid()
	})
}

// TerminalOutcome carries the first source-bound failure for each feasible path.
// An unknown completion does not establish that the function returns.
type TerminalOutcome struct {
	Completion expr.Completion
	Fault      TerminalFault
}

type TerminalFault struct {
	Kind         string
	Line         proofsource.FunctionLine
	Alternatives []TerminalFault
}

type terminalState struct {
	function  SummaryFunction
	catalog   *proofsource.DeclarationCatalog
	scalars   map[string]bool
	declared  map[string]bool
	arrays    map[string]int
	values    map[string]int
	table     *pkresource.DataTableExecution
	tablePlan **pkresource.DataTableExecutionPlan
}

type terminalStepStatus uint8

const (
	terminalUnknown terminalStepStatus = iota
	terminalContinue
	terminalFailure
)

func terminalInitialState(function SummaryFunction, inputs map[string]int, actuals []int) (*terminalState, bool) {
	return terminalInitialStateWithStrings(function, inputs, actuals, nil)
}

func terminalInitialStateWithStrings(function SummaryFunction, inputs map[string]int, actuals []int, stringArgs map[int]string) (*terminalState, bool) {
	if function.Context == nil || !function.RequireSourceDeclarations || function.ReturnDirective != "#FUNCTION" && function.ReturnDirective != "#FUNCTIONS" && function.ReturnDirective != "" || len(function.Parameters) != len(actuals) {
		return nil, false
	}
	function.RefParameters = summarySignatureRefs(function)
	function.ParameterDefaults, function.ParameterOptional = summarySourceParameterContracts(function)
	parameters := normalizeParameterTargetsWithPolicy(summaryFunctionParameterTargets(function), function.NamePolicy)
	if len(parameters) != len(actuals) || len(actuals) != 0 && !verifySummarySignature(function) {
		return nil, false
	}
	catalog := function.Context.SourceCatalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return nil, false
	}
	declarations, complete := summaryFunctionSourceDeclarations(function)
	if !complete {
		return nil, false
	}
	scalars := make(map[string]bool)
	stringScalars := make(map[string]bool)
	arrays := make(map[string]int)
	declared := make(map[string]bool)
	for _, declaration := range declarations {
		command, rest, known := summaryEffectiveDeclarationCommand(declaration.Source, function.Profile, function.SyntaxPolicy)
		if !known || command != "#DIM" && command != "#DIMS" {
			return nil, false
		}
		parts, ok := syntax.SplitTopLevel(rest)
		if !ok || len(parts) == 0 || len(parts) > 2 {
			return nil, false
		}
		fields := strings.Fields(parts[0])
		if len(fields) == 2 && key(fields[0]) == "DYNAMIC" {
			fields = fields[1:]
		}
		if len(fields) != 1 {
			return nil, false
		}
		name, ok := function.NamePolicy.Normalize(policy.NameVariables, fields[0])
		if !ok || name == "" || declared[name] {
			return nil, false
		}
		declared[name] = true
		if len(parts) == 1 {
			if command == "#DIM" {
				scalars[name] = true
			} else {
				stringScalars[name] = true
			}
			continue
		}
		size, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || size <= 0 {
			return nil, false
		}
		if command == "#DIM" {
			arrays[name] = size
		}
	}
	values := make(map[string]int, len(inputs)+len(actuals))
	if len(actuals) != 0 {
		info, ok := normalCompletionParameterInfoFor(function)
		if !ok || len(info.kinds) != len(actuals) {
			return nil, false
		}
		for i, name := range parameters {
			base, selector, indexed := strings.Cut(name, ":")
			_, stringArg := stringArgs[i]
			if indexed && selector != "0" || info.refs[i] || strings.Contains(base, "@") {
				return nil, false
			}
			if stringArg {
				if !stringScalars[base] || info.kinds[i] != StringValue {
					return nil, false
				}
				continue
			}
			if !scalars[base] || info.kinds[i] != IntegerValue {
				return nil, false
			}
			values[base] = actuals[i]
		}
	}
	for rawName, value := range inputs {
		name, ok := function.NamePolicy.Normalize(policy.NameVariables, rawName)
		if !ok || name == "" || declared[name] || !summaryTerminalGlobalScalar(catalog, name, function) {
			return nil, false
		}
		values[name] = value
	}
	return &terminalState{function: function, catalog: catalog, scalars: scalars, declared: declared, arrays: arrays, values: values}, true
}

func summaryTerminalFaultWithActuals(function SummaryFunction, inputs map[string]int, actuals []int, plans ...**pkresource.DataTableExecutionPlan) (TerminalFault, bool) {
	state, ok := terminalInitialState(function, inputs, actuals)
	if !ok {
		return TerminalFault{}, false
	}
	if len(plans) != 0 {
		state.tablePlan = plans[0]
	}
	for index := range state.function.CFG.Nodes {
		found, status := terminalStep(state.function, index, state)
		switch status {
		case terminalFailure:
			return found, true
		case terminalUnknown:
			return TerminalFault{}, false
		}
	}
	return TerminalFault{}, false
}

func terminalStep(function SummaryFunction, index int, state *terminalState) (TerminalFault, terminalStepStatus) {
	if state == nil || index < 0 || index >= len(function.CFG.Nodes) {
		return TerminalFault{}, terminalUnknown
	}
	catalog, scalars, arrays, values := state.catalog, state.scalars, state.arrays, state.values
	node := graph.AuthenticateNodeWithSyntax(function.CFG.Nodes[index], function.NamePolicy, function.SyntaxPolicy, function.Profile)
	failure := func(kind string) (TerminalFault, terminalStepStatus) {
		var result TerminalFault
		if !terminalFaultCurrent(function, index, kind, &result) {
			return TerminalFault{}, terminalUnknown
		}
		return result, terminalFailure
	}
	if strings.HasPrefix(node.Command, "#") || node.Command == "PRINTL" {
		return TerminalFault{}, terminalContinue
	}
	if node.Command == "DT_RELEASE" || node.Command == "DT_CREATE" || node.Command == "DT_COLUMN_OPTIONS" {
		if state.table == nil {
			if function.CFG.Authority == nil || !function.CFG.Authority.Valid() {
				return TerminalFault{}, terminalUnknown
			}
			var plan *pkresource.DataTableExecutionPlan
			if state.tablePlan != nil {
				plan = *state.tablePlan
			}
			var ok bool
			if plan != nil {
				state.table, ok = plan.New()
			}
			if !ok {
				plan, ok = terminalDataTablePlan(function, catalog)
				if !ok {
					return TerminalFault{}, terminalUnknown
				}
				if state.tablePlan != nil {
					*state.tablePlan = plan
				}
				state.table, ok = plan.New()
			}
			if !ok {
				return TerminalFault{}, terminalUnknown
			}
		}
		line, ok := terminalSourceLine(function, index)
		if !ok {
			return TerminalFault{}, terminalUnknown
		}
		outcome := state.table.Step(line.ID, values)
		if outcome.Completion == expr.CompletionFailed {
			return failure(string(outcome.Failure))
		}
		if outcome.Completion != expr.CompletionNormal {
			return TerminalFault{}, terminalUnknown
		}
		maps.Copy(values, outcome.Writes)
		return TerminalFault{}, terminalContinue
	}
	if node.Command == "SKIPDISP" {
		valid := withSourceExpressionNamePolicy(node.Operand(), function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
			if !summaryTerminalNumericExpression(expression, values) {
				return false
			}
			_, result := syntax.EvaluateConstant(expression.syntaxRef(), values, function.NamePolicy)
			return result == syntax.ConstantKnown
		})
		if valid {
			return TerminalFault{}, terminalContinue
		}
		return TerminalFault{}, terminalUnknown
	}
	if node.Command == "RETURNF" {
		kind := ""
		matched := withSourceExpressionNamePolicy(node.Operand(), function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
			if summaryTerminalNumericExpression(expression, values) {
				if _, result := syntax.EvaluateConstant(expression.syntaxRef(), values, function.NamePolicy); result == syntax.ConstantFault {
					kind = terminalArithmeticKind(expression, values, function.NamePolicy)
					return true
				}
			}
			if expression.node().kind != sourceArray || expression.node().count != 1 {
				return false
			}
			array, ok := function.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
			if !ok || arrays[array] <= 0 {
				return false
			}
			selector := expression.arg(0)
			if !summaryTerminalNumericExpression(selector, values) {
				return false
			}
			value, result := syntax.EvaluateConstant(selector.syntaxRef(), values, function.NamePolicy)
			if result == syntax.ConstantFault {
				kind = terminalArithmeticKind(selector, values, function.NamePolicy)
				return true
			}
			if result == syntax.ConstantKnown && value.Constant() && (value.Min < 0 || value.Min >= arrays[array]) {
				kind = "bounds"
				return true
			}
			return false
		})
		if matched {
			return failure(kind)
		}
		return TerminalFault{}, terminalUnknown
	}
	left, right, operator, ok := syntax.AssignmentParts(node.Source, function.SyntaxPolicy)
	if !ok || operator != "=" {
		return TerminalFault{}, terminalUnknown
	}
	var target string
	if !withSourceExpressionNamePolicy(left, function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceIdentifier {
			return false
		}
		var known bool
		target, known = function.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
		return known && target != "" && !strings.ContainsAny(target, ":@")
	}) {
		return TerminalFault{}, terminalUnknown
	}
	if !scalars[target] && !summaryTerminalGlobalScalar(catalog, target, function) {
		return TerminalFault{}, terminalUnknown
	}
	var value int
	var result syntax.ConstantState
	var kind string
	if !withSourceExpressionNamePolicy(right, function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
		if !summaryTerminalNumericExpression(expression, values) {
			return false
		}
		current, status := syntax.EvaluateConstant(expression.syntaxRef(), values, function.NamePolicy)
		result = status
		if status == syntax.ConstantFault {
			kind = terminalArithmeticKind(expression, values, function.NamePolicy)
		}
		if status == syntax.ConstantKnown && current.Constant() {
			value = current.Min
		}
		return status == syntax.ConstantFault || status == syntax.ConstantKnown && current.Constant()
	}) {
		return TerminalFault{}, terminalUnknown
	}
	if result == syntax.ConstantFault {
		return failure(kind)
	}
	values[target] = value
	return TerminalFault{}, terminalContinue
}

type terminalDataTablePlanKey struct {
	authority     *graph.CFGAuthority
	identity      string
	profile       pkresource.EngineProfile
	names, syntax string
}

func terminalDataTablePlan(function SummaryFunction, catalog *proofsource.DeclarationCatalog) (*pkresource.DataTableExecutionPlan, bool) {
	authority := function.CFG.Authority
	if authority == nil || !authority.Valid() || catalog == nil {
		return nil, false
	}
	key := terminalDataTablePlanKey{authority: authority, identity: function.CFG.FunctionIdentity,
		profile: function.Profile, names: function.NamePolicy.Revision(), syntax: function.SyntaxPolicy.Revision()}
	cacheable := catalog.HasPrivateSnapshot() && function.Context != nil
	if cacheable {
		if cached, ok := function.Context.LoadPrivateCache(key); ok {
			plan, valid := cached.(*pkresource.DataTableExecutionPlan)
			if valid {
				return plan, true
			}
		}
	}
	plan, ok := pkresource.PrepareDataTableExecution(catalog, authority.FunctionAvailability(),
		function.Name, function.CFG.FunctionIdentity, function.Profile, function.NamePolicy, function.SyntaxPolicy)
	if !ok {
		return nil, false
	}
	if cacheable {
		cached, stored := function.Context.StorePrivateCache(key, plan)
		if !stored {
			return nil, false
		}
		plan, ok = cached.(*pkresource.DataTableExecutionPlan)
	}
	return plan, ok
}

func terminalArithmeticKind(expression summaryExprRef, values map[string]int, names policy.NamePolicy) string {
	if syntax.HasReachedConstantZeroDivision(expression.syntaxRef(), values, names) {
		return "zero"
	}
	return "overflow"
}

func terminalSourceLine(function SummaryFunction, index int) (proofsource.FunctionLine, bool) {
	if index < 0 || index >= len(function.CFG.Nodes) {
		return proofsource.FunctionLine{}, false
	}
	position := 0
	for _, line := range function.SourceLines {
		if !line.Active {
			continue
		}
		source := trimSyntaxSpace(line.Source, function.SyntaxPolicy)
		if position < len(function.CFG.Nodes) && source == function.CFG.Nodes[position].Source {
			if position == index {
				return line, !line.Ambiguous && line.Identity != "" && line.Source != "" && line.ID != 0
			}
			position++
			continue
		}
		command, _ := sourceCommandWithPolicy(source, function.SyntaxPolicy)
		if command != "" && !strings.HasPrefix(source, ";") && !strings.HasPrefix(command, "#") {
			return proofsource.FunctionLine{}, false
		}
	}
	return proofsource.FunctionLine{}, false
}

func terminalFaultCurrent(function SummaryFunction, index int, kind string, fault *TerminalFault) bool {
	catalog := function.Context.SourceCatalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return false
	}
	if fault == nil {
		return true
	}
	line, ok := terminalSourceLine(function, index)
	if !ok || kind == "" {
		return false
	}
	*fault = TerminalFault{Kind: kind, Line: line}
	return true
}

type TerminalFaultPlan struct {
	mu         sync.Mutex
	authority  *graph.CFGAuthority
	capability *SummaryCapability
	revision   proofsource.Revision
	function   SummaryFunction
	hasRefs    bool
	inputs     []string
	tablePlan  *pkresource.DataTableExecutionPlan
}

func PrepareTerminalFault(authority *graph.CFGAuthority, capability *SummaryCapability, revision proofsource.Revision, target string) (*TerminalFaultPlan, bool) {
	if authority == nil || !authority.Valid() || capability == nil || !capability.ValidForRevision(revision) || !capability.MatchesName(target) {
		return nil, false
	}
	function, current, ok := borrowedCallee(authority, target)
	if !ok || !current.Matches(revision) || !capability.ValidForSource(function) || function.ReturnDirective != "#FUNCTION" && function.ReturnDirective != "" {
		return nil, false
	}
	plan := &TerminalFaultPlan{authority: authority, capability: capability, revision: revision, function: function}
	plan.hasRefs = slices.Contains(summarySignatureRefs(function), true)
	plan.inputs = TerminalGlobals(authority, function.Name, function.Name)
	return plan, true
}

func (p *TerminalFaultPlan) HasRefs() bool { return p.hasRefs }

func (p *TerminalFaultPlan) Inputs() []string {
	return append([]string(nil), p.inputs...)
}

// OutcomeForCall checks a source call against the authenticated function revision.
func (p *TerminalFaultPlan) OutcomeForCall(inputs, actualFacts map[string]int, source string) TerminalOutcome {
	if p == nil {
		return TerminalOutcome{}
	}
	if command, operands := sourceCommandWithPolicy(source, p.function.SyntaxPolicy); command != "" {
		switch command {
		case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYCALLF", "TRYJUMP", "TRYCCALL", "TRYCJUMP", "CALLFORM", "CALLFORMF", "JUMPFORM",
			"TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
			source = operands
		}
	}
	target, actualSource, known := SourceTargetPartsWithPolicy(source, p.function.NamePolicy)
	if !known {
		return TerminalOutcome{}
	}
	parts, ok := CallSiteActualParts(actualSource, p.function.SyntaxPolicy)
	if !ok {
		return TerminalOutcome{}
	}
	return p.OutcomeForTarget(inputs, actualFacts, target, parts)
}

// OutcomeForTarget consumes an independently bound target and its source arguments.
func (p *TerminalFaultPlan) OutcomeForTarget(inputs, actualFacts map[string]int, target string, parts []string) TerminalOutcome {
	if !p.function.NamePolicy.Equal(policy.NameFunctions, target, p.function.Name) || len(parts) > len(p.function.Parameters) {
		return TerminalOutcome{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.authority.Valid() || !p.capability.ValidForRevision(p.revision) || !p.capability.ValidForSource(p.function) {
		return TerminalOutcome{}
	}
	parts = parts[:len(parts):len(parts)]
	provided := len(parts)
	if len(parts) < len(p.function.Parameters) {
		defaults, optional := summarySourceParameterContracts(p.function)
		for i := len(parts); i < len(p.function.Parameters); i++ {
			if i >= len(defaults) || i >= len(optional) || !optional[i] || defaults[i] == "" {
				return TerminalOutcome{}
			}
			parts = append(parts, defaults[i])
		}
	}
	actuals := make([]int, len(parts))
	for i, part := range parts {
		constants := actualFacts
		if i >= provided {
			constants = nil
		}
		if !withSourceExpressionNamePolicy(part, p.function.NamePolicy, p.function.SyntaxPolicy, func(actual summaryExprRef) bool {
			value, state := syntax.EvaluateConstant(actual.syntaxRef(), constants, p.function.NamePolicy)
			if state != syntax.ConstantKnown || !value.Constant() || value.Kind != IntegerValue {
				return false
			}
			actuals[i] = value.Min
			return true
		}) {
			return TerminalOutcome{}
		}
	}
	outcome := terminalOutcome(p.function, inputs, actuals, &p.tablePlan)
	if outcome.Completion != expr.CompletionUnknown {
		return outcome
	}
	if p.function.ReturnDirective != "#FUNCTION" {
		return outcome
	}
	values := make([]Value, len(actuals))
	for i, v := range actuals {
		values[i] = Constant(v)
	}
	return CallMethod(p.authority, p.function.Name, values, inputs).TerminalOutcome
}

func terminalOutcome(function SummaryFunction, inputs map[string]int, actuals []int, plans ...**pkresource.DataTableExecutionPlan) TerminalOutcome {
	if fault, ok := summaryTerminalFaultWithActuals(function, inputs, actuals, plans...); ok {
		return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}
	}
	faults, ok := summaryTerminalBranchFaultWithActuals(function, inputs, actuals)
	if !ok {
		return TerminalOutcome{}
	}
	return MergeTerminalFaults(faults)
}

// MergeTerminalFaults retains all origins after every alternative has been proved to fail.
func MergeTerminalFaults(faults []TerminalFault) TerminalOutcome {
	if len(faults) == 0 {
		return TerminalOutcome{}
	}
	fault := faults[0]
	for _, alternative := range faults[1:] {
		if alternative.Kind != fault.Kind {
			fault.Kind = "multiple"
			break
		}
	}
	if len(faults) > 1 {
		fault.Alternatives = faults
	}
	return TerminalOutcome{Completion: expr.CompletionFailed, Fault: fault}
}

func summaryTerminalNumericExpression(expression summaryExprRef, values map[string]int) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger:
		return true
	case sourceIdentifier:
		name, ok := expression.arena.policy.Normalize(policy.NameVariables, expression.symbol())
		_, known := values[name]
		return ok && known
	case sourceUnary:
		switch expression.symbol() {
		case "+", "-", "!", "~":
			return summaryTerminalNumericExpression(expression.child(node.left), values)
		}
	case sourceBinary:
		switch expression.symbol() {
		case "+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", "==", "!=", "<", ">", "<=", ">=", "&&", "||", "!&", "!|":
			return summaryTerminalNumericExpression(expression.child(node.left), values) && summaryTerminalNumericExpression(expression.child(node.right), values)
		}
	case sourceConditional:
		return summaryTerminalNumericExpression(expression.child(node.left), values) &&
			summaryTerminalNumericExpression(expression.child(node.right), values) &&
			summaryTerminalNumericExpression(expression.child(node.third), values)
	}
	return false
}

func summaryTerminalGlobalScalar(catalog *proofsource.DeclarationCatalog, target string, function SummaryFunction) bool {
	declarations := catalog.SourceDeclarations(proofsource.DeclarationGlobal, "", target)
	if len(declarations) != 1 || declarations[0].Ambiguous {
		return false
	}
	command, rest, known := summaryEffectiveDeclarationCommand(declarations[0].Source, function.Profile, function.SyntaxPolicy)
	if !known || command != "#DIM" || strings.Contains(rest, ",") {
		return false
	}
	head, _, _ := strings.Cut(rest, "=")
	fields := strings.Fields(head)
	if len(fields) == 0 || !function.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], target) {
		return false
	}
	for _, modifier := range fields[:len(fields)-1] {
		if key(modifier) != "GLOBAL" && key(modifier) != "SAVEDATA" {
			return false
		}
	}
	return true
}
