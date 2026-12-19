package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

func CompileLiteralDisabledVerifier(c graph.CFGCertificate) *graph.LiteralDisabledVerifier {
	projection, ok := graphCertificate(c, "")
	if !ok {
		return nil
	}
	return graph.CompileLiteralDisabledVerifier(*projection)
}
func CertifiesLiteralDisabledRegion(c graph.CFGCertificate, w graph.LiteralDisabledRegion) bool {
	return CompileLiteralDisabledVerifier(c).Certifies(w)
}

func authenticatedCFGNodes(certificate graph.CFGCertificate) []graph.Node {
	nodes := append([]graph.Node(nil), certificate.Nodes...)
	identity := formCFGIdentity(certificate)
	options := formAuthOptions(certificate)
	for i := range nodes {
		if nodes[i].FormTarget != nil && !formTargetMatchesNode(nodes[i].FormTarget, identity, nodes[i].Source, i) {
			nodes[i].FormTarget = nil
		}
		nodes[i] = authenticateNodeForCertificate(nodes[i], certificate, i, identity, options)
	}
	return nodes
}

func literalDisabledBounds(nodes []graph.Node, at, value int) (int, int, bool) {
	switch nodes[at].Command {
	case "SIF":
		if value == 0 && at+1 < len(nodes) {
			return at + 1, at + 2, true
		}
		return 0, 0, false
	case "IF", "ELSEIF":
		bodyEnd, blockEnd, ok := conditionalBounds(nodes, at)
		if !ok {
			return 0, 0, false
		}
		if value == 0 {
			return at + 1, bodyEnd, at+1 < bodyEnd
		}
		return bodyEnd, blockEnd, bodyEnd < blockEnd
	default:
		return 0, 0, false
	}
}

func conditionalBounds(nodes []graph.Node, at int) (int, int, bool) {
	depth, bodyEnd := 0, -1
	for index := at + 1; index < len(nodes); index++ {
		switch nodes[index].Command {
		case "IF":
			depth++
		case "ENDIF":
			if depth == 0 {
				if bodyEnd < 0 {
					bodyEnd = index
				}
				return bodyEnd, index, true
			}
			depth--
		case "ELSEIF", "ELSE":
			if depth == 0 && bodyEnd < 0 {
				bodyEnd = index
			}
		}
	}
	return 0, 0, false
}

func reportableSourceNode(node graph.Node) bool {
	if node.Label || node.Command == "" || strings.HasPrefix(node.Command, "#") {
		return false
	}
	switch node.Command {
	case "ELSE", "ELSEIF", "ENDIF", "CASE", "CASEELSE", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST", "CATCH", "ENDCATCH", "FUNC", "ENDFUNC", "PPIF", "PPELSE", "PPELSEIF", "PPENDIF":
		return false
	default:
		return true
	}
}

type edgeSet struct {
	inline [2]int
	count  uint8
	extra  []int
}

func (e *edgeSet) add(target int) {
	for _, value := range e.list() {
		if value == target {
			return
		}
	}
	if e.extra != nil {
		e.extra = append(e.extra, target)
		return
	}
	if e.count < uint8(len(e.inline)) {
		e.inline[e.count] = target
		e.count++
		return
	}
	e.extra = append(e.extra, e.inline[:]...)
	e.extra = append(e.extra, target)
}

func (e *edgeSet) remove(target int) {
	if e.extra != nil {
		for i, value := range e.extra {
			if value == target {
				e.extra = append(e.extra[:i], e.extra[i+1:]...)
				return
			}
		}
		return
	}
	for i, value := range e.inline[:e.count] {
		if value == target {
			copy(e.inline[i:], e.inline[i+1:e.count])
			e.count--
			return
		}
	}
}

func (e *edgeSet) clear() {
	if e.extra != nil {
		e.extra = e.extra[:0]
		return
	}
	e.count = 0
}

func (e *edgeSet) list() []int {
	if e.extra != nil {
		return e.extra
	}
	return e.inline[:e.count]
}

func Reachable(certificate graph.CFGCertificate) []bool {
	return Compile(certificate).Reachable(certificate.NonReturningOverrides())
}

func Compile(certificate graph.CFGCertificate) *graph.CompiledCFG {
	nodes := append(append([]graph.Node(nil), certificate.Nodes...), graph.Node{})
	return compileNodes(certificate, nodes)
}

func CompileOwned(certificate *graph.CFGCertificate) *graph.CompiledCFG {
	if certificate == nil {
		return nil
	}
	n := len(certificate.Nodes)
	nodes := append(certificate.Nodes, graph.Node{})
	compiled := compileNodes(*certificate, nodes)
	certificate.Nodes = nodes[:n]
	return compiled
}

func compileNodes(certificate graph.CFGCertificate, nodes []graph.Node) *graph.CompiledCFG {
	certificate, targets := prepareCompiledNodes(certificate, nodes)
	return buildCertificateCFG(nodes, certificate, targets)
}

func prepareCompiledNodes(certificate graph.CFGCertificate, nodes []graph.Node) (graph.CFGCertificate, map[string]bool) {
	if certificate.Authority != nil && !certificate.Authority.SyntaxMatches(certificate.SyntaxPolicy) {
		certificate.Authority, certificate.Available = nil, nil
		certificate.NonReturning, certificate.NonReturningTargets = nil, nil
		certificate.ClosedProfile = false
	}
	identity := formCFGIdentity(certificate)
	options := formAuthOptions(certificate)
	for i := range nodes[:len(certificate.Nodes)] {
		if nodes[i].FormTarget != nil && !formTargetMatchesNode(nodes[i].FormTarget, identity, nodes[i].Source, i) {
			nodes[i].FormTarget = nil
		}
		nodes[i] = authenticateNodeForCertificate(nodes[i], certificate, i, identity, options)
		if !certificate.UnknownConditions() {
			value, known := authenticatedCondition(nodes[i], certificate.NamePolicy, certificate.SyntaxPolicy)
			nodes[i].SetConstant(value, known)
		}
		if gate, ok := certificate.ParameterizedCondition(i); ok {
			if parameterizedGateValid(gate, certificate.NamePolicy, certificate.SyntaxPolicy, certificate.Profile) {
				if value, valid := verifyParameterizedGateCondition(nodes[i].Operand(), nodes[i].Condition, gate, certificate.Authority); valid && value == 0 {
					nodes[i].SetConstant(0, true)
				}
			}
		}
	}
	authenticateSourceLineConditions(certificate, nodes)
	authenticateStraightForEntry(certificate, nodes)
	authenticateCasesWithOptions(nodes, certificate.UnknownEmptyCases())
	authenticateFirstCaseDecision(certificate, nodes)
	targets := certificate.NonReturningTargets
	if certificate.Authority != nil {
		targets = certificate.Authority.NonReturningTargets(certificate.NamePolicy, certificate.Profile, certificate.SyntaxPolicy)
	}
	return certificate, targets
}

func sourceCommand(source string) (string, string) {
	return proofcfg.CommandWithPolicy(source, defaultSyntaxPolicy())
}

func sourceCommandWithPolicy(source string, syntax policy2.SyntaxPolicy) (string, string) {
	return proofcfg.CommandWithPolicy(source, syntax)
}

func sourceTargetWithPolicy(source string, names policy2.NamePolicy) string {
	return proofcfg.TargetWithPolicy(source, names)
}

func authenticatedCondition(node graph.Node, namePolicy policy2.NamePolicy, syntax policy2.SyntaxPolicy) (int, bool) {
	if node.Condition.Root == 0 && len(node.Condition.Nodes) == 0 && node.Condition.NamePolicy == (policy2.NamePolicy{}) {
		node.Condition.NamePolicy = namePolicy
	}
	if node.Condition.NamePolicy.Revision() != namePolicy.Revision() {
		return 0, false
	}
	switch node.Command {
	case "IF", "ELSEIF", "WHILE", "REPEAT", "LOOP", "SIF", "SELECTCASE":
	default:
		return 0, false
	}
	if node.Command == "REPEAT" {
		if end, count, known := proofcfg.RepeatCountState(node.Operand(), namePolicy, syntax); known {
			if end > count {
				return 1, true
			}
			return 0, true
		}
	}
	if node.Command != "REPEAT" && VerifySourceExpressionWithPolicy(node.Operand(), node.Condition, syntax) {
		return expr.VerifyCondition(node.Condition)
	}
	var value value2.Value
	ok := withSourceExpressionNamePolicy(node.Operand(), node.Condition.NamePolicy, syntax, func(expression summaryExprRef) bool {
		result := evalCompactSourceConstantResultWithConstants(expression, nil, node.Condition.NamePolicy)
		if result.state != compactConstantKnown || !result.value.Constant() {
			return false
		}
		value = result.value
		return true
	})
	if !ok {
		return 0, false
	}
	return value.Min, true
}

func authenticateCases(nodes []graph.Node) {
	authenticateCasesWithOptions(nodes, false)
}

func authenticateCasesWithOptions(nodes []graph.Node, unknownEmptyCases bool) {
	var stack []caseSelection
	for i := range nodes {
		stack = authenticateCaseNode(&nodes[i], stack, unknownEmptyCases)
	}
}

type caseSelection struct {
	value int
	known bool
}

func authenticateCaseNode(node *graph.Node, stack []caseSelection, unknownEmptyCases bool) []caseSelection {
	switch node.Command {
	case "SELECTCASE":
		value, known := node.Constant()
		return append(stack, caseSelection{value, known})
	case "CASE":
		empty := sourceCaseEmpty(node.Operand())
		matched := node.CaseMatch()
		if len(stack) > 0 {
			matched = authenticatedCaseMatch(node.Operand(), stack[len(stack)-1], unknownEmptyCases, empty)
		}
		node.SetCase(matched, empty)
	case "CASEELSE":
		node.SetCase(graph.CaseElse, node.EmptyCase())
	case "ENDSELECT":
		if len(stack) > 0 {
			return stack[:len(stack)-1]
		}
	}
	return stack
}

func authenticatedCaseMatch(operand string, selection caseSelection, unknownEmptyCases, empty bool) graph.CaseMatch {
	if unknownEmptyCases && empty {
		return graph.CaseUnknown
	}
	if !selection.known {
		if empty {
			return graph.CaseEmpty
		}
		return graph.CaseUnknown
	}
	matched, known := sourceCaseMatch(operand, selection.value)
	if !known {
		return graph.CaseUnknown
	}
	if matched {
		return graph.CaseYes
	}
	return graph.CaseNo
}

func sourceNonReturning(node graph.Node, targets map[string]bool) bool {
	return sourceNonReturningWithPolicy(graph.AuthenticateNode(node, defaultNamePolicy()), targets, defaultNamePolicy())
}

func sourceNonReturningAt(nodes []graph.Node, at int, targets map[string]bool, available map[string]bool, authority *graph.CFGAuthority, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	if at < 0 || at >= len(nodes) {
		return false
	}
	if sourceEvaluationUnavailable(nodes, at, policy, syntax, profile) {
		return false
	}
	node := nodes[at]
	return sourceNonReturningWithAvailability(node, targets, available, authority, policy, syntax, profile)
}

func sourceEvaluationUnavailable(nodes []graph.Node, at int, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	if at < 0 || at >= len(nodes) {
		return false
	}
	command := sourceNodeCommand(nodes[at], policy, syntax, profile)
	if command == "DATAFORM" {
		return !sourceDataFormChoiceMandatory(nodes, at, policy, syntax, profile) || !sourcePrintEvaluationEnabled(nodes, at, policy, syntax, profile)
	}
	execution := contracts.ExecutionFor(command)
	return execution.Operation == contracts.OpPrintForm && !execution.DebugOnly && !sourcePrintEvaluationEnabled(nodes, at, policy, syntax, profile)
}

func sourceNonReturningWithPolicy(node graph.Node, targets map[string]bool, policy policy2.NamePolicy, profiles ...value2.EngineProfile) bool {
	profile := value2.EngineCommon
	if len(profiles) > 0 {
		profile = profiles[0]
	}
	return sourceNonReturningWithAvailability(node, targets, nil, nil, policy, defaultSyntaxPolicy(), profile)
}

func sourceNonReturningWithAvailability(node graph.Node, targets map[string]bool, available map[string]bool, authority *graph.CFGAuthority, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	if len(targets) == 0 {
		return false
	}
	returningTarget := ""
	switch node.Command {
	case "TRYCALL", "TRYCALLF", "TRYCCALL", "TRYCCALLF", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF":
		if target, ok := sourceExactOptionalCallTargetWithPolicy(node, policy, profile); ok && targets[target] {
			present, known := functionAvailabilityFor(target, available, authority, policy, syntax)
			if known && present {
				return true
			}
		}
		return false
	case "CALL", "CALLF", "CALLFORM", "CALLFORMF":
		if target, ok := sourceExactMandatoryCallTargetWithPolicy(node, policy, profile); ok {
			if targets[target] {
				return true
			}
			returningTarget = target
		}
	}
	if sourceFormattedOperandCommand(node.Command, profile) {
		return sourceFormattedOperandMustCallNonReturning(node, targets, policy, syntax, profile)
	}
	if !strings.Contains(node.Source, "(") {
		return false
	}
	states := summaryNonReturningCallStates(targets)
	if returningTarget != "" {
		states[returningTarget] = summaryState{mayReturn: true}
	}
	if left, right, _, assignment := summarySourceAssignmentParts(node.Source); assignment {
		return sourceExpressionMustCallNonReturningWithPolicy(left, targets, policy, states, profile) || sourceExpressionMustCallNonReturningWithPolicy(right, targets, policy, states, profile)
	}
	return sourceExpressionMustCallNonReturningWithPolicy(node.Operand(), targets, policy, states, profile)
}

func sourceFormattedOperandCommand(command string, profile value2.EngineProfile) bool {
	execution := contracts.ExecutionFor(command)
	if execution.DebugOnly || execution.Operation != contracts.OpReturnForm && execution.Operation != contracts.OpPrintForm && command != "DATAFORM" {
		return false
	}
	_, ok := verifierCommandContract(command, profile, 1)
	return ok
}

func sourceFormattedOperandMustCallNonReturning(node graph.Node, targets map[string]bool, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	operand := node.Operand()
	if operand == "" {
		_, operand = sourceCommandWithPolicy(node.Source, syntax)
	}
	fragments, ok := pksyntax.GuardedSafeFormatExpressions(operand)
	if !ok {
		return false
	}
	states := summaryNonReturningCallStates(targets)
	for _, fragment := range fragments {
		parsed := false
		must := withSourceExpressionNamePolicy(strings.TrimSpace(fragment), policy, syntax, func(expression summaryExprRef) bool {
			parsed = true
			return sourceExprMustCallNonReturningWithPolicy(expression, targets, policy, states, profile)
		})
		if !parsed {
			return false
		}
		if must {
			return true
		}
	}
	return false
}

func sourceDataFormChoiceMandatory(nodes []graph.Node, at int, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	start, ok := sourceDataBlockStart(nodes, at, policy, syntax, profile)
	if !ok {
		return false
	}

	ungrouped := 0
	targetUngrouped := false
	groups := 0
	targetGroup := false
	inList := false
	for index := start + 1; index < len(nodes); index++ {
		command := sourceNodeCommand(nodes[index], policy, syntax, profile)
		switch command {
		case "DATA", "DATAFORM":
			if inList {
				targetGroup = targetGroup || index == at
			} else {
				ungrouped++
				targetUngrouped = targetUngrouped || index == at
			}
		case "DATALIST":
			if inList {
				return false
			}
			inList = true
			groups++
			targetGroup = false
		case "ENDLIST":
			if !inList {
				return false
			}
			inList = false
		case "ENDDATA":
			if inList {
				return false
			}
			choices := ungrouped + groups
			return choices == 1 && (targetUngrouped || targetGroup)
		default:
			if sourceDataBlockOpener(command) {
				return false
			}
		}
	}
	return false
}

func sourceDataBlockStart(nodes []graph.Node, at int, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) (int, bool) {
	if at < 0 || at >= len(nodes) || sourceNodeCommand(nodes[at], policy, syntax, profile) != "DATAFORM" {
		return 0, false
	}
	for index := at - 1; index >= 0; index-- {
		command := sourceNodeCommand(nodes[index], policy, syntax, profile)
		if command == "ENDDATA" {
			return 0, false
		}
		if sourceDataBlockOpener(command) {
			return index, true
		}
	}
	return 0, false
}

func sourcePrintEvaluationEnabled(nodes []graph.Node, at int, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	if at < 0 || at >= len(nodes) {
		return false
	}
	command := sourceNodeCommand(nodes[at], policy, syntax, profile)
	if execution := contracts.ExecutionFor(command); execution.Operation == contracts.OpPrintForm && !execution.DebugOnly {
		return sourcePrintGuardAt(nodes, at, policy, syntax, profile)
	}
	if command != "DATAFORM" {
		return false
	}
	start, ok := sourceDataBlockStart(nodes, at, policy, syntax, profile)
	if !ok {
		return false
	}
	if sourceNodeCommand(nodes[start], policy, syntax, profile) == "STRDATA" {
		return true
	}
	return sourcePrintGuardAt(nodes, start, policy, syntax, profile)
}

func sourcePrintGuardAt(nodes []graph.Node, at int, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) bool {
	if at <= 0 {
		return false
	}
	guard := at - 1
	if guard > 0 && sourceNodeCommand(nodes[guard-1], policy, syntax, profile) == "SIF" {
		return false
	}
	switch sourceNodeCommand(nodes[guard], policy, syntax, profile) {
	case "NOSKIP":
		for index := guard + 1; index < len(nodes); index++ {
			switch command := sourceNodeCommand(nodes[index], policy, syntax, profile); command {
			case "NOSKIP":
				return false
			case "ENDNOSKIP":
				return index > at
			}
		}
		return false
	case "SKIPDISP":
		return sourceSkipDisplayZero(nodes[guard], policy, syntax)
	default:
		return false
	}
}

func sourceSkipDisplayZero(node graph.Node, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy) bool {
	authenticated := graph.AuthenticateNodeWithSyntax(node, policy, syntax)
	if authenticated.Command != "SKIPDISP" || strings.TrimSpace(authenticated.Operand()) == "" {
		return false
	}
	parsed := false
	zero := withSourceExpressionNamePolicy(authenticated.Operand(), policy, syntax, func(expression summaryExprRef) bool {
		parsed = true
		result := evalCompactSourceConstantResultWithConstants(expression, nil, policy)
		return result.state == compactConstantKnown && result.value.Kind == value2.IntegerValue && result.value.Constant() && result.value.Min == 0
	})
	return parsed && zero
}

func sourceDataBlockOpener(command string) bool {
	return runtimelex.PrintDataCommand(command) || command == "STRDATA"
}

func sourceNodeCommand(node graph.Node, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, profile value2.EngineProfile) string {
	return graph.AuthenticateNodeWithSyntax(node, policy, syntax, profile).Command
}

func sourceExactOptionalCallTargetWithPolicy(node graph.Node, policy policy2.NamePolicy, profiles ...value2.EngineProfile) (string, bool) {
	execution := contracts.ExecutionFor(node.Command)
	if execution.OptionalCall && execution.TargetExpression {
		profile := value2.EngineCommon
		if len(profiles) > 0 {
			profile = profiles[0]
		}
		if _, available := verifierCommandContract(node.Command, profile, 1); !available {
			return "", false
		}
	}
	mandatory := node
	switch node.Command {
	case "TRYCALL", "TRYCCALL":
		mandatory.Command = "CALL"
	case "TRYCALLF", "TRYCCALLF":
		mandatory.Command = "CALLF"
	case "TRYCALLFORM":
		mandatory.Command = "CALLFORM"
	case "TRYCCALLFORM":
		mandatory.Command = "CALLFORM"
	case "TRYCALLFORMF", "TRYCCALLFORMF":
		mandatory.Command = "CALLFORMF"
	default:
		return "", false
	}
	return sourceExactMandatoryCallTargetWithPolicy(mandatory, policy, profiles...)
}

func summaryNonReturningCallStates(targets map[string]bool) map[string]summaryState {
	states := make(map[string]summaryState, len(targets))
	for target := range targets {
		states[target] = summaryState{}
	}
	return states
}

func sourceExactMandatoryCallTargetWithPolicy(node graph.Node, policy policy2.NamePolicy, profiles ...value2.EngineProfile) (string, bool) {
	profile := value2.EngineCommon
	if len(profiles) > 0 {
		profile = profiles[0]
	}
	if node.Command == "CALL" || node.Command == "CALLF" {
		target, actualSource, ok := sourceCallTargetAndActualWithPolicy(node.Operand(), policy)
		if !ok {
			return "", false
		}
		_, ok = parseCallSiteActuals(actualSource)
		return target, ok
	}
	if node.Command != "CALLFORM" && node.Command != "CALLFORMF" {
		return "", false
	}
	if node.DynamicTarget {
		if node.FormTarget == nil || !node.FormTarget.Verify(uint8(policy2.NameFunctions), uint8(profile), node.Operand(), node.Target, policy.Revision()) {
			return "", false
		}
		target, ok := policy.Normalize(policy2.NameFunctions, node.Target)
		return target, ok
	}
	// The source pass has already resolved the target under this certificate's policies.
	if node.Target == "" {
		return "", false
	}
	name := sourceFormName(node.Operand())
	if name == "" {
		return "", false
	}
	_, ok := parseCallSiteActuals(node.Operand()[len(name):])
	return node.Target, ok
}

func sourceCallTargetAndActualWithPolicy(source string, policy policy2.NamePolicy) (string, string, bool) {
	source = strings.TrimLeft(source, " \t,:")
	end := 0
	for end < len(source) {
		switch source[end] {
		case ' ', '\t', ',', '(':
			target, _ := policy.Normalize(policy2.NameFunctions, source[:end])
			return target, source[end:], target != ""
		}
		end++
	}
	target, _ := policy.Normalize(policy2.NameFunctions, source)
	return target, "", target != ""
}

func sourceExpressionMustCallNonReturningWithPolicy(
	source string,
	targets map[string]bool,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	if strings.TrimSpace(source) == "" {
		return false
	}
	return withSourceExpression(source, func(expression summaryExprRef) bool {
		return sourceExprMustCallNonReturningWithPolicy(expression, targets, policy, states, profile)
	})
}

func sourceExprMustCallNonReturningWithPolicy(
	expression summaryExprRef,
	targets map[string]bool,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceCall:
		name, ok := policy.Normalize(policy2.NameFunctions, expression.symbol())
		return ok && (targets[name] || sourceExprArgumentsMustCallNonReturningWithPolicy(expression, targets, policy, states, profile))
	case sourceConditional:
		return sourceConditionalMustCallNonReturningWithPolicy(expression, node, targets, policy, states, profile)
	case sourceBinary:
		return sourceBinaryMustCallNonReturningWithPolicy(expression, node, targets, policy, states, profile)
	case sourceUnary:
		return sourceExprMustCallNonReturningWithPolicy(expression.child(node.left), targets, policy, states, profile)
	}
	return sourceExprArgumentsMustCallNonReturningWithPolicy(expression, targets, policy, states, profile)
}

func sourceConditionalMustCallNonReturningWithPolicy(
	expression summaryExprRef,
	node summaryExprNode,
	targets map[string]bool,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	if sourceExprMustCallNonReturningWithPolicy(expression.child(node.left), targets, policy, states, profile) {
		return true
	}
	value, ok := evalCompactSourceConstant(expression.child(node.left))
	if !ok || !value.Constant() {
		return false
	}
	if value.Min != 0 {
		return sourceExprMustCallNonReturningWithPolicy(expression.child(node.right), targets, policy, states, profile)
	}
	return sourceExprMustCallNonReturningWithPolicy(expression.child(node.third), targets, policy, states, profile)
}

func sourceBinaryMustCallNonReturningWithPolicy(
	expression summaryExprRef,
	node summaryExprNode,
	targets map[string]bool,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	if sourceExprMustCallNonReturningWithPolicy(expression.child(node.left), targets, policy, states, profile) {
		return true
	}
	if !sourceBinaryRightMustEvaluate(expression, node) {
		return false
	}
	return sourceExprMustCallNonReturningWithPolicy(expression.child(node.right), targets, policy, states, profile)
}

func sourceBinaryRightMustEvaluate(expression summaryExprRef, node summaryExprNode) bool {
	operator := expression.symbol()
	if !contracts.BinaryFor(operator).Lazy {
		return true
	}
	value, ok := evalCompactSourceConstant(expression.child(node.left))
	if !ok || !value.Constant() {
		return false
	}
	_, skipped := pksyntax.ShortCircuit(operator, value)
	return !skipped
}

func sourceExprArgumentsMustCallNonReturningWithPolicy(
	expression summaryExprRef,
	targets map[string]bool,
	policy policy2.NamePolicy,
	states map[string]summaryState,
	profile value2.EngineProfile,
) bool {
	node := expression.node()
	for index := range int(node.count) {
		if summaryArgumentEvaluation(expression, node, index, nil, nil, states, profile) == ArgumentMustEvaluate &&
			sourceExprMustCallNonReturningWithPolicy(expression.arg(index), targets, policy, states, profile) {
			return true
		}
	}
	return false
}
