package cfg

import (
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// TopologyOptions contains only source-derived scalar facts and callbacks. The
// callback boundary keeps CFG independent of summary and capability packages.
type TopologyOptions struct {
	NamePolicy           policy.NamePolicy
	SyntaxPolicy         policy.SyntaxPolicy
	Profile              value.EngineProfile
	Available            map[string]bool
	FunctionAvailability func(string) (present, known bool)
	// SourceMethod must be bound to the verified source.
	SourceMethod        func(string) (isMethod, known bool)
	NonReturning        map[string]bool
	Closed              bool
	UnknownTryFallbacks bool
	NodeNonReturning    func(int) bool
}

// Build authenticates the source projection's topology and returns its
// compact graph. Nodes must already have authenticated command, operand,
// constant, case, and target fields.
func Build(nodes []Node, options TopologyOptions) *Graph {
	edges := make([]edgeSet, len(nodes))
	for index := 0; index+1 < len(nodes); index++ {
		edges[index].add(index + 1)
	}
	skip := cloneEdges(edges)
	labels := nodeLabels(nodes, options.NamePolicy)
	applyTopology(nodes, edges, labels, options)
	structured := structuredOptions{
		available: options.Available, nonReturning: options.NonReturning,
		closed: options.Closed, unknownTryFallbacks: options.UnknownTryFallbacks,
		namePolicy: options.NamePolicy, syntaxPolicy: options.SyntaxPolicy,
		functionAvailability: options.FunctionAvailability, labels: labels,
	}
	applyStructured(nodes, edges, structured)
	applyStructured(nodes, skip, structured)
	applySIF(nodes, edges, skip)
	applyLoopTransfers(nodes, edges)
	applyGuarded(nodes, edges)
	nonReturning := make([]bool, len(edges))
	for index := range nodes {
		if options.NodeNonReturning != nil {
			nonReturning[index] = options.NodeNonReturning(index)
		}
	}
	return compileUniqueEdges(edges, nonReturning)
}

func applyGuarded(nodes []Node, edges []edgeSet) {
	hasGuard := false
	for _, node := range nodes {
		if node.Optional {
			hasGuard = true
			break
		}
	}
	if !hasGuard {
		return
	}
	predecessors := make([][]int, len(nodes))
	for prior, successors := range edges {
		for _, at := range successors.list() {
			if at >= 0 && at < len(nodes) {
				predecessors[at] = append(predecessors[at], prior)
			}
		}
	}
	for at := 1; at+1 < len(nodes); {
		if !nodes[at].Optional {
			at++
			continue
		}
		group := nodes[at].GuardGroup
		end := at + 1
		for group != 0 && end+1 < len(nodes) && nodes[end].Optional && nodes[end].GuardGroup == group {
			end++
		}
		for _, prior := range predecessors[at] {
			if !contains(edges[prior].list(), end) {
				edges[prior].add(end)
				predecessors[end] = append(predecessors[end], prior)
			}
		}
		at = end
	}
}

type edgeSet struct {
	inline [2]int
	count  uint8
	extra  []int
}

func (e *edgeSet) add(target int) {
	if contains(e.list(), target) {
		return
	}
	e.append(target)
}

func (e *edgeSet) append(target int) {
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

func (e *edgeSet) addAll(targets []int) {
	if len(e.list())+len(targets) <= 16 {
		for _, target := range targets {
			e.add(target)
		}
		return
	}
	seen := make(map[int]struct{}, len(e.list())+len(targets))
	for _, target := range e.list() {
		seen[target] = struct{}{}
	}
	for _, target := range targets {
		if _, ok := seen[target]; !ok {
			seen[target] = struct{}{}
			e.append(target)
		}
	}
}

func (e *edgeSet) remove(target int) {
	if e.extra != nil {
		for index, value := range e.extra {
			if value == target {
				e.extra = append(e.extra[:index], e.extra[index+1:]...)
				return
			}
		}
		return
	}
	for index, value := range e.inline[:e.count] {
		if value == target {
			copy(e.inline[index:], e.inline[index+1:e.count])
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

func cloneEdges(edges []edgeSet) []edgeSet {
	result := make([]edgeSet, len(edges))
	for index := range edges {
		for _, target := range edges[index].list() {
			result[index].add(target)
		}
	}
	return result
}

func applyTopology(nodes []Node, edges []edgeSet, labels labelIndex, options TopologyOptions) {
	for index, node := range nodes {
		applyTopologyNode(&edges[index], node, labels, options)
	}
}

type labelPosition struct {
	name        string
	index       int
	conditional bool
	unknown     bool
	uncertain   bool
}

type labelIndex struct {
	byKey     map[string][]labelPosition
	all, open []labelPosition
	targets   []int
}

func nodeLabels(nodes []Node, names policy.NamePolicy) labelIndex {
	labels := labelIndex{byKey: make(map[string][]labelPosition)}
	depth := 0
	for index, node := range nodes {
		if node.Command == "PPIF" {
			depth++
		}
		if node.Label {
			label := labelPosition{name: node.Name, index: index, conditional: depth > 0 || node.LabelUncertain, unknown: node.LabelUncertain || node.Name == "", uncertain: node.LabelUncertain}
			labels.all = append(labels.all, label)
			labels.targets = append(labels.targets, index)
			keys, known := names.LabelKeys(label.name)
			if !known || label.unknown {
				labels.open = append(labels.open, label)
			} else {
				for _, key := range keys {
					labels.byKey[key] = append(labels.byKey[key], label)
				}
			}
		}
		if node.Command == "PPENDIF" && depth > 0 {
			depth--
		}
	}
	return labels
}

func applyTopologyNode(edges *edgeSet, node Node, labels labelIndex, options TopologyOptions) {
	if topologyStopsForProfile(node, options.Profile) {
		edges.clear()
		return
	}
	if node.Command == "RESTART" {
		edges.clear()
		edges.add(0)
		return
	}
	if node.Command == "GOTO" || node.Command == "GOTOFORM" {
		edges.clear()
		addTopologyTarget(edges, node, labels, options.NamePolicy)
		return
	}
	if node.Command == "TRYJUMP" || node.Command == "TRYJUMPFORM" {
		if target, ok := options.NamePolicy.Normalize(policy.NameFunctions, node.Target); ok && functionAvailable(target, options) {
			edges.clear()
		}
		return
	}
	if node.Command == "TRYGOTO" || node.Command == "TRYGOTOFORM" {
		addOptionalTopologyTarget(edges, node, labels, options.NamePolicy)
	} else if node.Command == "TRYCGOTO" || node.Command == "TRYCGOTOFORM" {
		addTopologyTarget(edges, node, labels, options.NamePolicy)
	}
}

func functionAvailable(target string, options TopologyOptions) bool {
	if options.FunctionAvailability != nil {
		present, known := options.FunctionAvailability(target)
		return known && present
	}
	return options.Available != nil && options.Available[target]
}

func structuredFunctionAvailability(target string, options structuredOptions) (bool, bool) {
	if options.functionAvailability != nil {
		return options.functionAvailability(target)
	}
	if options.available == nil {
		return false, false
	}
	return options.available[target], true
}

func topologyStops(command string) bool {
	switch command {
	case "RETURN", "RETURNFORM", "RETURNF", "THROW", "QUIT", "FORCE_QUIT", "QUIT_AND_RESTART", "FORCE_QUIT_AND_RESTART", "LOADDATA", "BEGIN", "FORCE_BEGIN", "JUMP", "JUMPFORM":
		return true
	default:
		return false
	}
}

func TopologyStops(command string) bool   { return topologyStops(command) }
func StructuredClose(command string) bool { return structuredClose(command) }
func TryGotoCommand(command string) bool {
	return command == "TRYGOTO" || command == "TRYCGOTO" || command == "TRYGOTOFORM" || command == "TRYCGOTOFORM"
}
func StructuredOpen(command string) bool {
	_, ok := structuredOpen(command, 0)
	return ok
}

func topologyStopsForProfile(node Node, profile value.EngineProfile) bool {
	if !topologyStops(node.Command) {
		return false
	}
	if len(contracts.LookupVerifierContracts(node.Command, contracts.VerifierCommandKind)) == 0 {
		return true
	}
	arity := 0
	if strings.TrimSpace(node.Operand) != "" {
		arity = 1
	}
	_, ok := contracts.VerifierCommandContract(node.Command, profile, arity)
	return ok
}

func addTopologyTarget(edges *edgeSet, node Node, labels labelIndex, names policy.NamePolicy) {
	if strings.HasSuffix(node.Command, "FORM") && node.Target == "" {
		addLabels(edges, labels)
		return
	}
	addPossibleLabels(edges, labels, node.Target, names)
}

func addOptionalTopologyTarget(edges *edgeSet, node Node, labels labelIndex, names policy.NamePolicy) {
	if strings.HasSuffix(node.Command, "FORM") && node.Target == "" {
		addLabels(edges, labels)
		return
	}
	var possible edgeSet
	if addPossibleLabels(&possible, labels, node.Target, names) {
		edges.clear()
	}
	edges.addAll(possible.list())
}

func addPossibleLabels(edges *edgeSet, labels labelIndex, target string, names policy.NamePolicy) bool {
	if target == "" {
		return false
	}
	definite := false
	var inline [8]int
	targets := inline[:0]
	add := func(label labelPosition) {
		possible, certain := names.LabelRelation(label.name, target)
		if label.unknown {
			possible, certain = true, false
		}
		if possible {
			targets = append(targets, label.index)
			definite = definite || certain && !label.conditional
		}
	}
	labels.eachCandidate(target, names, add)
	edges.addAll(targets)
	return definite
}

func (labels labelIndex) eachCandidate(target string, names policy.NamePolicy, visit func(labelPosition)) {
	if keys, known := names.LabelKeys(target); known && target != "" {
		for _, key := range keys {
			for _, label := range labels.byKey[key] {
				visit(label)
			}
		}
		for _, label := range labels.open {
			visit(label)
		}
	} else {
		for _, label := range labels.all {
			visit(label)
		}
	}
}

func addLabels(edges *edgeSet, labels labelIndex) {
	edges.addAll(labels.targets)
}

type openBlock struct {
	command  string
	try      string
	start    int
	branches []int
	elseAt   int
	cases    []int
	catchAt  int
}

type structuredOptions struct {
	labels               labelIndex
	available            map[string]bool
	nonReturning         map[string]bool
	closed               bool
	unknownTryFallbacks  bool
	namePolicy           policy.NamePolicy
	syntaxPolicy         policy.SyntaxPolicy
	functionAvailability func(string) (bool, bool)
	sourceMethod         func(string) (bool, bool)
}

func applyStructured(nodes []Node, edges []edgeSet, options structuredOptions) {
	if applyLinearIfElseEdges(nodes, edges) {
		return
	}
	var stack []openBlock
	for index, node := range nodes {
		stack = updateStructuredStack(nodes, edges, stack, node, index, options)
	}
}

func updateStructuredStack(nodes []Node, edges []edgeSet, stack []openBlock, node Node, at int, options structuredOptions) []openBlock {
	if block, ok := structuredOpen(node.Command, at); ok {
		return append(stack, block)
	}
	if structuredClose(node.Command) {
		return closeStructuredBlock(nodes, edges, stack, at, options)
	}
	return annotateStructuredBlock(stack, node.Command, at)
}

func structuredOpen(command string, at int) (openBlock, bool) {
	switch command {
	case "IF", "PPIF", "WHILE", "REPEAT", "FOR", "DO":
		return openBlock{command: command, start: at, branches: []int{at}, elseAt: -1}, true
	case "SELECTCASE", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		return openBlock{command: command, start: at, elseAt: -1}, true
	case "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM":
		return openBlock{command: "CATCH", try: command, start: at, elseAt: -1, catchAt: -1}, true
	default:
		return openBlock{}, false
	}
}

func structuredClose(command string) bool {
	switch command {
	case "ENDIF", "PPENDIF", "WEND", "REND", "NEXT", "LOOP", "ENDSELECT", "ENDCATCH", "ENDFUNC":
		return true
	default:
		return false
	}
}

func annotateStructuredBlock(stack []openBlock, command string, at int) []openBlock {
	if len(stack) == 0 {
		return stack
	}
	block := &stack[len(stack)-1]
	if (command == "CASE" || command == "CASEELSE") && block.command == "SELECTCASE" {
		block.cases = append(block.cases, at)
	}
	if command == "CATCH" && block.command == "CATCH" {
		block.catchAt = at
	}
	if (command == "ELSEIF" || command == "PPELSEIF") && ifBlock(block.command) {
		block.branches = append(block.branches, at)
	}
	if (command == "ELSE" || command == "PPELSE") && ifBlock(block.command) {
		block.elseAt = at
	}
	return stack
}

func ifBlock(command string) bool { return command == "IF" || command == "PPIF" }

func closeStructuredBlock(nodes []Node, edges []edgeSet, stack []openBlock, end int, options structuredOptions) []openBlock {
	if len(stack) == 0 {
		return stack
	}
	block := stack[len(stack)-1]
	stack = stack[:len(stack)-1]
	applyStructuredEnd(nodes, edges, block, end, end+1, options)
	return stack
}

func applyStructuredEnd(nodes []Node, edges []edgeSet, block openBlock, end, after int, options structuredOptions) {
	switch {
	case ifBlock(block.command):
		applyIf(nodes, edges, block, end, after)
	case block.command == "SELECTCASE":
		applySelect(nodes, edges, block, end, after, options.syntaxPolicy)
	case block.command == "CATCH":
		applyCatch(nodes, edges, block, end, after, options)
	case isTryList(block.command):
		applyTryList(nodes, edges, block, end, after, options)
	default:
		applyLoopBlock(nodes, edges, block, end, after, options)
	}
}

func applyTryList(nodes []Node, edges []edgeSet, block openBlock, end, after int, options structuredOptions) {
	edges[block.start].clear()
	name, target, found, ambiguous := tryListTarget(nodes, block, end, options)
	if found {
		switch block.command {
		case "TRYGOTOLIST":
			edges[block.start].add(target)
		case "TRYJUMPLIST":
			return
		case "TRYCALLLIST":
			if !options.nonReturning[name] && after < len(nodes) {
				edges[block.start].add(after)
			}
		}
		return
	}
	if after < len(nodes) {
		edges[block.start].add(after)
	}
	if block.command == "TRYGOTOLIST" && (ambiguous || options.available == nil && options.functionAvailability == nil) {
		addLabels(&edges[block.start], options.labels)
	}
}

func tryListTarget(nodes []Node, block openBlock, end int, options structuredOptions) (string, int, bool, bool) {
	for index := block.start + 1; index < end && index < len(nodes); index++ {
		node := nodes[index]
		if node.Command != "FUNC" {
			continue
		}
		namespace := policy.NameFunctions
		if block.command == "TRYGOTOLIST" {
			namespace = policy.NameLabels
		}
		name, exact := simpleTryListName(node.Operand, options.namePolicy, namespace)
		if !exact {
			return "", 0, false, true
		}
		switch block.command {
		case "TRYGOTOLIST":
			if target, definite, ambiguous := options.labels.tryListTarget(name, options.namePolicy); ambiguous {
				return "", 0, false, true
			} else if definite {
				return name, target, true, false
			}
		case "TRYJUMPLIST", "TRYCALLLIST":
			available, known := structuredFunctionAvailability(name, options)
			if options.functionAvailability != nil && !known {
				return "", 0, false, true
			}
			if available {
				return name, 0, true, false
			}
		}
	}
	return "", 0, false, false
}

func (labels labelIndex) tryListTarget(target string, names policy.NamePolicy) (int, bool, bool) {
	name, ok := names.Normalize(policy.NameLabels, target)
	if !ok || name == "" {
		return 0, false, true
	}
	first := -1
	ambiguous := false
	labels.eachCandidate(name, names, func(label labelPosition) {
		possible, certain := names.LabelRelation(label.name, name)
		if label.uncertain {
			possible, certain = true, false
		}
		if possible && (first < 0 || label.index < first) {
			first, ambiguous = label.index, label.conditional || !certain
		}
	})
	if first < 0 {
		return 0, false, false
	}
	return first, !ambiguous, ambiguous
}

func simpleTryListName(raw string, names policy.NamePolicy, namespace policy.NameNamespace) (string, bool) {
	if strings.ContainsAny(raw, "()[]{}:,;%@'\"+-*/&|?!=<>") || strings.IndexFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' }) >= 0 {
		return "", false
	}
	name, ok := names.Normalize(namespace, raw)
	return name, ok && name != ""
}

func applyLoopBlock(nodes []Node, edges []edgeSet, block openBlock, end, after int, options structuredOptions) {
	head := block.start
	if block.command != "DO" && after < len(nodes) {
		edges[head].add(after)
	}
	edges[end].clear()
	back := head
	if block.command == "REPEAT" {
		back = head + 1
	}
	edges[end].add(back)
	if block.command == "REPEAT" && repeatHasSingleIteration(nodes[head], options) && (nodes[head].RepeatBodyStable || repeatBodyKeepsCount(nodes, head, end, options)) {
		edges[end].remove(back)
	}
	if (block.command == "FOR" || block.command == "REPEAT") && after < len(nodes) {
		edges[end].add(after)
	}
	if block.command == "DO" {
		applyDoEnd(nodes, edges, head, end, after)
	}
	applyLoopHead(nodes, edges, block.command, head, after)
}

func repeatHasSingleIteration(node Node, options structuredOptions) bool {
	if end, count, known := RepeatCountState(node.Operand, options.namePolicy, options.syntaxPolicy); known {
		return count < int(^uint(0)>>1) && end == count+1
	}
	return node.ConstantKnown && node.Constant == 1
}

func repeatBodyKeepsCount(nodes []Node, head, end int, options structuredOptions) bool {
	for i := head + 1; i < end; i++ {
		switch nodes[i].Command {
		case "ELSE", "ENDIF", "BREAK", "CONTINUE", "PRINT", "PRINTL":
			continue
		case "IF", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		expression, ok := syntax.ParseExecution(syntax.NewArena(), nodes[i].Operand, options.namePolicy, options.syntaxPolicy)
		if !ok || !repeatCountReadOnly(expression) {
			return false
		}
	}
	return true
}

func repeatCountReadOnly(expression syntax.Ref) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		if strings.Contains(expression.Symbol(), "++") || strings.Contains(expression.Symbol(), "--") {
			return false
		}
		return repeatCountReadOnly(expression.Child(node.Left))
	case syntax.Binary:
		return repeatCountReadOnly(expression.Child(node.Left)) && repeatCountReadOnly(expression.Child(node.Right))
	case syntax.Conditional:
		return repeatCountReadOnly(expression.Child(node.Left)) && repeatCountReadOnly(expression.Child(node.Right)) && repeatCountReadOnly(expression.Child(node.Third))
	case syntax.Array:
		for i := range int(node.Count) {
			if !repeatCountReadOnly(expression.Arg(i)) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func applyDoEnd(nodes []Node, edges []edgeSet, head, end, after int) {
	if after < len(nodes) {
		edges[end].add(after)
	}
	if !nodes[end].ConstantKnown {
		return
	}
	edges[end].clear()
	if nodes[end].Constant != 0 {
		edges[end].add(head)
	} else if after < len(nodes) {
		edges[end].add(after)
	}
}

func applyLoopHead(nodes []Node, edges []edgeSet, command string, head, after int) {
	if command == "FOR" {
		if nodes[head].ForEmpty {
			edges[head].remove(head + 1)
		} else if nodes[head].ForKnown {
			edges[head].remove(after)
		}
		return
	}
	if nodes[head].ConstantKnown && (nodes[head].Constant == 0 || command == "REPEAT" && nodes[head].Constant < 0) {
		edges[head].clear()
		if after < len(nodes) {
			edges[head].add(after)
		}
		return
	}
	if (command == "WHILE" || command == "REPEAT") && nodes[head].ConstantKnown {
		edges[head].remove(after)
	}
}

func applyIf(nodes []Node, edges []edgeSet, block openBlock, end, after int) {
	for index, branch := range block.branches {
		bodyEnd, falseTarget := ifBranchBounds(block, index, end)
		trueTarget := ifTrueTarget(branch, bodyEnd, after)
		redirectExit(edges, branch+1, bodyEnd, bodyEnd, after)
		applyIfBranch(&edges[branch], nodes[branch], branch, trueTarget, falseTarget, len(nodes))
	}
}

func ifBranchBounds(block openBlock, index, end int) (int, int) {
	if index+1 < len(block.branches) {
		return block.branches[index+1], block.branches[index+1]
	}
	if block.elseAt >= 0 {
		return block.elseAt, block.elseAt + 1
	}
	return end, end
}

func ifTrueTarget(branch, bodyEnd, after int) int {
	if branch+1 == bodyEnd {
		return after
	}
	return branch + 1
}

func applyIfBranch(edges *edgeSet, node Node, branch, trueTarget, falseTarget, count int) {
	if node.ConstantKnown && node.Constant == 0 {
		edges.clear()
		edges.add(falseTarget)
		return
	}
	if !node.ConstantKnown {
		addUnknownIfTargets(edges, branch, trueTarget, falseTarget, count)
		return
	}
	if trueTarget != branch+1 {
		edges.clear()
		addIfTarget(edges, trueTarget, count)
	}
}

func addUnknownIfTargets(edges *edgeSet, branch, trueTarget, falseTarget, count int) {
	if trueTarget != branch+1 {
		addIfTarget(edges, trueTarget, count)
	}
	edges.add(falseTarget)
}

func addIfTarget(edges *edgeSet, target, count int) {
	if target < count {
		edges.add(target)
	}
}

func applySelect(nodes []Node, edges []edgeSet, block openBlock, end, after int, syntaxPolicy policy.SyntaxPolicy) {
	if len(block.cases) == 0 {
		return
	}
	hasElse := prepareSelectCases(nodes, edges, block.cases, end, after)
	if selectCaseEffects(nodes, block.cases) || selectHasLiteralTypeMismatch(nodes, block.start, block.cases, syntaxPolicy) || selectNeedsStringValidation(nodes, block.start, block.cases, syntaxPolicy) {
		applyEvaluatedSelect(nodes, edges, block, end, after, syntaxPolicy)
		return
	}
	edges[block.start].clear()
	for index := range block.cases {
		if applySelectMatch(nodes, edges, block, index, end, after, hasElse) {
			return
		}
	}
	if after < len(nodes) {
		edges[block.start].add(after)
	}
}

func selectNeedsStringValidation(nodes []Node, head int, cases []int, syntaxPolicy policy.SyntaxPolicy) bool {
	selection, ok := syntax.ParseExecution(syntax.NewArena(), nodes[head].Operand, policy.NamePolicy{}, syntaxPolicy)
	if !ok || selection.Node().Kind != syntax.String {
		return false
	}
	for _, at := range cases {
		if nodes[at].Command != "CASE" {
			continue
		}
		if _, known := CaseSelectLiteralStringMatch(nodes[head].Operand, nodes[at].Operand, policy.NamePolicy{}, syntaxPolicy); !known {
			return true
		}
	}
	return false
}

func selectHasLiteralTypeMismatch(nodes []Node, head int, cases []int, syntaxPolicy policy.SyntaxPolicy) bool {
	for _, at := range cases {
		if nodes[at].Command == "CASE" && CaseSelectLiteralTypeMismatch(nodes[head].Operand, nodes[at].Operand, policy.NamePolicy{}, syntaxPolicy) {
			return true
		}
	}
	return false
}

func selectConstructionMayMutate(nodes []Node, cases []int, options structuredOptions) bool {
	for _, at := range cases {
		if nodes[at].Command != "CASE" {
			continue
		}
		source := nodes[at].Operand
		if strings.Contains(source, `@"`) || strings.Contains(source, `\@`) {
			return true
		}
		if !strings.Contains(source, "(") {
			continue
		}
		for _, part := range syntax.SplitSourceTopLevel(source, ',') {
			if !strings.Contains(part, "(") {
				continue
			}
			arena := syntax.NewArena()
			expression, ok := syntax.ParseExecution(arena, part, options.namePolicy, options.syntaxPolicy)
			if !ok || !selectConstructionExpressionSafe(expression, options) {
				return true
			}
		}
	}
	return false
}

// SelectConstructionMayMutate reconstructs CASE construction from source.
func SelectConstructionMayMutate(nodes []Node, at int, options TopologyOptions) (bool, bool) {
	if at < 0 || at >= len(nodes) || nodes[at].Source == "" {
		return true, false
	}
	auth := AuthOptions{NamePolicy: options.NamePolicy, SyntaxPolicy: options.SyntaxPolicy, Profile: options.Profile}
	if AuthenticateNode(nodes[at], auth).Command != "SELECTCASE" {
		return true, false
	}
	var selected []Node
	depth := 0
	for index := at + 1; index < len(nodes); index++ {
		if nodes[index].Source == "" {
			return true, false
		}
		node := AuthenticateNode(nodes[index], auth)
		switch node.Command {
		case "SELECTCASE":
			depth++
		case "ENDSELECT":
			if depth == 0 {
				cases := make([]int, len(selected))
				for i := range cases {
					cases[i] = i
				}
				structured := structuredOptions{available: options.Available, namePolicy: options.NamePolicy, syntaxPolicy: options.SyntaxPolicy, functionAvailability: options.FunctionAvailability, sourceMethod: options.SourceMethod}
				return selectConstructionMayMutate(selected, cases, structured), true
			}
			depth--
		case "CASE":
			selected = append(selected, node)
		}
	}
	return true, false
}

func selectConstructionExpressionSafe(expression syntax.Ref, options structuredOptions) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		return selectConstructionExpressionSafe(expression.Child(node.Left), options)
	case syntax.Binary:
		return selectConstructionExpressionSafe(expression.Child(node.Left), options) && selectConstructionExpressionSafe(expression.Child(node.Right), options)
	case syntax.Conditional:
		return selectConstructionExpressionSafe(expression.Child(node.Left), options) && selectConstructionExpressionSafe(expression.Child(node.Right), options) && selectConstructionExpressionSafe(expression.Child(node.Third), options)
	case syntax.Call, syntax.Array:
		if node.Kind == syntax.Call {
			name := expression.Symbol()
			if _, builtin := contracts.VerifierMethodMetadata(strings.ToUpper(name)); builtin {
				return false
			} else {
				if options.sourceMethod == nil {
					return false
				}
				method, known := options.sourceMethod(name)
				if !known || !method {
					return false
				}
			}
		}
		args := expression.Args()
		if len(args) != int(node.Count) {
			return false
		}
		for _, arg := range args {
			if !selectConstructionExpressionSafe(arg, options) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func selectCaseEffects(nodes []Node, cases []int) bool {
	for _, at := range cases {
		if nodes[at].Command != "CASE" {
			continue
		}
		text := nodes[at].Operand
		if strings.Contains(text, "++") || strings.Contains(text, "--") || strings.ContainsAny(text, "/%(") || strings.Contains(text, `@"`) || strings.Contains(text, `\@`) {
			return true
		}
		cursor := syntax.NewTokenCursor(text, policy.SyntaxPolicy{})
		first, ok := cursor.Pop()
		if ok && strings.EqualFold(first, "IS") {
			operator, found := cursor.Pop()
			if found && !slices.Contains([]string{"=", "==", "!=", "<>", "<", "<=", ">", ">="}, operator) {
				return true
			}
		}
	}
	return false
}

func selectLiteralPrefix(source string, selected int, syntaxPolicy policy.SyntaxPolicy) (bool, bool) {
	clauses := syntax.SplitSourceTopLevel(source, ',')
	if len(clauses) == 0 {
		return false, false
	}
	for _, clause := range clauses {
		for _, ch := range clause {
			if unicode.IsSpace(ch) && ch != ' ' && ch != '\t' {
				return false, false
			}
		}
		fields := strings.Fields(clause)
		if len(fields) == 1 {
			value, ok := selectLiteralInteger(fields[0])
			if !ok {
				return false, false
			}
			if value == selected {
				return true, true
			}
			continue
		}
		if len(fields) != 3 || fields[1] != "TO" && (syntaxPolicy.Effective().CaseSensitive || !strings.EqualFold(fields[1], "TO")) {
			return false, false
		}
		lower, ok := selectLiteralInteger(fields[0])
		if !ok {
			return false, false
		}
		if selected < lower {
			if !selectSkippedUpperValid(fields[2]) {
				return false, false
			}
			continue
		}
		upper, ok := selectLiteralInteger(fields[2])
		if !ok {
			return false, false
		}
		if selected <= upper {
			return true, true
		}
	}
	return false, true
}

func CaseConstructionLiteralFailure(source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) bool {
	for _, clause := range syntax.SplitSourceTopLevel(source, ',') {
		clause = strings.TrimSpace(clause)
		var expressions []string
		if operand, ok := caseIsOperand(clause, syntaxPolicy); ok {
			expressions = append(expressions, operand)
		} else if lower, upper, ok := syntax.SplitRange(clause); ok {
			expressions = append(expressions, lower, upper)
		} else {
			expressions = append(expressions, clause)
		}
		for _, operand := range expressions {
			expression, ok := syntax.ParseExecution(syntax.NewArena(), operand, names, syntaxPolicy)
			if !ok {
				continue
			}
			if caseConstructionExpressionFails(expression, names) {
				return true
			}
		}
	}
	return false
}

func caseIsOperand(clause string, syntaxPolicy policy.SyntaxPolicy) (string, bool) {
	cursor := syntax.NewTokenCursor(clause, syntaxPolicy)
	first, ok := cursor.Pop()
	if !ok || !strings.EqualFold(first, "IS") {
		return "", false
	}
	operator, ok := cursor.Pop()
	if !ok {
		return "", false
	}
	position := strings.Index(clause, first)
	remainder := strings.TrimSpace(clause[position+len(first):])
	if !strings.HasPrefix(remainder, operator) {
		return "", false
	}
	return strings.TrimSpace(remainder[len(operator):]), true
}

func FirstCaseLiteralDecision(sources []string, head, at int, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy, sourceDeclarations ...func(string) bool) (bool, bool) {
	if head < 0 || at != head+1 || at >= len(sources) {
		return false, false
	}
	for _, source := range sources {
		text := syntax.TrimSpace(source, syntaxPolicy)
		command, _ := commandWithPolicy(text, syntaxPolicy)
		if strings.HasPrefix(text, "$") || command == "GOTO" || command == "TRYGOTO" || command == "TRYCGOTO" || command == "TRYGOTOLIST" {
			return false, false
		}
	}
	selectionCommand, selection := commandWithPolicy(sources[head], syntaxPolicy)
	clauseCommand, clause := commandWithPolicy(sources[at], syntaxPolicy)
	if selectionCommand != "SELECTCASE" || clauseCommand != "CASE" {
		return false, false
	}
	selected, parsed := syntax.ParseExecution(syntax.NewArena(), selection, names, syntaxPolicy)
	if !parsed || selected.Node().Kind != syntax.Integer {
		return false, false
	}
	cursor := syntax.NewTokenCursor(clause, syntaxPolicy)
	marker, found := cursor.Pop()
	if !found || !strings.EqualFold(marker, "IS") {
		return false, false
	}
	operator, found := cursor.Pop()
	if !found {
		return false, false
	}
	operand, found := cursor.Pop()
	if !found || !cursor.Done() {
		return false, false
	}
	ref, ok := syntax.ParseExecution(syntax.NewArena(), operand, names, syntaxPolicy)
	allowIdentifier := len(sourceDeclarations) != 0 && sourceDeclarations[0] != nil
	if !ok || ref.Node().Kind != syntax.Integer && (!allowIdentifier || ref.Node().Kind != syntax.Identifier) {
		return false, false
	}
	values := make(map[string]int)
	for _, source := range sources[:head] {
		text := syntax.TrimSpace(source, syntaxPolicy)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "@") {
			continue
		}
		command, argument := commandWithPolicy(text, syntaxPolicy)
		if command == "SKIPDISP" {
			if _, err := strconv.ParseInt(strings.TrimSpace(argument), 10, 64); err == nil {
				continue
			}
			return false, false
		}
		left, right, assignment, ok := syntax.AssignmentParts(text, syntaxPolicy)
		name, known := names.Normalize(policy.NameVariables, strings.TrimSpace(left))
		integer, err := strconv.ParseInt(strings.TrimSpace(right), 10, 64)
		target, parsed := syntax.ParseExecution(syntax.NewArena(), left, names, syntaxPolicy)
		if !ok || assignment != "=" || !known || !parsed || target.Node().Kind != syntax.Identifier || err != nil || allowIdentifier && !sourceDeclarations[0](name) {
			return false, false
		}
		values[name] = int(integer)
	}
	if ref.Node().Kind == syntax.Identifier {
		name, known := names.Normalize(policy.NameVariables, ref.Symbol())
		if !known || !sourceDeclarations[0](name) {
			return false, false
		}
	}
	actual, state := syntax.EvaluateConstant(ref, values, names)
	if state != syntax.ConstantKnown || !actual.Constant() || actual.Kind != value.IntegerValue {
		return false, false
	}
	if operator == "=" {
		operator = "=="
	}
	result, valid := value.IntBinary(operator, selected.Node().Value, actual.Min)
	return result != 0, valid
}

func caseConstructionExpressionFails(expression syntax.Ref, names policy.NamePolicy) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Unary:
		if caseConstructionExpressionFails(expression.Child(node.Left), names) {
			return true
		}
	case syntax.Binary, syntax.Conditional:
		if caseConstructionExpressionFails(expression.Child(node.Left), names) || caseConstructionExpressionFails(expression.Child(node.Right), names) {
			return true
		}
		if node.Kind == syntax.Conditional && caseConstructionExpressionFails(expression.Child(node.Third), names) {
			return true
		}
	}
	if !caseLiteralExpression(expression) {
		return false
	}
	_, result := syntax.EvaluateConstant(expression, nil, names)
	return result == syntax.ConstantFault
}

func caseLiteralExpression(expression syntax.Ref) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Unary:
		return caseLiteralExpression(expression.Child(node.Left))
	case syntax.Binary:
		return caseLiteralExpression(expression.Child(node.Left)) && caseLiteralExpression(expression.Child(node.Right))
	case syntax.Conditional:
		return caseLiteralExpression(expression.Child(node.Left)) && caseLiteralExpression(expression.Child(node.Right)) && caseLiteralExpression(expression.Child(node.Third))
	}
	return false
}

func CaseSelectLiteralTypeMismatch(selection, source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) bool {
	selected, ok := syntax.ParseExecution(syntax.NewArena(), selection, names, syntaxPolicy)
	if !ok || selected.Node().Kind != syntax.Integer && selected.Node().Kind != syntax.String {
		return false
	}
	selectedString := selected.Node().Kind == syntax.String
	for _, clause := range syntax.SplitSourceTopLevel(source, ',') {
		clause = strings.TrimSpace(clause)
		var operands []string
		if operand, ok := caseIsOperand(clause, syntaxPolicy); ok {
			operands = append(operands, operand)
		} else if lower, upper, ok := syntax.SplitRange(clause); ok {
			operands = append(operands, lower, upper)
		} else {
			operands = append(operands, clause)
		}
		for _, operand := range operands {
			ref, ok := syntax.ParseExecution(syntax.NewArena(), operand, names, syntaxPolicy)
			if !ok {
				continue
			}
			node := ref.Node()
			isString := node.Kind == syntax.String
			known := isString || node.Kind == syntax.Integer
			if node.Kind == syntax.Unary {
				child := ref.Child(node.Left)
				known = child.Valid() && child.Node().Kind == syntax.Integer
			}
			if node.Kind == syntax.Binary {
				switch ref.Symbol() {
				case "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "==", "!=", "<>", "<", "<=", ">", ">=":
					known = true
				case "+":
					left, right := ref.Child(node.Left), ref.Child(node.Right)
					known = left.Valid() && right.Valid() && left.Node().Kind == syntax.Integer && right.Node().Kind == syntax.Integer
				}
			}
			if known && selectedString != isString {
				return true
			}
		}
	}
	return false
}

func CaseSelectLiteralStringMatch(selection, source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) (bool, bool) {
	selected, ok := syntax.ParseExecution(syntax.NewArena(), selection, names, syntaxPolicy)
	if !ok || selected.Node().Kind != syntax.String {
		return false, false
	}
	selectedValue, selectedState := syntax.EvaluateConstant(selected, nil, names)
	if selectedState != syntax.ConstantKnown || selectedValue.Kind != value.StringValue {
		return false, false
	}
	matched := false
	for _, clause := range syntax.SplitSourceTopLevel(source, ',') {
		part := strings.TrimSpace(clause)
		operand, ok := syntax.ParseExecution(syntax.NewArena(), part, names, syntaxPolicy)
		if !ok || operand.Node().Kind != syntax.String {
			return false, false
		}
		current, known := syntax.EvaluateConstant(operand, nil, names)
		if known != syntax.ConstantKnown || current.Kind != value.StringValue {
			return false, false
		}
		matched = matched || current.Text == selectedValue.Text
	}
	return matched, true
}

func selectLiteralInteger(source string) (int, bool) {
	if source == "" {
		return 0, false
	}
	digits := source
	if digits[0] == '+' || digits[0] == '-' {
		digits = digits[1:]
	}
	if digits == "" || len(digits) > 1 && digits[0] == '0' {
		return 0, false
	}
	for _, ch := range digits {
		if ch < '0' || ch > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseInt(source, 10, strconv.IntSize)
	if err != nil || int(parsed) == value.MinInt() {
		return 0, false
	}
	return int(parsed), true
}

func selectSkippedUpperValid(source string) bool {
	if _, ok := selectLiteralInteger(source); ok {
		return true
	}
	if strings.HasPrefix(source, "++") || strings.HasPrefix(source, "--") {
		source = source[2:]
	} else if strings.HasSuffix(source, "++") || strings.HasSuffix(source, "--") {
		source = source[:len(source)-2]
	} else {
		return false
	}
	if source == "" {
		return false
	}
	for index, ch := range source {
		if ch != '_' && (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (index == 0 || ch < '0' || ch > '9') {
			return false
		}
	}
	return true
}

func applyEvaluatedSelect(nodes []Node, edges []edgeSet, block openBlock, end, after int, syntaxPolicy policy.SyntaxPolicy) {
	next := after
	for index, at := range slices.Backward(block.cases) {
		body := selectTarget(block.cases, index, end, after)
		if nodes[at].Command == "CASEELSE" || nodes[at].CaseMatch == CaseElse {
			next = body
			continue
		}
		if CaseConstructionLiteralFailure(nodes[at].Operand, policy.NamePolicy{}, syntaxPolicy) ||
			CaseSelectLiteralTypeMismatch(nodes[block.start].Operand, nodes[at].Operand, policy.NamePolicy{}, syntaxPolicy) {
			continue
		}
		if match, known := CaseSelectLiteralStringMatch(nodes[block.start].Operand, nodes[at].Operand, policy.NamePolicy{}, syntaxPolicy); known {
			if match {
				next = body
			}
			continue
		}
		if nodes[at].CaseMatch == CaseYes || nodes[at].CaseMatch == CaseNo {
			if nodes[at].CaseMatch == CaseYes {
				next = body
			}
			continue
		}
		if at == block.start+1 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(nodes[at].Operand)), "IS") {
			sources := make([]string, len(nodes))
			for i, node := range nodes {
				sources[i] = node.Source
			}
			if match, known := FirstCaseLiteralDecision(sources, block.start, at, policy.NamePolicy{}, syntaxPolicy); known {
				if match {
					next = body
				}
				continue
			}
		}
		if nodes[block.start].ConstantKnown && !(nodes[at].CaseEmpty && nodes[at].CaseMatch == CaseUnknown) {
			if match, known := selectLiteralPrefix(nodes[at].Operand, nodes[block.start].Constant, syntaxPolicy); known {
				if match {
					next = body
				}
				continue
			}
		}
		edges[at].clear()
		if next < len(nodes) {
			edges[at].add(next)
		}
		if body < len(nodes) {
			edges[at].add(body)
		}
		next = at
	}
	edges[block.start].clear()
	if next < len(nodes) {
		edges[block.start].add(next)
	}
}

func prepareSelectCases(nodes []Node, edges []edgeSet, cases []int, end, after int) bool {
	hasElse := false
	for index, at := range cases {
		hasElse = hasElse || nodes[at].CaseMatch == CaseElse
		bodyEnd := end
		if index+1 < len(cases) {
			bodyEnd = cases[index+1]
		}
		redirectExit(edges, at+1, bodyEnd, bodyEnd, after)
	}
	return hasElse
}

func applySelectMatch(nodes []Node, edges []edgeSet, block openBlock, index, end, after int, hasElse bool) bool {
	match := nodes[block.cases[index]].CaseMatch
	if match == CaseEmpty {
		return false
	}
	if match == CaseUnknown {
		addUnknownSelectTargets(nodes, edges, block, end, after, hasElse)
		return true
	}
	if match == CaseYes || match == CaseElse {
		addSelectTarget(&edges[block.start], block.cases, index, end, after, len(nodes))
		return true
	}
	return false
}

func addUnknownSelectTargets(nodes []Node, edges []edgeSet, block openBlock, end, after int, hasElse bool) {
	for index, at := range block.cases {
		if nodes[block.start].ConstantKnown || nodes[at].CaseMatch != CaseEmpty {
			addSelectTarget(&edges[block.start], block.cases, index, end, after, len(nodes))
		}
	}
	if !hasElse && after < len(nodes) {
		edges[block.start].add(after)
	}
}

func addSelectTarget(edges *edgeSet, cases []int, index, end, after, count int) {
	if target := selectTarget(cases, index, end, after); target < count {
		edges.add(target)
	}
}

func selectTarget(cases []int, index, end, after int) int {
	bodyEnd := end
	if index+1 < len(cases) {
		bodyEnd = cases[index+1]
	}
	if cases[index]+1 == bodyEnd {
		return after
	}
	return cases[index] + 1
}

func applyCatch(nodes []Node, edges []edgeSet, block openBlock, end, after int, options structuredOptions) {
	if block.catchAt < 0 {
		return
	}
	namespace := policy.NameFunctions
	if tryCGoto(block.try) {
		namespace = policy.NameLabels
	}
	target, targetOK := options.namePolicy.Normalize(namespace, nodes[block.start].Target)
	if !targetOK || target == "" {
		target = ""
	}
	known, definite, declared := catchTargetState(nodes, block, target, options)
	if options.unknownTryFallbacks && known && definite {
		known, definite, declared = false, false, false
	}
	failure := catchFailure(block, end, after)
	addCatchFailure(&edges[block.start], failure, len(nodes))
	if applySpecialCatch(nodes, edges, block, failure, known, definite, target, options.namePolicy) {
		return
	}
	if options.closed && known && !declared {
		edges[block.start].clear()
		addCatchFailure(&edges[block.start], failure, len(nodes))
		return
	}
	if known && definite {
		edges[block.start].remove(failure)
	}
	applyCatchSuccess(edges, block, after)
}

func catchTargetState(nodes []Node, block openBlock, target string, options structuredOptions) (bool, bool, bool) {
	known := target != ""
	definite, declared := false, false
	if known {
		if options.functionAvailability == nil {
			definite, declared = options.available[target]
		} else {
			present, availabilityKnown := structuredFunctionAvailability(target, options)
			switch {
			case !availabilityKnown:
				declared = true
			case present:
				definite, declared = true, true
			}
		}
	}
	if tryCGoto(block.try) {
		declared, definite = options.labels.declaredTryCGotoTarget(target, options.namePolicy)
	}
	return known, definite, declared
}

func tryCGoto(command string) bool { return command == "TRYCGOTO" || command == "TRYCGOTOFORM" }
func tryCJump(command string) bool { return command == "TRYCJUMP" || command == "TRYCJUMPFORM" }

func (labels labelIndex) declaredTryCGotoTarget(target string, names policy.NamePolicy) (bool, bool) {
	declared, definite := false, false
	labels.eachCandidate(target, names, func(label labelPosition) {
		possible, certain := names.LabelRelation(label.name, target)
		if label.uncertain {
			possible, certain = true, false
		}
		if possible {
			declared = true
			definite = definite || certain && !label.conditional
		}
	})
	return declared, definite
}

func DeclaredTryCGotoTarget(nodes []Node, target string, names policy.NamePolicy) (bool, bool) {
	return nodeLabels(nodes, names).declaredTryCGotoTarget(target, names)
}

func catchFailure(block openBlock, end, after int) int {
	if block.catchAt+1 >= end {
		return after
	}
	return block.catchAt + 1
}

func applySpecialCatch(nodes []Node, edges []edgeSet, block openBlock, failure int, known, definite bool, name string, names policy.NamePolicy) bool {
	if tryCJump(block.try) {
		edges[block.start].clear()
		if !known || !definite {
			addCatchFailure(&edges[block.start], failure, len(nodes))
		}
		return true
	}
	if !tryCGoto(block.try) {
		return false
	}
	var targets edgeSet
	if !known || !definite {
		addCatchFailure(&targets, failure, len(nodes))
	}
	for _, target := range edges[block.start].list() {
		if target < len(nodes) && nodes[target].Label {
			possible, _ := names.LabelRelation(nodes[target].Name, name)
			if !known || nodes[target].LabelUncertain || possible {
				targets.add(target)
			}
		}
	}
	edges[block.start] = targets
	return true
}

func addCatchFailure(edges *edgeSet, failure, count int) {
	if failure < count {
		edges.add(failure)
	}
}

func applyCatchSuccess(edges []edgeSet, block openBlock, after int) {
	if after >= len(edges) {
		return
	}
	if block.catchAt == block.start+1 {
		edges[block.start].add(after)
	} else {
		redirectExit(edges, block.start+1, block.catchAt, block.catchAt, after)
	}
	edges[block.catchAt].clear()
	edges[block.catchAt].add(after)
}

func applySIF(nodes []Node, edges, skip []edgeSet) {
	for index, node := range nodes {
		if node.Command != "SIF" || index+1 >= len(nodes) {
			continue
		}
		if node.ConstantKnown && node.Constant == 0 {
			edges[index].clear()
			for _, target := range skip[index+1].list() {
				edges[index].add(target)
			}
		} else if !node.ConstantKnown {
			for _, target := range skip[index+1].list() {
				edges[index].add(target)
			}
		}
	}
}

func applyLoopTransfers(nodes []Node, edges []edgeSet) {
	ends := make([]int, len(nodes))
	var stack []int
	for index, node := range nodes {
		switch node.Command {
		case "FOR", "REPEAT", "WHILE", "DO":
			ends[index] = len(nodes) - 1
			stack = append(stack, index)
		case "NEXT", "REND", "WEND", "LOOP":
			if len(stack) != 0 {
				ends[stack[len(stack)-1]] = index
				stack = stack[:len(stack)-1]
			}
		}
	}
	stack = stack[:0]
	for index, node := range nodes {
		switch node.Command {
		case "FOR", "REPEAT", "WHILE", "DO":
			stack = append(stack, index)
		case "NEXT", "REND", "WEND", "LOOP":
			if len(stack) != 0 {
				stack = stack[:len(stack)-1]
			}
		case "BREAK", "CONTINUE":
			if len(stack) == 0 {
				continue
			}
			end := ends[stack[len(stack)-1]]
			edges[index].clear()
			if node.Command == "CONTINUE" {
				edges[index].add(end)
			} else if end+1 < len(nodes) {
				edges[index].add(end + 1)
			}
		}
	}
}

func redirectExit(edges []edgeSet, start, end, boundary, target int) {
	for index := start; index < end; index++ {
		if !contains(edges[index].list(), boundary) {
			continue
		}
		edges[index].remove(boundary)
		if target < len(edges) {
			edges[index].add(target)
		}
	}
}

func isTryList(command string) bool {
	return command == "TRYCALLLIST" || command == "TRYJUMPLIST" || command == "TRYGOTOLIST"
}
