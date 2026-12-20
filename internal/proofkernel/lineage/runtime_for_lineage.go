package lineage

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ForRangeLineageWitness proves the interval of a FOR counter at a point in
// its straight-line body.  It is deliberately separate from exact mutation
// lineage: a range is not an exact mutable assignment.
type ForRangeLineageWitness struct {
	Header, Next, Counter string
	CFG                   CFGCertificate
	HeaderNode, NextNode  int
	UseNode               int
	Start, End, Step      ExprCertificate
	Value                 Value
	Body                  []ForRangeLineageStatement
	// ProtectedCounters contains counters owned by enclosing loops. A nested
	// loop is only safe when its counter is distinct from all of them.
	ProtectedCounters []string
}

type ForRangeLineageStatement struct {
	Source                          string
	Declarations                    []MutationDeclaration
	Calls                           []RuntimeExpressionCallPreservationWitness
	StaticCalls                     []RuntimeFactCallPreserveWitness
	SyntaxPolicy                    SyntaxPolicy
	Profile                         EngineProfile
	Authority                       *CFGAuthority
	profileBound                    bool
	functionOwner, functionIdentity string
	FunctionShadowAuthority         *proofsource.FunctionShadowAuthority
	RequireFunctionShadowAuthority  bool
	Nested                          *ForRangeLineageWitness
}

// ForCounterLineageWitness is the source-bound variant used for a caller-local
// scalar counter. The declaration is deliberately separate from the legacy
// range witness: old callers keep their conservative fallback while this
// path can authenticate local-scope isolation for calls without actuals.
type ForCounterLineageWitness struct {
	ForRangeLineageWitness
	Declaration                    MutationDeclaration
	Scope                          []string
	ScopeDeclaration               int
	ScopeHeader                    int
	FunctionShadowAuthority        *proofsource.FunctionShadowAuthority
	RequireFunctionShadowAuthority bool
}

func TraceForCounterLineage(w ForCounterLineageWitness, headerNode int) (RuntimeFactLineageTrace, bool) {
	if headerNode != w.HeaderNode || !sourceForCounterDeclaration(w.Declaration, w.Counter, w.CFG.NamePolicy) ||
		!sourceBoundForCounterRange(w) || !certifiesForCounterLineage(&w.ForRangeLineageWitness, nil, make(map[*ForRangeLineageWitness]bool), 0) {
		return RuntimeFactLineageTrace{}, false
	}
	return RuntimeFactLineageTrace{Fact: runtimeForLineageFact(w.Counter, w.CFG.NamePolicy), Value: w.Value, Root: 1,
		Nodes: []RuntimeFactTraceNode{{CFGNode: headerNode, Kind: RuntimeFactTraceForRange, Value: w.Value}}}, true
}

func CertifiesForCounterLineage(w ForCounterLineageWitness) bool {
	return sourceForCounterDeclaration(w.Declaration, w.Counter, w.CFG.NamePolicy) &&
		sourceBoundForCounterRange(w) &&
		certifiesForCounterLineage(&w.ForRangeLineageWitness, nil, make(map[*ForRangeLineageWitness]bool), 0)
}

func sourceBoundForCounterRange(w ForCounterLineageWitness) bool {
	if !sourceBoundForRange(w.ForRangeLineageWitness) {
		return false
	}
	if !sourceCounterScopeMatchesCFG(w) {
		return false
	}
	if w.ScopeDeclaration < 0 || w.ScopeHeader <= w.ScopeDeclaration ||
		w.ScopeHeader >= len(w.Scope) || w.Scope[w.ScopeDeclaration] != w.Declaration.Source ||
		w.Scope[w.ScopeHeader] != w.Header {
		return false
	}
	declarations, counterDeclaration := 0, -1
	for index, source := range w.Scope {
		if sourceCounterScopeEscapesWithContext(source, w.Counter, w.CFG.NamePolicy, w.FunctionShadowAuthority, w.RequireFunctionShadowAuthority, w.CFG.SyntaxPolicy) {
			return false
		}
		name, declaration := sourceDeclarationName(source)
		policy := w.CFG.NamePolicy
		if !declaration || !policy.Equal(NameVariables, name, w.Counter) {
			continue
		}
		declarations++
		if source != w.Declaration.Source || counterDeclaration >= 0 {
			return false
		}
		counterDeclaration = index
	}
	if declarations != 1 || counterDeclaration != w.ScopeDeclaration || counterDeclaration >= w.ScopeHeader {
		return false
	}
	for index := w.ScopeDeclaration + 1; index < w.ScopeHeader; index++ {
		if sourceForCounterPrefixEscapes(w.Scope[index], w.Counter, w.CFG.SyntaxPolicy) || !sourceForCounterInterpolations(w.Scope[index], w.Counter) {
			return false
		}
	}
	return true
}

func sourceCounterScopeEscapes(source, counter string) bool {
	return sourceCounterScopeEscapesWithContext(source, counter, defaultNamePolicy(), nil, false)
}

func sourceCounterScopeEscapesWithContext(source, counter string, policy NamePolicy, authority *proofsource.FunctionShadowAuthority, requireAuthority bool, syntaxes ...SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	if sourceIsRefDeclarationWithSyntax(source, syntax) || sourceCounterAliasCommandWithSyntax(source, counter, syntax) {
		return true
	}
	if !sourceCounterExecutable(source) {
		return false
	}
	command, operands := sourceCommandWithPolicy(strings.TrimSpace(source), syntax)
	if command == "" {
		return true
	}
	if counterSpecificCallCommand(command) {
		return sourceForCounterPrefixEscapes(source, counter, syntax)
	}
	if runtimePlainPrint(command) {
		return false
	}
	if runtimeFactStructuralCommand(command) {
		return !VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: counter, NamePolicy: policy, SyntaxPolicy: syntax,
			FunctionShadowAuthority: authority, RequireFunctionShadowAuthority: requireAuthority,
		}).Certified
	}
	if RuntimeStatementEvaluatesSource(source) {
		return !VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: source, Fact: counter, NamePolicy: policy, FunctionShadowAuthority: authority,
			SyntaxPolicy: syntax, RequireFunctionShadowAuthority: requireAuthority,
		}).Certified
	}
	if !sourceIsAssignment(source) {
		if _, known := verifierCommandMetadata(command); !known && !runtimeFactStructuralCommand(command) {
			return true
		}
		if _, commandKnown := verifierCommandMetadata(command); commandKnown || runtimeFactStructuralCommand(command) {
			source = operands
		}
	}
	for _, name := range sourceCallNames(source) {
		if authority != nil {
			if !authority.ValidFor(policy) || authority.Shadows(name, policy) {
				return true
			}
		} else if requireAuthority {
			return true
		}
		contract, known := verifierBuiltinMetadata(name, policy)
		if !known || contract.Disposition != "modeled" || contract.Transfer == "variable-write" || len(contract.MutationTargets) != 0 {
			return true
		}
	}
	return false
}

func sourceCounterScopeMatchesCFG(w ForCounterLineageWitness) bool {
	if w.ScopeHeader < 0 || w.ScopeHeader >= len(w.Scope) {
		return false
	}
	next := 0
	for index, source := range w.Scope {
		if !sourceCounterExecutable(source) {
			continue
		}
		for next < len(w.CFG.Nodes) && !sourceCounterExecutable(w.CFG.Nodes[next].Source) {
			next++
		}
		if next >= len(w.CFG.Nodes) || w.CFG.Nodes[next].Source != source || index == w.ScopeHeader && next != w.HeaderNode {
			return false
		}
		next++
	}
	for next < len(w.CFG.Nodes) && !sourceCounterExecutable(w.CFG.Nodes[next].Source) {
		next++
	}
	return next == len(w.CFG.Nodes)
}

func sourceCounterExecutable(source string) bool {
	source = strings.TrimSpace(source)
	return source != "" && !strings.ContainsAny(source[:1], ";@#")
}

func TraceForRangeLineage(w ForRangeLineageWitness, headerNode int) (RuntimeFactLineageTrace, bool) {
	if headerNode != w.HeaderNode || !sourceBoundForRange(w) || !CertifiesForRangeLineage(w) {
		return RuntimeFactLineageTrace{}, false
	}
	return RuntimeFactLineageTrace{Fact: runtimeForLineageFact(w.Counter, w.CFG.NamePolicy), Value: w.Value, Root: 1,
		Nodes: []RuntimeFactTraceNode{{CFGNode: headerNode, Kind: RuntimeFactTraceForRange, Value: w.Value}}}, true
}

// TraceForRangeExitLineage authenticates the value written by NEXT on a
// normal loop exit. The caller must separately prove that every path from
// NEXT to the use preserves the counter.
func TraceForRangeExitLineage(w ForRangeLineageWitness, headerNode, exitNode int, final Value) (RuntimeFactLineageTrace, bool) {
	if headerNode != w.HeaderNode || exitNode < w.NextNode || !sourceBoundForRange(w) || !CertifiesForRangeLineage(w) {
		return RuntimeFactLineageTrace{}, false
	}
	step, ok := Verify(w.Step)
	if !ok || !step.Constant() || !w.Value.Known() {
		return RuntimeFactLineageTrace{}, false
	}
	last := w.Value.Max
	if step.Min < 0 {
		last = w.Value.Min
	}
	expected, ok := sourceCheckedAdd(last, step.Min)
	if !ok || final != Constant(expected) {
		return RuntimeFactLineageTrace{}, false
	}
	return RuntimeFactLineageTrace{Fact: runtimeForLineageFact(w.Counter, w.CFG.NamePolicy), Value: final, Root: 2,
		Nodes: []RuntimeFactTraceNode{
			{CFGNode: headerNode, Kind: RuntimeFactTraceForRange, Value: w.Value},
			{CFGNode: exitNode, Kind: RuntimeFactTraceForRange, Value: final, FirstParent: 1, ParentCount: 1},
		}, Parents: []RuntimeFactTraceID{1}}, true
}

// TraceForRangeBreakExitLineage authenticates a counter which leaves the loop
// through BREAK. FOR and REPEAT increment the counter before leaving; WHILE
// and DO do not use this witness.
func TraceForRangeBreakExitLineage(w ForRangeLineageWitness, headerNode, exitNode int, final Value) (RuntimeFactLineageTrace, bool) {
	if headerNode != w.HeaderNode || exitNode < w.NextNode || !sourceBoundForRange(w) || !CertifiesForRangeLineage(w) || !final.Known() {
		return RuntimeFactLineageTrace{}, false
	}
	expected, ok := ForRangeBreakExitValue(w)
	if !ok || final != expected {
		return RuntimeFactLineageTrace{}, false
	}
	return RuntimeFactLineageTrace{Fact: runtimeForLineageFact(w.Counter, w.CFG.NamePolicy), Value: final, Root: 2,
		Nodes: []RuntimeFactTraceNode{
			{CFGNode: headerNode, Kind: RuntimeFactTraceForRange, Value: w.Value},
			{CFGNode: exitNode, Kind: RuntimeFactTraceForRange, Value: final, FirstParent: 1, ParentCount: 1},
		}, Parents: []RuntimeFactTraceID{1}}, true
}

// ForRangeBreakExitValue returns the value written by the runtime's FOR BREAK
// path. The source-bound witness only accepts an unconditional first
// iteration or a single equality guard whose value is on the range.
func ForRangeBreakExitValue(w ForRangeLineageWitness) (Value, bool) {
	if !sourceBoundForRange(w) || !CertifiesForRangeLineage(w) {
		return Unknown(), false
	}
	start, ok := Verify(w.Start)
	end, endOK := Verify(w.End)
	step, stepOK := Verify(w.Step)
	if !ok || !endOK || !stepOK || !start.Constant() || !end.Constant() || !step.Constant() {
		return Unknown(), false
	}
	policy := w.CFG.NamePolicy
	if !policy.Configured {
		policy = defaultNamePolicy()
	}
	syntax := w.CFG.SyntaxPolicy
	if !syntax.Configured {
		syntax = defaultSyntaxPolicy()
	}
	breakValue, guarded, startSafe := sourceForBreakValue(w.Body, w.Counter, policy, syntax)
	if guarded {
		if !sourceForBreakValueInRange(w.Value, start.Min, end.Min, step.Min, breakValue) {
			return Unknown(), false
		}
	} else if !startSafe {
		return Unknown(), false
	} else {
		breakValue = start.Min
	}
	final, ok := sourceCheckedAdd(breakValue, step.Min)
	if !ok {
		return Unknown(), false
	}
	return Constant(final), true
}

func runtimeForLineageFact(counter string, policy NamePolicy) string {
	if !policy.Configured {
		policy = defaultNamePolicy()
	}
	return canonicalRuntimeFactLineageWithPolicy(counter, policy)
}

func sourceForBreakValue(body []ForRangeLineageStatement, counter string, policy NamePolicy, syntax SyntaxPolicy) (int, bool, bool) {
	breakAt := -1
	for index, statement := range body {
		if contracts.ExecutionFor(sourceBreakCommand(statement.Source, syntax)).Operation != contracts.OpBreak {
			continue
		}
		if breakAt >= 0 {
			return 0, false, false
		}
		breakAt = index
	}
	if breakAt < 0 {
		return 0, false, false
	}
	if breakAt > 0 {
		if value, ok := sourceBreakGuardValue(body[breakAt-1].Source, counter, "==", policy, syntax); ok {
			return value, true, false
		}
	}
	if breakAt >= 2 && sourceBreakCommand(body[breakAt-1].Source, syntax) == "ELSE" {
		if value, ok := sourceBreakGuardValue(body[breakAt-2].Source, counter, "!=", policy, syntax); ok {
			return value, true, false
		}
	}
	return 0, false, sourceForBreakStartsAtBody(body, breakAt)
}

func sourceForBreakStartsAtBody(body []ForRangeLineageStatement, breakAt int) bool {
	for _, statement := range body[:breakAt] {
		trimmed := strings.TrimSpace(statement.Source)
		if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") {
			continue
		}
		return false
	}
	return true
}

func sourceBreakGuardValue(source, counter, operator string, policy NamePolicy, syntax SyntaxPolicy) (int, bool) {
	command, operands := sourceCommandWithPolicy(source, syntax)
	if command != "IF" && command != "SIF" {
		return 0, false
	}
	var value int
	ok := withSourceExpressionNamePolicy(operands, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceBinary || expression.symbol() != operator {
			return false
		}
		left, right := expression.child(node.left), expression.child(node.right)
		if left.node().kind == sourceIdentifier && policy.Equal(NameVariables, left.symbol(), counter) && right.node().kind == sourceInteger {
			value = right.node().value
			return true
		}
		if right.node().kind == sourceIdentifier && policy.Equal(NameVariables, right.symbol(), counter) && left.node().kind == sourceInteger {
			value = left.node().value
			return true
		}
		return false
	})
	return value, ok
}

func sourceBreakCommand(source string, syntax SyntaxPolicy) string {
	command, _ := sourceCommandWithPolicy(source, syntax)
	if syntax.CommandCaseSensitive {
		return command
	}
	return key(command)
}

func sourceForBreakValueInRange(value Value, start, end, step, candidate int) bool {
	if !value.Known() || step == 0 || candidate < value.Min || candidate > value.Max {
		return false
	}
	if step > 0 {
		delta, ok := sourceCheckedSub(candidate, start)
		return ok && delta >= 0 && candidate < end && delta%step == 0
	}
	if step == math.MinInt {
		return false
	}
	delta, ok := sourceCheckedSub(start, candidate)
	return ok && delta >= 0 && candidate > end && delta%(-step) == 0
}

func sourceBoundForRange(w ForRangeLineageWitness) bool {
	if w.HeaderNode < 0 || w.NextNode >= len(w.CFG.Nodes) || w.UseNode <= w.HeaderNode || w.UseNode > w.NextNode ||
		len(w.Body) != w.NextNode-w.HeaderNode-1 ||
		w.CFG.Nodes[w.HeaderNode].Source != w.Header || w.CFG.Nodes[w.NextNode].Source != w.Next {
		return false
	}
	for i, statement := range w.Body {
		if statement.Source != w.CFG.Nodes[w.HeaderNode+1+i].Source {
			return false
		}
	}
	return !engine.SourceProjectionHasOutsideEntry(w.CFG, w.HeaderNode, w.NextNode)
}

// CertifiesForRangeLineage accepts only literal bounds and a body which cannot
// alter the counter or enter through an alternate control-flow construct.
func CertifiesForRangeLineage(w ForRangeLineageWitness) bool {
	return certifiesForRangeLineage(&w, nil, make(map[*ForRangeLineageWitness]bool), 0)
}

const maxNestedForRangeDepth = 64

func certifiesForRangeLineage(w *ForRangeLineageWitness, protected []string, visiting map[*ForRangeLineageWitness]bool, depth int) bool {
	return certifiesForRangeLineageMode(w, protected, visiting, depth, false)
}

func certifiesForCounterLineage(w *ForRangeLineageWitness, protected []string, visiting map[*ForRangeLineageWitness]bool, depth int) bool {
	return certifiesForRangeLineageMode(w, protected, visiting, depth, true)
}

func certifiesForRangeLineageMode(w *ForRangeLineageWitness, protected []string, visiting map[*ForRangeLineageWitness]bool, depth int, counterSpecific bool) bool {
	if w == nil || depth > maxNestedForRangeDepth || visiting[w] {
		return false
	}
	if w.CFG.Authority != nil && !w.CFG.Authority.Valid() {
		return false
	}
	visiting[w] = true
	defer delete(visiting, w)
	parts, ok := sourceForHeader(w.Header)
	policy := w.CFG.NamePolicy
	if !policy.Configured {
		policy = defaultNamePolicy()
	}
	if !ok || !sourceForCounterHeaderWithPolicy(parts[0], w.Counter, policy, w.CFG.SyntaxPolicy) || !sourceNext(w.Next) {
		return false
	}
	for _, enclosing := range protected {
		if key(enclosing) == key(w.Counter) {
			return false
		}
	}
	if !forBound(parts[1], w.Start, w.Counter) || !forBound(parts[2], w.End, w.Counter) || !forBound(parts[3], w.Step, w.Counter) {
		return false
	}
	if !sourceForRangeBodyWithProtected(w.CFG, w.Body, w.Counter, w.Counter, protected, visiting, depth, counterSpecific, policy) {
		return false
	}
	start, startOK := Verify(w.Start)
	end, endOK := Verify(w.End)
	step, stepOK := Verify(w.Step)
	if !startOK || !endOK || !stepOK || !start.Constant() || !end.Constant() || !step.Constant() {
		return false
	}
	low, high, ok := sourceForBounds(start.Min, end.Min, step.Min)
	safeLow, safeHigh, safeOK := sourceForLineageBounds(start.Min, end.Min, step.Min)
	if !safeOK || low != safeLow || high != safeHigh {
		return false
	}
	if !ok || !w.Value.Known() || w.Value.Min != low || w.Value.Max != high {
		return false
	}
	last := high
	if step.Min < 0 {
		last = low
	}
	if _, ok := sourceCheckedAdd(last, step.Min); !ok {
		return false
	}
	return true
}

func sourceForCounterDeclaration(declaration MutationDeclaration, counter string, policies ...NamePolicy) bool {
	policy := defaultNamePolicy()
	if len(policies) > 0 {
		policy = policies[0]
	}
	if !policy.Equal(NameVariables, declaration.Name, counter) || strings.TrimSpace(declaration.Source) == "" {
		return false
	}
	command, rest := sourceCommand(strings.TrimSpace(declaration.Source))
	if command != "#DIM" {
		return false
	}
	parts, ok := sourceSplitTopLevel(rest)
	if !ok || len(parts) != 1 {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(parts[0]))
	if len(fields) != 2 || key(fields[0]) != "DYNAMIC" || !policy.Equal(NameVariables, fields[1], counter) {
		return false
	}
	return true
}

func sourceForCounterPrefixEscapes(source, counter string, syntaxes ...SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	trimmed := strings.TrimSpace(source)
	if trimmed == "" || strings.HasPrefix(trimmed, ";") {
		return false
	}
	if sourceIsRefDeclarationWithSyntax(trimmed, syntax) || sourceCounterAliasCommandWithSyntax(trimmed, counter, syntax) {
		return true
	}
	command, operands := sourceCommandWithPolicy(trimmed, syntax)
	if !counterSpecificCallCommand(command) {
		return false
	}
	target := sourceTarget(operands)
	if target == "" {
		return true
	}
	actuals, ok := sourceCallActuals(operands, target, syntax)
	if !ok {
		return true
	}
	return len(actuals) != 0 || !sourceForCounterTarget(target, "")
}

func sourceIsRefDeclarationWithSyntax(source string, syntax SyntaxPolicy) bool {
	command, rest := sourceCommandWithPolicy(source, syntax)
	if command != "#DIM" && command != "#DIMS" {
		return false
	}
	fields := strings.Fields(strings.SplitN(rest, ",", 2)[0])
	for _, field := range fields[:max(0, len(fields)-1)] {
		if key(field) == "REF" {
			return true
		}
	}
	return false
}

func sourceDeclarationName(source string) (string, bool) {
	command, rest := sourceCommand(strings.TrimSpace(source))
	if command != "#DIM" && command != "#DIMS" {
		return "", false
	}
	if equal := sourceTopLevelEqual(rest); equal >= 0 {
		rest = rest[:equal]
	}
	parts, ok := sourceSplitTopLevel(rest)
	if !ok || len(parts) == 0 {
		return "", false
	}
	fields := strings.Fields(strings.TrimSpace(parts[0]))
	if len(fields) == 0 {
		return "", false
	}
	return fields[len(fields)-1], true
}

func sourceCounterAliasCommandWithSyntax(source, _ string, syntax SyntaxPolicy) bool {
	command, _ := sourceCommandWithPolicy(strings.TrimSpace(source), syntax)
	if command != "REF" && command != "REFBYNAME" {
		return false
	}
	return true
}

func sourceForCounterInterpolations(source, counter string) bool {
	for {
		start := strings.IndexByte(source, '{')
		if start < 0 {
			return !strings.ContainsAny(source, "}")
		}
		end := strings.IndexByte(source[start+1:], '}')
		if end < 0 || key(strings.TrimSpace(source[start+1:start+1+end])) != key(counter) {
			return false
		}
		source = source[start+1+end+1:]
	}
}

// ForRangeLineageValue computes the complete value of a literal FOR range.
// It is exported for the flow witness builder so nested ranges do not need a
// mutable fact for their own counter.
func ForRangeLineageValue(start, end, step ExprCertificate) (Value, bool) {
	startValue, startOK := Verify(start)
	endValue, endOK := Verify(end)
	stepValue, stepOK := Verify(step)
	if !startOK || !endOK || !stepOK || !startValue.Constant() || !endValue.Constant() || !stepValue.Constant() {
		return Unknown(), false
	}
	low, high, ok := sourceForLineageBounds(startValue.Min, endValue.Min, stepValue.Min)
	if !ok {
		return Unknown(), false
	}
	return Interval(low, high), true
}

func sourceForLineageBounds(start, end, step int) (int, int, bool) {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return 0, 0, false
	}
	if step > 0 {
		endMinusOne, ok := sourceCheckedSub(end, 1)
		if !ok {
			return 0, 0, false
		}
		delta, ok := sourceCheckedSub(endMinusOne, start)
		if !ok {
			return 0, 0, false
		}
		count := delta / step
		distance, ok := sourceCheckedMul(count, step)
		if !ok {
			return 0, 0, false
		}
		last, ok := sourceCheckedAdd(start, distance)
		return start, last, ok
	}
	if step == math.MinInt {
		return 0, 0, false
	}
	startMinusOne, ok := sourceCheckedSub(start, 1)
	if !ok {
		return 0, 0, false
	}
	delta, ok := sourceCheckedSub(startMinusOne, end)
	if !ok {
		return 0, 0, false
	}
	count := delta / -step
	distance, ok := sourceCheckedMul(count, step)
	if !ok {
		return 0, 0, false
	}
	last, ok := sourceCheckedAdd(start, distance)
	return last, start, ok
}

func sourceCheckedSub(left, right int) (int, bool) {
	if right > 0 && left < math.MinInt+right || right < 0 && left > math.MaxInt+right {
		return 0, false
	}
	return left - right, true
}

func sourceCheckedMul(left, right int) (int, bool) {
	if left == 0 || right == 0 {
		return 0, true
	}
	if left == -1 && right == math.MinInt || right == -1 && left == math.MinInt {
		return 0, false
	}
	value := left * right
	if value/right != left {
		return 0, false
	}
	return value, true
}

func literalForBound(source string, certificate ExprCertificate) bool {
	if !VerifySourceExpression(source, certificate) || certificate.Root == 0 ||
		int(certificate.Root) >= len(certificate.Nodes) {
		return false
	}
	for _, node := range certificate.Nodes[1:] {
		switch node.Kind {
		case ExprInteger, ExprUnary, ExprBinary:
		default:
			return false
		}
	}
	value, ok := Verify(certificate)
	return ok && value.Constant()
}

func forBound(source string, certificate ExprCertificate, counter string) bool {
	if literalForBound(source, certificate) {
		return true
	}
	if !VerifySourceExpression(source, certificate) || certificate.Root == 0 ||
		int(certificate.Root) >= len(certificate.Nodes) {
		return false
	}
	for _, node := range certificate.Nodes[1:] {
		switch node.Kind {
		case ExprInteger, ExprUnary, ExprBinary:
		case ExprFact:
			if node.Provenance != MutableFactProvenance || !node.Present ||
				!certificate.NamePolicy.Equal(NameVariables, node.Symbol, counter) {
				return false
			}
		default:
			return false
		}
	}
	value, ok := Verify(certificate)
	return ok && value.Constant()
}

func sourceForCounterHeaderWithPolicy(source, counter string, policy NamePolicy, syntaxes ...SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) > 0 {
		syntax = syntaxes[0]
	}
	if policy.Equal(NameVariables, source, counter) {
		return true
	}
	return withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceArray || node.count != 1 || !policy.Equal(NameVariables, expression.symbol(), counter) {
			return false
		}
		index := expression.arg(0)
		return index.node().kind == sourceInteger && index.node().value == 0
	})
}

func sourceForRangeBodyWithProtected(context CFGCertificate, body []ForRangeLineageStatement, counter, fact string, protected []string, visiting map[*ForRangeLineageWitness]bool, depth int, counterSpecific bool, policy NamePolicy) bool {
	owner := ""
	if _, header, found := strings.Cut(context.FunctionIdentity, ":@"); found {
		owner, _, _ = strings.Cut(header, "(")
		owner = strings.TrimSpace(owner)
	}
	identity := context.FunctionIdentity
	shadows := make(map[*proofsource.FunctionShadowAuthority]bool)
	if context.Authority != nil {
		view, ok := sourceFunctionView(context.Authority, owner)
		if !ok || !view.complete || view.function.CFG.FunctionIdentity != identity || !sourceForRangeProjection(context.Nodes, view.function.CFG.Nodes) {
			owner, identity = "", ""
		}
	}
	for index := 0; index < len(body); index++ {
		statement := body[index]
		statement.Profile = context.Profile
		statement.Authority = context.Authority
		statement.profileBound = true
		statement.functionOwner, statement.functionIdentity = owner, identity
		if len(statement.StaticCalls) != 0 {
			statement.StaticCalls = append([]RuntimeFactCallPreserveWitness(nil), statement.StaticCalls...)
		}
		for callIndex := range statement.StaticCalls {
			if statement.StaticCalls[callIndex].Site.SyntaxPolicy != (SyntaxPolicy{}) &&
				statement.StaticCalls[callIndex].Site.SyntaxPolicy.Revision() != context.SyntaxPolicy.Revision() {
				return false
			}
			if statement.StaticCalls[callIndex].Site.Authority != nil &&
				!proofAuthorityCompatible(statement.StaticCalls[callIndex].Site.Authority, context.Authority) {
				return false
			}
			statement.StaticCalls[callIndex].Site.SyntaxPolicy = context.SyntaxPolicy
			statement.StaticCalls[callIndex].Site.Authority = context.Authority
			statement.StaticCalls[callIndex].Site.BindProfile()
		}
		if !shadows[statement.FunctionShadowAuthority] {
			if !proofFunctionShadowCompatible(context, statement.FunctionShadowAuthority) {
				return false
			}
			shadows[statement.FunctionShadowAuthority] = true
		}
		for _, call := range statement.StaticCalls {
			if !runtimeFactCallContextCompatible(call.Site, context) {
				return false
			}
		}
		for _, call := range statement.Calls {
			snapshot, snapshotOK := call.Token.Snapshot()
			if !snapshotOK || snapshot.Policy.Revision() != context.NamePolicy.Revision() {
				return false
			}
			if call.Ref != nil && !runtimeFactCallContextCompatible(call.Ref.Actual.Site, context) {
				return false
			}
		}
		source := statement.Source
		trimmed := strings.TrimSpace(source)
		if counterSpecific && sourceIsRefDeclarationWithSyntax(trimmed, context.SyntaxPolicy) {
			return false
		}
		if counterSpecific && sourceForCounterPrefixEscapes(source, counter, context.SyntaxPolicy) {
			return false
		}
		if counterSpecific && !sourceForCounterInterpolations(source, counter) {
			return false
		}
		if contracts.ExecutionFor(sourceBodyCommandWithPolicy(source, context.SyntaxPolicy)).Operation == contracts.OpFor {
			if counterSpecific {
				return false
			}
			if statement.Nested == nil || !nestedForRangeMatchesBody(body, index, statement.Nested) ||
				!proofCFGContextCompatible(context, statement.Nested.CFG) ||
				!sourceBoundForRange(*statement.Nested) || !certifiesForRangeLineageMode(statement.Nested, append(append([]string(nil), protected...), counter), visiting, depth+1, counterSpecific) {
				return false
			}
			span := len(statement.Nested.Body) + 2
			if span < 2 || index+span > len(body) {
				return false
			}
			index += span - 1
			continue
		}
		for _, enclosing := range protected {
			preserves := sourceForRangeBodyPreservesFact(statement, enclosing, policy)
			if counterSpecific {
				preserves = sourceForCounterRangeBodyPreservesFact(statement, enclosing, policy)
			}
			if sourceWritesCounter(source, enclosing) || !preserves {
				return false
			}
		}
		if strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "$") ||
			(counterSpecific && !sourceForCounterRangeBodyStatement(statement, counter, policy)) ||
			(!counterSpecific && !sourceForRangeBodyStatement(statement, counter)) {
			return false
		}
		preserves := sourceForRangeBodyPreservesFact(statement, fact, policy)
		if counterSpecific {
			preserves = sourceForCounterRangeBodyPreservesFact(statement, fact, policy)
		}
		if !preserves {
			return false
		}
	}
	for shadow := range shadows {
		if !proofFunctionShadowCompatible(context, shadow) {
			return false
		}
	}
	return true
}

func nestedForRangeMatchesBody(body []ForRangeLineageStatement, index int, nested *ForRangeLineageWitness) bool {
	if nested == nil {
		return false
	}
	span := len(nested.Body) + 2
	if index < 0 || span < 2 || index+span > len(body) || body[index].Source != nested.Header || body[index+span-1].Source != nested.Next {
		return false
	}
	for offset, statement := range nested.Body {
		if body[index+1+offset].Source != statement.Source {
			return false
		}
	}
	return true
}

func sourceForRangeProjection(segment, source []Node) bool {
	for len(segment) != 0 && strings.TrimSpace(segment[len(segment)-1].Source) == "" {
		segment = segment[:len(segment)-1]
	}
	if len(segment) == 0 || len(segment) > len(source) {
		return false
	}
	for start := 0; start+len(segment) <= len(source); start++ {
		match := true
		for i := range segment {
			if segment[i].Source != source[start+i].Source {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func sourceForRangeBodyPreservesFact(statement ForRangeLineageStatement, fact string, policy NamePolicy) bool {
	trimmed := strings.TrimSpace(statement.Source)
	if trimmed == "" || strings.HasPrefix(trimmed, ";") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, "$") {
		return true
	}
	matchingCalls := statementStaticCallsForFact(statement.StaticCalls, fact, policy)
	if len(matchingCalls) != 0 {
		command, _ := sourceCommand(strings.TrimSpace(statement.Source))
		if sourceIsAssignment(statement.Source) || len(matchingCalls) != 1 ||
			(command != "CALL" && command != "CALLF") {
			return false
		}
		for _, call := range matchingCalls {
			if strings.TrimSpace(call.Site.Source) != strings.TrimSpace(statement.Source) ||
				runtimeForLineageFact(call.Fact, policy) != runtimeForLineageFact(fact, policy) ||
				!VerifyRuntimeFactCallPreservation(call) || !sourceForCallActualsPreserve(statement, call, fact, policy) {
				return false
			}
		}
		return true
	}
	if len(statement.StaticCalls) != 0 && len(statement.Calls) == 0 {
		return false
	}
	for _, declaration := range statement.Declarations {
		if strings.Contains(strings.ToUpper(declaration.Source), "REF") {
			return false
		}
	}
	result := VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
		Source: statement.Source, Fact: fact, FunctionOwner: statement.functionOwner, functionIdentity: statement.functionIdentity,
		NamePolicy: policy, SyntaxPolicy: statement.SyntaxPolicy, Profile: statement.Profile, Authority: statement.Authority, profileBound: statement.profileBound, Declarations: statement.Declarations, Calls: statement.Calls, FunctionShadowAuthority: statement.FunctionShadowAuthority, RequireFunctionShadowAuthority: statement.RequireFunctionShadowAuthority,
	})
	if !result.Certified || !strings.Contains(statement.Source, ":") {
		return result.Certified
	}
	source := statement.Source
	if left, right, _, assigned := summarySourceAssignmentParts(source); assigned {
		source = left + "," + right
	} else {
		command, operands := sourceCommand(source)
		if contract, ok := verifierCommandMetadata(command); ok && contract.ArgumentPolicy == "raw" {
			return runtimePlainPrint(command)
		}
		source = operands
	}
	return verifyEvaluatedSourcePreservation(RuntimeStatementPreservationWitness{
		Fact: fact, NamePolicy: policy, SyntaxPolicy: statement.SyntaxPolicy, Profile: statement.Profile, Authority: statement.Authority, profileBound: statement.profileBound, Declarations: statement.Declarations, Calls: statement.Calls, FunctionShadowAuthority: statement.FunctionShadowAuthority, RequireFunctionShadowAuthority: statement.RequireFunctionShadowAuthority,
	}, source, false)
}

func statementStaticCallsForFact(calls []RuntimeFactCallPreserveWitness, fact string, policy NamePolicy) []RuntimeFactCallPreserveWitness {
	matching := make([]RuntimeFactCallPreserveWitness, 0, len(calls))
	for _, call := range calls {
		if runtimeForLineageFact(call.Fact, policy) == runtimeForLineageFact(fact, policy) {
			matching = append(matching, call)
		}
	}
	return matching
}

func sourceForCallActualsPreserve(statement ForRangeLineageStatement, call RuntimeFactCallPreserveWitness, fact string, policy NamePolicy) bool {
	_, operands := sourceCommand(statement.Source)
	operands = strings.TrimLeft(operands, " \t,:")
	target := sourceTarget(operands)
	if target == "" || !strings.HasPrefix(operands, target) {
		return false
	}
	source := strings.TrimSpace(operands[len(target):])
	if strings.HasPrefix(source, "(") {
		end, ok := runtimeMutationClosingParen(source, 0)
		if !ok || strings.TrimSpace(source[end+1:]) != "" {
			return false
		}
		source = source[1:end]
	} else {
		source = strings.TrimPrefix(source, ",")
	}
	if strings.TrimSpace(source) == "" {
		return len(call.Site.Actuals) == 0
	}
	calls := append([]RuntimeExpressionCallPreservationWitness(nil), statement.Calls...)
	for index, candidate := range calls {
		if key(candidate.Target) == key(call.Site.Target) {
			calls = append(calls[:index], calls[index+1:]...)
			break
		}
	}
	return verifyEvaluatedSourcePreservation(RuntimeStatementPreservationWitness{
		Fact: fact, NamePolicy: policy, SyntaxPolicy: statement.SyntaxPolicy, Profile: statement.Profile, Authority: statement.Authority, profileBound: statement.profileBound, Declarations: statement.Declarations, Calls: calls,
	}, source, false)
}

func sourceForRangeBodyStatement(statement ForRangeLineageStatement, counter string) bool {
	command := sourceBodyCommandWithPolicy(statement.Source, statement.SyntaxPolicy)
	switch contracts.ExecutionFor(command).Operation {
	case contracts.OpCondition, contracts.OpBreak, contracts.OpContinue:
		return true
	case contracts.OpCall:
		return len(statement.StaticCalls) != 0
	case contracts.OpTryCall, contracts.OpJump:
		return false
	case contracts.OpBlock:
		if command == "ELSE" || command == "ENDIF" {
			return true
		}
	}
	_, opens := structuredOpen(command, 0)
	if opens || structuredClose(command) || topologyStops(command) ||
		tryGotoCommand(command) || sourceFormTargetCommand(command) || command == "GOTO" ||
		command == "CASE" || command == "CASEELSE" || command == "CATCH" || command == "FUNC" {
		return false
	}
	if contract, ok := verifierCommandMetadata(command); ok && contract.Disposition == "modeled" {
		return true
	}
	return sourceStraightForStatement(statement.Source, counter)
}

func sourceForCounterRangeBodyStatement(statement ForRangeLineageStatement, counter string, policy NamePolicy) bool {
	if sourceForRangeBodyStatement(statement, counter) {
		return true
	}
	command, operands := sourceCommandWithPolicy(strings.TrimSpace(statement.Source), statement.SyntaxPolicy)
	if runtimeFormattedOutput(command) {
		return VerifyRuntimeStatementPreservation(RuntimeStatementPreservationWitness{
			Source: statement.Source, Fact: counter, NamePolicy: policy, SyntaxPolicy: statement.SyntaxPolicy, Declarations: statement.Declarations, Calls: statement.Calls, FunctionShadowAuthority: statement.FunctionShadowAuthority, RequireFunctionShadowAuthority: statement.RequireFunctionShadowAuthority,
		}).Certified
	}
	switch command {
	case "CATCH", "ENDCATCH":
		return len(statement.Calls) == 0 && len(statement.StaticCalls) == 0
	case "CALL", "CALLF", "TRYCALL", "TRYCALLF", "TRYCCALL",
		"CALLFORM", "CALLFORMF", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF":
		if sourceIsAssignment(statement.Source) || len(statement.Calls) != 0 || len(statement.StaticCalls) != 0 {
			return false
		}
		target := sourceTarget(operands)
		if target == "" || strings.ContainsAny(target, "=+-") || !sourceForCounterTarget(target, counter) {
			return false
		}
		actuals, ok := sourceCallActuals(operands, target, statement.SyntaxPolicy)
		if !ok || len(actuals) != 0 {
			return false
		}
		return !sourceContainsCounterMutation(statement.Source, counter)
	default:
		return false
	}
}

func sourceForCounterRangeBodyPreservesFact(statement ForRangeLineageStatement, fact string, policy NamePolicy) bool {
	command, operands := sourceCommandWithPolicy(strings.TrimSpace(statement.Source), statement.SyntaxPolicy)
	if counterSpecificCallCommand(command) && len(statement.Calls) == 0 && len(statement.StaticCalls) == 0 {
		if sourceIsAssignment(statement.Source) {
			return false
		}
		target := sourceTarget(operands)
		if !sourceForCounterTarget(target, fact) {
			return false
		}
		actuals, ok := sourceCallActuals(operands, target, statement.SyntaxPolicy)
		return ok && len(actuals) == 0 && !sourceContainsCounterMutation(statement.Source, fact)
	}
	if command == "CATCH" || command == "ENDCATCH" {
		return len(statement.Calls) == 0 && len(statement.StaticCalls) == 0
	}
	if sourceForRangeBodyPreservesFact(statement, fact, policy) {
		return true
	}
	if command != "CATCH" && command != "ENDCATCH" &&
		!counterSpecificCallCommand(command) {
		return false
	}
	if len(statement.Calls) != 0 || len(statement.StaticCalls) != 0 || sourceIsAssignment(statement.Source) {
		return false
	}
	target := sourceTarget(operands)
	if target == "" || strings.ContainsAny(target, "=+-") || !sourceForCounterTarget(target, fact) {
		return false
	}
	actuals, ok := sourceCallActuals(operands, target, statement.SyntaxPolicy)
	return ok && len(actuals) == 0 && !sourceContainsCounterMutation(statement.Source, fact)
}

func counterSpecificCallCommand(command string) bool {
	switch command {
	case "CALL", "CALLF", "TRYCALL", "TRYCALLF", "TRYCCALL",
		"CALLFORM", "CALLFORMF", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF":
		return true
	default:
		return false
	}
}

func sourceForCounterTarget(target, counter string) bool {
	if target == "" {
		return false
	}
	for index := 0; index < len(target); {
		r, size := utf8.DecodeRuneInString(target[index:])
		if r == '{' {
			end := strings.IndexByte(target[index+size:], '}')
			if end < 0 {
				return false
			}
			expression := strings.TrimSpace(target[index+size : index+size+end])
			if counter != "" {
				if key(expression) != key(counter) {
					return false
				}
			} else if expression == "" || !sourceCounterIdentifier(expression) {
				return false
			}
			index += size + end + 1
			continue
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
		index += size
	}
	return true
}

func sourceCounterIdentifier(source string) bool {
	for _, r := range source {
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func sourceCallActuals(operands, target string, syntax SyntaxPolicy) ([]string, bool) {
	operands = strings.TrimLeft(operands, " \t,:")
	if !strings.HasPrefix(operands, target) {
		return nil, false
	}
	return engine.CallSiteActualParts(operands[len(target):], syntax)
}

func sourceContainsCounterMutation(source, counter string) bool {
	if sourceWritesCounter(source, counter) {
		return true
	}
	upper := strings.ToUpper(source)
	for _, token := range []string{"SETVAR", "VARSETEX", "++", "--"} {
		if strings.Contains(upper, token) {
			return true
		}
	}
	return false
}
