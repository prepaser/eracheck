package cfg

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model2 "github.com/prepaser/eracheck/internal/model"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"slices"
	"strings"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type AbstractLiveness struct {
	index     map[string]int
	canonical map[string]int
	live      [][]uint64
	policy    pkpolicy.NamePolicy
	arrayDead map[int][]string
}

func BuildAbstractLiveness(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env) *AbstractLiveness {
	policy := livenessNamePolicy(nodes)
	index := livenessIndexWithPolicy(nodes, initial, policy)
	live := livenessSeedWithPolicy(nodes, index, policy, floweval.MapStateView{Values: initial, NamePolicy: policy})
	propagateLiveness(live, edges)
	canonical := make(map[string]int, len(index))
	for name, position := range index {
		if base, ok := livenessFactBase(policy, name); ok && base == name {
			canonical[name] = position
		}
	}
	return &AbstractLiveness{index: index, canonical: canonical, live: live, policy: policy, arrayDead: lastArrayUses(nodes, edges, initial, policy)}
}

func (l *AbstractLiveness) factIndex(name string) (int, bool) {
	if index, ok := l.canonical[name]; ok {
		return index, true
	}
	base, ok := livenessFactBase(l.policy, name)
	if !ok {
		return 0, false
	}
	index, ok := l.index[base]
	return index, ok
}

func (l *AbstractLiveness) AddReads(reads map[int][]string, edges []flowgraph.EdgeSet) {
	if l == nil || len(reads) == 0 {
		return
	}
	var extra map[string]bool
	for index, names := range reads {
		if index < 0 || index >= len(l.live) {
			continue
		}
		for _, name := range names {
			base, ok := livenessFactBase(l.policy, name)
			if !ok {
				l.arrayDead = nil
				continue
			}
			if extra == nil {
				extra = make(map[string]bool)
			}
			extra[base] = true
			setLiveBit(l.live[index], l.index, base)
		}
	}
	if len(extra) == 0 {
		return
	}
	// A callee can read the whole array even when the caller uses only literal indices.
	for at, expired := range l.arrayDead {
		l.arrayDead[at] = slices.DeleteFunc(expired, func(key string) bool {
			base, ok := livenessFactBase(l.policy, key)
			return !ok || extra[base]
		})
	}
	propagateLiveness(l.live, edges)
}

func livenessIndex(nodes []Node, initial flowvalue.Env) map[string]int {
	return livenessIndexWithPolicy(nodes, initial, livenessNamePolicy(nodes))
}

func livenessIndexWithPolicy(nodes []Node, initial flowvalue.Env, policy pkpolicy.NamePolicy) map[string]int {
	candidates := map[string]bool{
		"RESULT": true, "RESULTS": true, "CHARANUM": true, "TARGET": true,
		"MASTER": true, "ASSI": true, "PLAYER": true, "COUNT": true,
	}
	for name := range initial {
		if base, ok := livenessFactBase(policy, name); ok {
			candidates[base] = true
		}
	}
	for _, node := range nodes {
		if first, ok := node.Statement().LeadingToken(); ok && first.Kind == model2.TokenWord {
			_, assigned := CfgNodeIR(node).CachedAssignment()
			if name := livenessVariableName(policy, first.Text); assigned && name != "" {
				candidates[name] = true
			}
		}
		if len(contracts.MutationTargetArguments(node.Command())) > 0 {
			forEachNodeSymbol(node, func(word string) {
				if name := livenessVariableName(policy, word); name != "" {
					candidates[name] = true
				}
			})
		}
	}
	names := make([]string, 0, len(candidates))
	for name := range candidates {
		names = append(names, name)
	}
	index := make(map[string]int, len(names))
	for i, name := range names {
		index[name] = i
	}
	return index
}

func livenessSeed(nodes []Node, index map[string]int) [][]uint64 {
	return livenessSeedWithPolicy(nodes, index, livenessNamePolicy(nodes))
}

func livenessSeedWithPolicy(nodes []Node, index map[string]int, policy pkpolicy.NamePolicy, readers ...flowstate.Reader) [][]uint64 {
	words := (len(index) + 63) / 64
	live := make([][]uint64, len(nodes))
	bits := make([]uint64, len(nodes)*words)
	var reader flowstate.Reader
	if len(readers) != 0 {
		reader = readers[0]
	}
	var loops []int
	for i := range live {
		start := i * words
		live[i] = bits[start : start+words : start+words]
		forEachNodeSymbol(nodes[i], func(word string) {
			name := livenessVariableName(policy, word)
			setLiveBit(live[i], index, name)
			_, characterArray := pkexpr.RuntimeCharacterVariableRankWithPolicy(word, policy)
			if !characterArray && reader != nil {
				_, characterArray = flowstate.DeclaredCharacterArrayRank(reader, name)
			}
			if characterArray {
				setLiveBit(live[i], index, "CHARANUM")
			}
			if _, character := flowstate.CharacterScalarStorage(reader, name); character {
				setLiveBit(live[i], index, "TARGET")
				setLiveBit(live[i], index, "CHARANUM")
			}
			if flowcertificate.AggregateName(flowir.Key(name)) {
				setLiveBit(live[i], index, "CHARANUM")
			}
		})
		command := nodes[i].Command()
		if command == "REPEAT" {
			setLiveBit(live[i], index, "COUNT")
		}
		switch command {
		case "FOR", "REPEAT", "WHILE", "DO":
			loops = append(loops, i)
		case "NEXT", "REND", "WEND", "LOOP":
			if len(loops) != 0 {
				loops = loops[:len(loops)-1]
			}
		}
		if command == "BREAK" && len(loops) != 0 {
			start := loops[len(loops)-1]
			if nodes[start].Command() == "FOR" {
				ir := CfgNodeIR(nodes[start])
				if counter, ok := ir.CachedOperands().At(0); ok {
					visitOperandSymbolsWithPolicy(counter, func(word string) {
						setLiveBit(live[i], index, livenessVariableName(policy, word))
						if owner := flowir.StatementFunctionOwner(ir); owner != "" {
							setLiveBit(live[i], index, flowir.ScopedVariableNameWithOwner(policy, word, owner))
						}
					}, policy, CfgNodeSyntaxPolicy(nodes[start]))
					if nodeUsesImplicitCharacterSelector(nodes[start], reader) {
						setLiveBit(live[i], index, "TARGET")
					}
				}
			}
		}
		if floweval.MutatesCharacterState(nodes[i].Command()) || CharacterSlotCommandUsesAbstractState(nodes[i].Command()) {
			setLiveBit(live[i], index, "CHARANUM")
		}
		if nodeUsesImplicitCharacterSelector(nodes[i], reader) {
			setLiveBit(live[i], index, "TARGET")
		}
		if character, implicit := arrayCommandCharacterTarget(nodes[i], reader); character {
			setLiveBit(live[i], index, "CHARANUM")
			if implicit {
				setLiveBit(live[i], index, "TARGET")
			}
		}
	}
	return live
}

func arrayCommandCharacterTarget(node Node, reader flowstate.Reader) (bool, bool) {
	switch node.Command() {
	case "ARRAYREMOVE", "ARRAYSORT", "ARRAYSHIFT":
	default:
		return false, false
	}
	ir := CfgNodeIR(node)
	target, ok := ir.CachedOperands().At(0)
	if !ok {
		return false, false
	}
	expression, ok := target.Node()
	if !ok || expression.Kind != model2.ExprName && expression.Kind != model2.ExprArray {
		return false, false
	}
	name := target.Arena.SymbolValue(expression.Symbol())
	rank, known := pkexpr.RuntimeCharacterVariableRankWithPolicy(name, ir.NamePolicy())
	if !known && reader != nil {
		rank, known = flowstate.DeclaredCharacterArrayRank(reader, livenessVariableName(ir.NamePolicy(), name))
	}
	if !known || rank != 1 {
		return false, false
	}
	return true, expression.Kind == model2.ExprName || int(expression.Count) <= rank
}

func livenessNamePolicy(nodes []Node) pkpolicy.NamePolicy {
	for _, node := range nodes {
		ir := CfgNodeIR(node)
		if ir.Model != nil {
			return ir.NamePolicy()
		}
	}
	return pkpolicy.NamePolicy{}
}

func livenessVariableName(policy pkpolicy.NamePolicy, raw string) string {
	if flowir.IsQualifiedLocalName(raw) {
		return flowir.ScopedVariableNameWithOwner(policy, raw, "")
	}
	name, ok := policy.Normalize(pkpolicy.NameVariables, raw)
	if !ok {
		return ""
	}
	return name
}

func livenessFactBase(policy pkpolicy.NamePolicy, name string) (string, bool) {
	if strings.HasPrefix(name, "$ARRAY:") {
		rest := strings.TrimPrefix(name, "$ARRAY:")
		if end := strings.IndexByte(rest, ':'); end >= 0 {
			rest = rest[:end]
		}
		base := livenessVariableName(policy, rest)
		return base, base != ""
	}
	if strings.HasPrefix(name, "$") {
		return "", false
	}
	base := livenessVariableName(policy, name)
	return base, base != ""
}

func nodeUsesImplicitCharacterSelector(node Node, readers ...flowstate.Reader) bool {
	var reader flowstate.Reader
	if len(readers) != 0 {
		reader = readers[0]
	}
	ir := CfgNodeIR(node)
	policy := ir.NamePolicy()
	found := false
	check := func(operand flowir.OperandIR) {
		if found || !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
			return
		}
		var visit func(model2.ExprID)
		visit = func(id model2.ExprID) {
			if found || !operand.Arena.Contains(id) {
				return
			}
			node := operand.Arena.NodeAt(id)
			if node.Kind == model2.ExprArray {
				rawBase := operand.Arena.SymbolValue(node.Symbol())
				rank, ok := pkexpr.RuntimeCharacterVariableRankWithPolicy(rawBase, policy)
				if !ok && reader != nil {
					var declared bool
					sourceBase := livenessVariableName(policy, rawBase)
					rank, declared = flowstate.DeclaredCharacterArrayRank(reader, sourceBase)
					ok = declared && rank > 0
				}
				if ok {
					implicit := int(node.Count) == rank
					first := operand.Arena.NodeAt(operand.Arena.ArgumentAt(int(node.Left)))
					explicitLiteral := int(node.Count) == rank+1 && first.Kind == model2.ExprInteger
					explicitArgument := int(node.Count) == rank+1 && first.Kind == model2.ExprName && flowir.Key(operand.Arena.SymbolValue(first.Symbol())) == "ARG"
					if implicit || explicitLiteral || explicitArgument {
						found = true
						return
					}
				}
			}
			switch node.Kind {
			case model2.ExprUnary:
				visit(node.Left)
			case model2.ExprBinary:
				visit(node.Left)
				visit(node.Right)
			case model2.ExprConditional:
				visit(node.Left)
				visit(node.Right)
				visit(node.Third)
			case model2.ExprArray, model2.ExprCall:
				for i := range int(node.Count) {
					visit(operand.Arena.ArgumentAt(int(node.Left) + i))
				}
			}
		}
		visit(operand.Expression)
	}
	ir.CachedOperands().Each(func(operand flowir.OperandIR) bool { check(operand); return !found })
	if !found {
		check(ir.CachedExpression())
	}
	if !found {
		if assignment, ok := ir.CachedAssignment(); ok {
			check(assignment.Target)
			check(assignment.Value)
		}
	}
	return found
}

func propagateLiveness(live [][]uint64, edges []flowgraph.EdgeSet) {
	for changed := true; changed; {
		changed = false
		for i := len(live) - 1; i >= 0; i-- {
			changed = mergeLivenessNode(live, edges, i) || changed
		}
	}
}

func mergeLivenessNode(live [][]uint64, edges []flowgraph.EdgeSet, at int) bool {
	changed := false
	for edge := 0; edge < edges[at].Len(); edge++ {
		changed = mergeLivenessEdge(live[at], live[edges[at].At(edge)]) || changed
	}
	return changed
}

func mergeLivenessEdge(current, next []uint64) bool {
	changed := false
	for word, value := range next {
		merged := current[word] | value
		if merged != current[word] {
			current[word] = merged
			changed = true
		}
	}
	return changed
}

func forEachNodeSymbol(node Node, visit func(string)) {
	ir := CfgNodeIR(node)
	if ir.Model == nil {
		visitUnmodeledNodeSymbols(node, visit)
		return
	}
	owner, policy := flowir.StatementFunctionOwner(ir), ir.NamePolicy()
	syntax := CfgNodeSyntaxPolicy(node)
	emit := func(word string) {
		visit(word)
		if owner == "" {
			return
		}
		if normalized := flowir.ScopedVariableNameWithOwner(policy, word, owner); normalized != "" && normalized != word {
			visit(normalized)
		}
	}
	visitOperandSymbolsWithPolicy(node.Expression, emit, policy, syntax)
	if node.RawStringAssignment {
		assignment, assigned := ir.CachedAssignment()
		body := assignment.Value.Source()
		if assigned && (strings.ContainsAny(body, "{%") || strings.Contains(body, `\@`)) {
			visitFormattedSymbols(body, emit, policy, syntax, 0)
		}
	}
	for _, operand := range node.Scratch.Span(node.Evaluated, ir) {
		visitOperandSymbolsWithPolicy(operand, emit, policy, syntax)
	}
	if node.Command() == "CASE" {
		for _, clause := range ir.CachedCaseClauses() {
			for _, operand := range clause.Values {
				if node.Scratch != nil {
					operand = node.Scratch.ParsedOperand(operand)
				}
				visitOperandSymbolsWithPolicy(operand, emit, policy, syntax)
			}
		}
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		visitOperandSymbolsWithPolicy(assignment.Target, emit, policy, syntax)
		visitOperandSymbolsWithPolicy(assignment.Value, emit, policy, syntax)
		if !node.RawStringAssignment && assignment.Operator == "=" && !assignment.Value.Parsed && strings.Contains(assignment.Value.Source(), ",") {
			arena := flowir.AcquireExpressionScratch()
			arena.NamePolicy = policy
			cursor := flowir.NewTopLevelCursor(assignment.Value.Source())
			for {
				part, ok := cursor.Next()
				if !ok {
					break
				}
				visitOperandSymbolsWithPolicy(flowir.NewOperandIRIn(arena, part), emit, policy, syntax)
			}
			flowir.ReleaseExpressionScratch(arena)
		}
	}
	if increment, _ := ir.CachedIncrement(); increment.Parsed {
		visitOperandSymbolsWithPolicy(increment, emit, policy, syntax)
	}
	ir.CachedOperands().Each(func(operand flowir.OperandIR) bool {
		visitOperandSymbolsWithPolicy(operand, emit, policy, syntax)
		return true
	})
	ir.CachedCallArguments().Each(func(operand flowir.OperandIR) bool {
		visitOperandSymbolsWithPolicy(operand, emit, policy, syntax)
		return true
	})
	visitFormTargetSymbolsWithPolicy(ir, emit, policy, syntax)
	ir.EachCachedIndexUse(func(name string, arena *flowir.Arena, indices []model2.ExprID, _ bool) bool {
		emit(name)
		for _, index := range indices {
			visitExpressionSymbolsWithPolicy(arena, index, emit, policy, syntax)
		}
		return true
	})
}

func visitUnmodeledNodeSymbols(node Node, visit func(string)) {
	flowir.ForEachSyntaxToken(node.Text(), func(current flowir.Token) bool {
		if current.Kind == model2.TokenWord {
			visit(current.Text)
		}
		return true
	})
}

func visitFormTargetSymbolsWithPolicy(ir flowir.Statement, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) {
	_, parts, arguments, ok := ir.CachedFormTarget()
	if !ok {
		return
	}
	for _, part := range parts {
		if part.Expression == 0 {
			continue
		}
		if operand, found := ir.Model.Reader.Operand(part.Expression); found {
			visitOperandSymbolsWithPolicy(flowir.ModelOperandIR(ir.Model.Arena, operand), visit, policy, syntax)
		}
	}
	arguments.Each(func(operand flowir.OperandIR) bool {
		visitOperandSymbolsWithPolicy(operand, visit, policy, syntax)
		return true
	})
}

func VisitOperandSymbols(operand flowir.OperandIR, visit func(string)) {
	visitOperandSymbolsWithPolicy(operand, visit, operand.ArenaPolicy(), pkpolicy.SyntaxPolicy{})
}

func visitOperandSymbolsWithPolicy(operand flowir.OperandIR, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) {
	if operand.Parsed {
		visitExpressionSymbolsWithPolicy(operand.Arena, operand.Expression, visit, policy, syntax)
	}
}

func VisitExpressionSymbols(arena *flowir.Arena, root model2.ExprID, visit func(string)) {
	visitExpressionSymbolsWithPolicy(arena, root, visit, arena.ArenaPolicy(), pkpolicy.SyntaxPolicy{})
}

func visitExpressionSymbolsWithPolicy(arena *flowir.Arena, root model2.ExprID, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) {
	visitExpressionSymbolsDepth(arena, root, visit, policy, syntax, 0)
}

func visitExpressionSymbolsDepth(arena *flowir.Arena, root model2.ExprID, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy, depth int) {
	if arena == nil || !arena.Contains(root) {
		return
	}
	stack := [...]model2.ExprID{root, 0, 0, 0, 0, 0, 0, 0}
	work := stack[:1]
	for len(work) > 0 {
		id := work[len(work)-1]
		work = work[:len(work)-1]
		node := arena.NodeAt(id)
		visitExpressionNodeSymbol(arena, node, visit)
		visitNamedVariableReadSymbol(arena, node, visit, policy, syntax)
		if node.Kind == model2.ExprString && node.FormattedDynamic() && node.FormattedSource() != 0 {
			visitFormattedSymbols(arena.SymbolValue(node.FormattedSource()), visit, policy, syntax, depth+1)
		}
		work = appendExpressionChildren(work, arena, node)
	}
}

func visitFormattedSymbols(source string, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy, depth int) {
	if depth >= 32 {
		visitFormattedSymbolFallback(source, visit)
		return
	}
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.NamePolicy = policy
	for _, field := range floweval.FormattedExpressionEffectSources(source) {
		for _, part := range flowir.SplitArguments(field) {
			operand := flowir.NewOperandIRIn(scratch, strings.TrimSpace(part))
			if operand.Parsed {
				visitExpressionSymbolsDepth(scratch, operand.Expression, visit, policy, syntax, depth)
			} else if strings.TrimSpace(part) != "" {
				visitFormattedSymbolFallback(part, visit)
			}
		}
	}
}

func visitFormattedSymbolFallback(source string, visit func(string)) {
	source = strings.NewReplacer(`"`, " ", `\`, " ").Replace(source)
	flowir.ForEachSyntaxToken(source, func(token flowir.Token) bool {
		if token.Kind == model2.TokenWord {
			visit(token.Text)
		}
		return true
	})
}

func visitExpressionNodeSymbol(arena *flowir.Arena, node model2.ExprNode, visit func(string)) {
	switch node.Kind {
	case model2.ExprName, model2.ExprArray, model2.ExprCall:
		visit(arena.SymbolValue(node.Symbol()))
	}
}

func visitNamedVariableReadSymbol(arena *flowir.Arena, node model2.ExprNode, visit func(string), policy pkpolicy.NamePolicy, syntax pkpolicy.SyntaxPolicy) {
	if node.Kind != model2.ExprCall || node.Count != 1 {
		return
	}
	switch flowir.Key(arena.SymbolValue(node.Symbol())) {
	case "GETVAR", "GETVARS":
		if actual, _, ok := floweval.NamedVariableReadTarget(flowir.ExpressionSourceID(arena, arena.ArgumentAt(int(node.Left))), policy, syntax); ok {
			visit(actual.Name)
		}
	}
}

func appendExpressionChildren(work []model2.ExprID, arena *flowir.Arena, node model2.ExprNode) []model2.ExprID {
	switch node.Kind {
	case model2.ExprUnary:
		return append(work, node.Left)
	case model2.ExprBinary:
		return append(work, node.Left, node.Right)
	case model2.ExprConditional:
		return append(work, node.Left, node.Right, node.Third)
	case model2.ExprArray, model2.ExprCall:
		return append(work, arena.ArgSpan(node.Left, node.Count)...)
	default:
		return work
	}
}

func setLiveBit(bits []uint64, index map[string]int, name string) {
	i, ok := index[name]
	if ok {
		bits[i/64] |= uint64(1) << (i % 64)
	}
}

func pruneAbstractEnv(values flowvalue.Env, liveness *AbstractLiveness, node int) {
	if node >= len(liveness.live) {
		return
	}
	for name := range values {
		i, known := liveness.factIndex(name)
		if known && liveness.live[node][i/64]&(uint64(1)<<(i%64)) == 0 {
			delete(values, name)
		}
	}
}

func cloneEdgeLiveAbstractEnv(
	values flowvalue.Env,
	liveness *AbstractLiveness,
	at, next int,
) flowvalue.Env {
	if liveness == nil {
		return flowvalue.CloneEnv(values)
	}
	size := 0
	for name := range values {
		if abstractFactLiveOnEdge(name, liveness, at, next) {
			size++
		}
	}
	out := make(flowvalue.Env, size)
	for name, value := range values {
		if abstractFactLiveOnEdge(name, liveness, at, next) {
			out[name] = value
		}
	}
	return out
}

func abstractFactLiveOnEdge(name string, liveness *AbstractLiveness, at, next int) bool {
	i, known := liveness.factIndex(name)
	return !known || (liveness.live[at][i/64]|liveness.live[next][i/64])&(uint64(1)<<(i%64)) != 0
}
