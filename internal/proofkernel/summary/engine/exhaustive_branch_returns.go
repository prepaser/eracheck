package engine

import (
	"math"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type exhaustiveBlock struct {
	kind    string
	start   int
	heads   []int
	hasElse bool
}
type integerRange struct{ lo, hi int }

// ExhaustiveBranchReturns proves that no reachable path uses an implicit return.
func ExhaustiveBranchReturns(authority *graph.CFGAuthority, name, identity string) bool {
	function, ok := CurrentSourceFunction(authority, name)
	if !ok || function.DefinitionIdentity != identity {
		return false
	}
	return exhaustiveBranchReturns(function, true)
}

func exhaustiveBranchReturns(function SummaryFunction, methods bool) bool {
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return false
		}
	}
	nodes := function.CFG.Nodes
	if len(nodes) == 0 {
		return false
	}
	parsed := make([]graph.Node, len(nodes))
	for i, n := range nodes {
		parsed[i] = graph.AuthenticateNodeWithSyntax(n, function.NamePolicy, function.SyntaxPolicy, function.Profile)
	}
	compiled := Compile(function.CFG)
	if compiled == nil {
		return false
	}
	cuts := map[int]int{}
	var stack []exhaustiveBlock
	for i, n := range parsed {
		switch n.Command {
		case "IF", "SELECTCASE", "WHILE", "REPEAT", "FOR", "DO", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "TRYCCALL", "TRYCJUMP", "TRYCGOTO":
			stack = append(stack, exhaustiveBlock{kind: n.Command, start: i, heads: []int{i}})
		case "ELSEIF", "ELSE":
			if len(stack) == 0 || stack[len(stack)-1].kind != "IF" {
				return false
			}
			b := &stack[len(stack)-1]
			if n.Command == "ELSE" {
				b.hasElse = true
			} else {
				b.heads = append(b.heads, i)
			}
		case "CASE", "CASEELSE":
			if len(stack) == 0 || stack[len(stack)-1].kind != "SELECTCASE" {
				return false
			}
			b := &stack[len(stack)-1]
			if n.Command == "CASEELSE" {
				b.hasElse = true
			} else {
				b.heads = append(b.heads, i)
			}
		case "ENDIF", "ENDSELECT", "WEND", "REND", "NEXT", "LOOP", "ENDCATCH", "ENDFUNC":
			if len(stack) == 0 {
				return false
			}
			b := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n.Command == "ENDSELECT" && b.kind == "SELECTCASE" && !b.hasElse && exhaustiveCases(function, parsed, b, methods, compiled) {
				// A direct edge to the statement after ENDSELECT represents no case match.
				after := compiled.Successors(i)
				if len(after) == 1 {
					target := int(after[0])
					last := b.heads[len(b.heads)-1]
					nonempty := last+1 < i
					for j := 1; j+1 < len(b.heads); j++ {
						nonempty = nonempty && b.heads[j]+1 < b.heads[j+1]
					}
					if nonempty && slices.Contains(compiled.Successors(b.start), uint32(target)) {
						cuts[b.start] = target
					} else if nonempty && !hasJump(parsed) && slices.Contains(compiled.Successors(last), uint32(target)) && slices.Contains(compiled.Successors(last), uint32(last+1)) {
						cuts[last] = target
					}
				}
			}
			if n.Command == "ENDIF" && b.kind == "IF" && !b.hasElse && exhaustiveConditions(function, parsed, b) {
				last := b.heads[len(b.heads)-1]
				// The branch's false edge enters ENDIF. An empty true arm has the same
				// destination and cannot be discarded.
				if last+1 < i && slices.Contains(compiled.Successors(last), uint32(i)) {
					cuts[last] = i
				}
			}
		}
	}
	if len(stack) != 0 {
		return false
	}
	seen := make([]bool, compiled.NodeCount())
	work := []int{0}
	exit := len(nodes)
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(seen) || seen[at] {
			continue
		}
		seen[at] = true
		if at == exit || parsed[at].Command == "RETURN" || parsed[at].Command == "RETURNFORM" {
			return false
		}
		for _, next := range compiled.Successors(at) {
			if cut, ok := cuts[at]; ok && int(next) == cut {
				continue
			}
			work = append(work, int(next))
		}
	}
	return true
}

func exhaustiveCases(f SummaryFunction, nodes []graph.Node, b exhaustiveBlock, methods bool, compiled *graph.CompiledCFG) bool {
	if len(b.heads) < 2 {
		return false
	}
	selector, ok := syntax.Parse(syntax.NewArena(), nodes[b.start].Operand(), f.NamePolicy, f.SyntaxPolicy)
	if !ok {
		return false
	}
	var values []int
	if methods && selector.Kind() == syntax.Call {
		var ok bool
		values, ok = constantMethodReturns(f, selector)
		if !ok {
			return false
		}
	}
	low, high := math.MinInt, math.MaxInt
	if selector.Kind() == syntax.Array && isRandomName(f, selector.Symbol()) && len(selector.Args()) == 1 {
		if !normalCompletionRandomSelector(f) || selector.Arg(0).Kind() != syntax.Integer || selector.Arg(0).Value() <= 0 {
			return false
		}
		low, high = 0, selector.Arg(0).Value()-1
	} else if b.start > 0 && soleAssignmentPredecessor(compiled, b.start) && stableSelector(f, selector) {
		prev := nodes[b.start-1]
		left, right, found := strings.Cut(prev.Source, "=")
		if found && strings.TrimSpace(left) == strings.TrimSpace(nodes[b.start].Operand()) && numericSelector(f, selector) {
			r, valid := syntax.Parse(syntax.NewArena(), strings.TrimSpace(right), f.NamePolicy, f.SyntaxPolicy)
			if valid && r.Kind() == syntax.Array && isRandomName(f, r.Symbol()) && len(r.Args()) == 1 && r.Arg(0).Kind() == syntax.Integer && r.Arg(0).Value() > 0 && normalCompletionRandomSelector(f) {
				low, high = 0, r.Arg(0).Value()-1
			}
		}
	}
	if len(values) == 0 && low == math.MinInt && !numericSelector(f, selector) {
		return false
	}
	ranges := []integerRange{}
	complements := map[string]uint8{}
	var constants map[string]int
	for _, i := range b.heads[1:] {
		for _, clause := range syntax.SplitSourceTopLevel(nodes[i].Operand(), ',') {
			r, key, mask, ok := caseRange(f, strings.TrimSpace(clause), nil)
			if !ok {
				if constants == nil {
					constants = branchConstants(f)
				}
				r, key, mask, ok = caseRange(f, strings.TrimSpace(clause), constants)
			}
			if !ok {
				return false
			}
			if key != "" {
				complements[key] |= mask
			} else {
				ranges = append(ranges, r)
			}
		}
	}
	for _, mask := range complements {
		if mask == 3 {
			return true
		}
	}
	if len(values) != 0 {
		for _, v := range values {
			found := false
			for _, r := range ranges {
				if r.lo <= v && v <= r.hi {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	return covers(ranges, low, high)
}

func numericSelector(f SummaryFunction, r syntax.Ref) bool {
	switch r.Kind() {
	case syntax.Integer:
		return true
	case syntax.Identifier, syntax.Array:
		name, ok := f.NamePolicy.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		ds, complete := summaryFunctionSourceDeclarations(f)
		if !complete {
			return false
		}
		count := 0
		for _, d := range ds {
			v, valid := normalCompletionDeclarationWithPolicy(d.Source, f.NamePolicy, f.Profile, f.SyntaxPolicy)
			if v.name == name {
				if !valid || v.kind != value.IntegerValue {
					return false
				}
				count++
			}
		}
		if count == 1 {
			return true
		}
		if count != 0 {
			return false
		}
		if normalCompletionFormalBase(f, name) {
			return false
		}
		v, ok := contracts.SystemVariable(name)
		if !ok || v.Value != contracts.VariableInteger {
			return false
		}
		cat := f.Context.SourceCatalog()
		return cat != nil && len(cat.SourceDeclarations(source.DeclarationArray, f.Name, name)) == 0 && len(cat.CurrentGlobalDeclarations(map[string]bool{name: true})) == 0
	}
	return false
}

func covers(ranges []integerRange, low, high int) bool {
	slices.SortFunc(ranges, func(a, b integerRange) int {
		if a.lo < b.lo {
			return -1
		}
		if a.lo > b.lo {
			return 1
		}
		return 0
	})
	next := low
	for _, r := range ranges {
		if r.hi < next {
			continue
		}
		if r.lo > next {
			return false
		}
		if r.hi >= high {
			return true
		}
		next = r.hi + 1
	}
	return false
}

func caseRange(f SummaryFunction, clause string, constants map[string]int) (integerRange, string, uint8, bool) {
	full := integerRange{math.MinInt, math.MaxInt}
	if strings.HasPrefix(strings.ToUpper(clause), "IS ") {
		text := strings.TrimSpace(clause[3:])
		op := ""
		for _, s := range []string{"<=", ">=", "==", "!=", "<>", "<", ">", "="} {
			if strings.HasPrefix(text, s) {
				op = s
				text = strings.TrimSpace(text[len(s):])
				break
			}
		}
		if op == "" {
			return full, "", 0, false
		}
		x, ok := syntax.Parse(syntax.NewArena(), text, f.NamePolicy, f.SyntaxPolicy)
		if !ok {
			return full, "", 0, false
		}
		v, state := syntax.EvaluateConstant(x, constants, f.NamePolicy)
		if state == syntax.ConstantKnown && v.Kind == value.IntegerValue && v.Constant() {
			q, ok := comparisonRange(op, v.Min)
			return q, "", 0, ok
		}
		if !pureThreshold(f, x) {
			return full, "", 0, false
		}
		normalized := strings.Join(strings.Fields(text), "")
		switch op {
		case "<":
			return full, normalized + "<", 1, true
		case ">=":
			return full, normalized + "<", 2, true
		case ">":
			return full, normalized + ">", 1, true
		case "<=":
			return full, normalized + ">", 2, true
		}
		return full, "", 0, false
	}
	left, right, isRange := syntax.SplitRange(clause)
	a, ok := syntax.Parse(syntax.NewArena(), strings.TrimSpace(left), f.NamePolicy, f.SyntaxPolicy)
	if !ok {
		return full, "", 0, false
	}
	av, state := syntax.EvaluateConstant(a, constants, f.NamePolicy)
	if state != syntax.ConstantKnown || av.Kind != value.IntegerValue || !av.Constant() {
		return full, "", 0, false
	}
	hi := av.Min
	if isRange {
		z, valid := syntax.Parse(syntax.NewArena(), strings.TrimSpace(right), f.NamePolicy, f.SyntaxPolicy)
		if !valid {
			return full, "", 0, false
		}
		v, state := syntax.EvaluateConstant(z, constants, f.NamePolicy)
		if state != syntax.ConstantKnown || v.Kind != value.IntegerValue || !v.Constant() {
			return full, "", 0, false
		}
		hi = v.Min
	}
	return integerRange{av.Min, hi}, "", 0, true
}

func pureThreshold(f SummaryFunction, r syntax.Ref) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, ok := f.NamePolicy.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		spec, known := contracts.SystemVariable(name)
		return !known || spec.Storage != contracts.VariableEngine
	case syntax.Array:
		name, ok := f.NamePolicy.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		spec, known := contracts.SystemVariable(name)
		if known && spec.Storage == contracts.VariableEngine {
			return false
		}
		for _, arg := range r.Args() {
			if !pureThreshold(f, arg) {
				return false
			}
		}
		return true
	case syntax.Unary:
		switch r.Symbol() {
		case "+", "-", "~", "!":
			return pureThreshold(f, r.Child(n.Left))
		}
		return false
	case syntax.Binary:
		return pureThreshold(f, r.Child(n.Left)) && pureThreshold(f, r.Child(n.Right))
	}
	return false
}

func exhaustiveConditions(f SummaryFunction, nodes []graph.Node, b exhaustiveBlock) bool {
	var variable string
	var ranges []integerRange
	for _, i := range b.heads {
		r, ok := syntax.Parse(syntax.NewArena(), nodes[i].Operand(), f.NamePolicy, f.SyntaxPolicy)
		if !ok || r.Kind() != syntax.Binary {
			return false
		}
		n := r.Node()
		left, right := r.Child(n.Left), r.Child(n.Right)
		if left.Kind() != syntax.Identifier || right.Kind() != syntax.Integer || !numericSelector(f, left) {
			return false
		}
		name, ok := f.NamePolicy.Normalize(policy.NameVariables, left.Symbol())
		if !ok || variable != "" && variable != name {
			return false
		}
		variable = name
		q, ok := comparisonRange(r.Symbol(), right.Value())
		if !ok {
			return false
		}
		ranges = append(ranges, q)
	}
	return covers(ranges, math.MinInt, math.MaxInt)
}

func hasJump(nodes []graph.Node) bool {
	for _, n := range nodes {
		if n.Label || strings.Contains(n.Command, "GOTO") || strings.Contains(n.Command, "JUMP") {
			return true
		}
	}
	return false
}

// constantMethodReturns overapproximates completed returns from a source-bound
// numeric method. Every return expression must be a verified source constant.
func constantMethodReturns(caller SummaryFunction, call syntax.Ref) ([]int, bool) {
	if caller.CFG.Authority == nil {
		return nil, false
	}
	if _, builtin := verifierContractForCall(call.Symbol(), contracts.VerifierMethodKind, caller.Profile, len(call.Args())); builtin {
		return nil, false
	}
	callee, _, ok := CurrentCallee(caller.CFG.Authority, call.Symbol())
	if !ok || callee.ReturnDirective != "#FUNCTION" || callee.StringReturn || !exhaustiveBranchReturns(callee, false) {
		return nil, false
	}
	constants := branchConstants(callee)
	var values []int
	for _, raw := range callee.CFG.Nodes {
		n := graph.AuthenticateNodeWithSyntax(raw, callee.NamePolicy, callee.SyntaxPolicy, callee.Profile)
		if n.Command != "RETURNF" {
			continue
		}
		r, ok := syntax.Parse(syntax.NewArena(), n.Operand(), callee.NamePolicy, callee.SyntaxPolicy)
		if !ok {
			return nil, false
		}
		v, state := syntax.EvaluateConstant(r, constants, callee.NamePolicy)
		if state != syntax.ConstantKnown || v.Kind != value.IntegerValue || !v.Constant() {
			return nil, false
		}
		values = append(values, v.Min)
	}
	return values, len(values) > 0
}

func soleAssignmentPredecessor(compiled *graph.CompiledCFG, at int) bool {
	parents := compiled.Predecessors(at, compiled.Reachable(nil))
	return len(parents) == 1 && int(parents[0]) == at-1
}

func stableSelector(f SummaryFunction, r syntax.Ref) bool {
	if r.Kind() == syntax.Identifier {
		return numericSelector(f, r)
	}
	if r.Kind() != syntax.Array || len(r.Args()) != 1 || r.Arg(0).Kind() != syntax.Integer {
		return false
	}
	name, ok := f.NamePolicy.Normalize(policy.NameVariables, r.Symbol())
	return ok && name == "TFLAG" && r.Arg(0).Value() >= 0 && numericSelector(f, r)
}

func comparisonRange(op string, n int) (integerRange, bool) {
	r := integerRange{math.MinInt, math.MaxInt}
	switch op {
	case "<":
		if n == math.MinInt {
			return integerRange{1, 0}, true
		}
		r.hi = n - 1
	case "<=":
		r.hi = n
	case ">":
		if n == math.MaxInt {
			return integerRange{1, 0}, true
		}
		r.lo = n + 1
	case ">=":
		r.lo = n
	case "=", "==":
		r = integerRange{n, n}
	default:
		return r, false
	}
	return r, true
}

func branchConstants(f SummaryFunction) map[string]int {
	if f.Context == nil || f.Context.SourceCatalog() == nil {
		return map[string]int{}
	}
	cat := f.Context.SourceCatalog()
	f.GlobalDeclarations = slices.Clone(f.GlobalDeclarations)
	for i, d := range f.GlobalDeclarations {
		proof, ok := cat.IssueGlobalDeclaration(d)
		if !ok {
			return map[string]int{}
		}
		f.GlobalDeclarations[i].SourceAuthority = &proof
	}
	return normalCompletionConstants(f)
}

func isRandomName(f SummaryFunction, raw string) bool {
	name, ok := f.NamePolicy.Normalize(policy.NameVariables, raw)
	return ok && name == "RAND"
}
