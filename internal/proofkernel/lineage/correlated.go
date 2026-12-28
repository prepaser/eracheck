package lineage

import (
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type scalarTest struct {
	name, op          string
	bound             int
	readOffset, delta int
}

type scalarPaths struct {
	cfg      CFGCertificate
	owner    string
	shapes   *proofsource.VariableShapeIndex
	arena    *syntax.Arena
	branched bool
	paths    []scalarPath
}

type scalarPath struct {
	next        int
	values      map[string]scalarRange
	definitions []scalarDefinition
}

// Keep both ranges at the assignment, including when either name is later
// overwritten. Each split narrows all snapshots of the same origin.
type scalarDefinition struct {
	expression    syntax.Ref
	input, output scalarRange
}

// Copies share an origin. Their intervals have equal widths and may run
// in opposite directions after negation.
type scalarRange struct {
	lo, hi   int
	origin   int
	reversed bool
}

// CorrelatedScalars emits agreed constants and, for indexed statements,
// aligned alternatives in the same path order for every referenced name.
func CorrelatedScalars(cfg CFGCertificate, uncertain func(int) bool, emit func(int, string, int), ranges func(int, string, []Value)) (excluded []int) {
	if cfg.Authority == nil || !runtimeCFGSourceMatches(cfg) {
		return
	}
	owner, ok := callSiteFunctionOwner(cfg.FunctionIdentity, cfg.NamePolicy)
	if !ok {
		return
	}
	shapes, ok := cfg.Authority.VariableShapes()
	if !ok {
		return
	}
	graph := runtimeFactGraph(cfg)
	if graph.compiled == nil {
		return
	}
	offsets, targets, _ := graph.compiled.CSR()
	p := scalarPaths{cfg: cfg, owner: owner, shapes: shapes, arena: syntax.NewArena()}
	// Never carry a value past a possible entry from outside the replayed region.
	frontier := 0
	for i, n := range graph.nodes {
		if !graph.reachable[i] {
			continue
		}
		for _, parent := range graph.predecessors(i) {
			if int(parent) >= i {
				p.reset()
				break
			}
		}
		if !p.branched && len(p.paths) == 0 && i >= frontier {
			p.paths = append(p.paths, scalarPath{next: i, values: make(map[string]scalarRange)})
		}
		edges := targets[offsets[i]:offsets[i+1]]
		for _, to := range edges {
			frontier = max(frontier, int(to))
		}
		first := slices.IndexFunc(p.paths, func(path scalarPath) bool { return path.next == i })
		if first < 0 {
			if p.branched {
				excluded = append(excluded, i)
			}
			continue
		}
		if uncertain(i) {
			if len(edges) == 1 && int(edges[0]) > i {
				p.advance(i, int(edges[0]), false)
			} else {
				p.reset()
			}
			continue
		}
		if p.branched {
			p.reads(i, n.Source, first, emit, ranges)
		}
		if !p.step(i, n.Source, edges) {
			p.reset()
		}
	}
	return excluded
}

func (p *scalarPaths) reset() {
	clear(p.paths)
	p.paths = p.paths[:0]
	p.branched = false
}

func (p *scalarPaths) reads(at int, source string, first int, emit func(int, string, int), ranges func(int, string, []Value)) {
	cursor := syntax.NewTokenCursor(source, p.cfg.SyntaxPolicy)
	indexed := strings.Contains(source, ":")
	afterColon := false
	for token, ok := cursor.Pop(); ok; token, ok = cursor.Pop() {
		index := afterColon
		afterColon = token == ":"
		name, _ := p.cfg.NamePolicy.Normalize(NameVariables, token)
		if name == "" {
			continue
		}
		v, known := p.paths[first].values[name]
		agreed := known && v.lo == v.hi
		if !indexed && !agreed {
			continue
		}
		for _, path := range p.paths[first+1:] {
			if path.next != at {
				continue
			}
			r, ok := path.values[name]
			known = known || ok
			agreed = agreed && ok && r.lo == v.lo && r.hi == v.hi
			if !agreed && known {
				break
			}
		}
		if !known || !agreed && !indexed {
			continue
		}
		key := name
		next, _ := cursor.Peek()
		if next == ":" && !index {
			key = runtimeFactArrayPrefix + name + ":0"
		} else if next == "=" && !index {
			continue
		}
		if agreed {
			emit(at, key, v.lo)
			continue
		}
		alternatives := make([]Value, 0, len(p.paths)-first)
		for _, path := range p.paths[first:] {
			if path.next == at {
				var value Value
				if r, ok := path.values[name]; ok {
					value = Interval(r.lo, r.hi)
				}
				alternatives = append(alternatives, value)
			}
		}
		ranges(at, key, alternatives)
	}
}

func (p *scalarPaths) numeric(name string) bool {
	if name == "ARG" || name == "RESULT" || name == "LOCAL" {
		return p.shapes.NoVisibleDeclarationAt(p.owner, name, p.cfg.FunctionIdentity)
	}
	shape, ok := p.shapes.LookupAt(p.owner, name, p.cfg.FunctionIdentity)
	return ok && shape.IsNumericRankOne() && !shape.IsConstant()
}

func (p *scalarPaths) step(at int, source string, edges []uint32) bool {
	cmd, operand := sourceCommandWithPolicy(source, p.cfg.SyntaxPolicy)
	p.arena.Reset()
	switch cmd {
	case "IF", "ELSEIF", "SIF":
		yes, no, ok := p.branch(at, cmd, edges)
		if !ok {
			return false
		}
		p.branched = true
		ref, parsed := syntax.ParseExecution(p.arena, operand, p.cfg.NamePolicy, p.cfg.SyntaxPolicy)
		if parsed {
			if test, valid := p.condition(ref); valid {
				return p.transfer(at, test, yes, no)
			}
		}
		return preservesOrdinaryStorage(p.cfg, cmd, operand) && p.fork(at, yes, no, ref)
	}
	if len(edges) == 0 && topologyStops(cmd) {
		p.paths = slices.DeleteFunc(p.paths, func(path scalarPath) bool { return path.next == at })
		return true
	}
	if len(edges) != 1 || int(edges[0]) <= at {
		return false
	}
	next := int(edges[0])
	if runtimeStatementCommand(cmd) {
		p.advance(at, next, preservesOrdinaryStorage(p.cfg, cmd, operand))
	} else if !p.assign(at, source, next) {
		p.advance(at, next, false)
	}
	return true
}

func (p *scalarPaths) advance(at, next int, preserve bool) {
	for i := range p.paths {
		path := &p.paths[i]
		if path.next != at {
			continue
		}
		if !preserve && len(path.values) != 0 {
			path.values = make(map[string]scalarRange)
			path.definitions = nil
		}
		path.next = next
	}
}

const maxScalarPaths = 32

func (path scalarPath) evaluate(ref syntax.Ref) syntax.ConstantResult {
	return syntax.EvaluateResolved(ref, func(read syntax.Ref) (Value, bool) {
		v, ok := path.values[scalarName(read)]
		return Interval(v.lo, v.hi), ok
	})
}

func (p *scalarPaths) fork(at, yes, no int, ref syntax.Ref) bool {
	for i, path := range p.paths {
		if path.next != at {
			continue
		}
		v := path.evaluate(ref).Value
		if v.Constant() && v.Min == 0 {
			p.paths[i].next = no
			continue
		}
		p.paths[i].next = yes
		if v.Known() && (v.Min > 0 || v.Max < 0) {
			continue
		}
		if len(p.paths) == maxScalarPaths {
			return false
		}
		p.paths = append(p.paths, path.clone(no))
	}
	return true
}

func (path scalarPath) clone(next int) scalarPath {
	return scalarPath{next: next, values: maps.Clone(path.values), definitions: slices.Clone(path.definitions)}
}

func (path scalarPath) bounds(name string, at int) scalarRange {
	if v, ok := path.values[name]; ok {
		return v
	}
	v := scalarRange{math.MinInt, math.MaxInt, ^at, false}
	path.values[name] = v
	return v
}

// Split only when the interval straddles the cut. Abandon the whole proof
// on budget exhaustion so no feasible outcome is ever discarded.
func (p *scalarPaths) split(at int, name string, cut int) bool {
	for _, path := range p.paths {
		if path.next != at {
			continue
		}
		v := path.bounds(name, at)
		if cut <= v.lo || cut > v.hi {
			continue
		}
		if len(p.paths) >= maxScalarPaths {
			return false
		}
		upper := path.clone(at)
		path.narrow(v, v.lo, cut-1)
		upper.narrow(v, cut, v.hi)
		p.paths = append(p.paths, upper)
	}
	return true
}

func (path scalarPath) narrow(old scalarRange, lo, hi int) {
	adjust := func(r *scalarRange) {
		if r.origin == old.origin {
			if r.reversed == old.reversed {
				r.lo += lo - old.lo
				r.hi += hi - old.hi
			} else {
				r.lo += old.hi - hi
				r.hi += old.lo - lo
			}
		}
	}
	for name, r := range path.values {
		if r.origin == old.origin {
			adjust(&r)
			path.values[name] = r
		}
	}
	for i := range path.definitions {
		adjust(&path.definitions[i].input)
		adjust(&path.definitions[i].output)
	}
}

// Only invert operations with a unique input for this result. In particular,
// an even multiplier can wrap a nonzero input to zero.
func (d scalarDefinition) fixedInput() (int, bool) {
	ref := d.expression
	if ref.Kind() != syntax.Binary || d.output.lo != d.output.hi || d.input.lo == d.input.hi {
		return 0, false
	}
	x, k := ref.Child(ref.Node().Left), ref.Child(ref.Node().Right)
	if scalarName(x) == "" {
		x, k = k, x
	}
	if scalarName(x) == "" {
		return 0, false
	}
	n, ok := mutation.ExactInteger(k)
	if !ok {
		return 0, false
	}
	switch ref.Symbol() {
	case "*":
		return 0, d.output.lo == 0 && n&1 != 0
	case "^":
		return n ^ d.output.lo, true
	case "==":
		return n, d.output.lo == 1
	case "!=":
		return n, d.output.lo == 0
	}
	return 0, false
}

func (path scalarPath) feasible() bool {
	// Propagate exact tests back to their defining inputs first.
	for _, d := range slices.Backward(path.definitions) {
		if n, ok := d.fixedInput(); ok {
			if n < d.input.lo || n > d.input.hi {
				return false
			}
			path.narrow(d.input, n, n)
		}
	}
	for _, d := range path.definitions {
		result := syntax.EvaluateResolved(d.expression, func(syntax.Ref) (Value, bool) { return Interval(d.input.lo, d.input.hi), true })
		v := result.Value
		if !v.Known() {
			continue
		}
		lo, hi := max(v.Min, d.output.lo), min(v.Max, d.output.hi)
		if lo > hi {
			return false
		}
		if lo != d.output.lo || hi != d.output.hi {
			path.narrow(d.output, lo, hi)
		}
	}
	return true
}

func (p *scalarPaths) splitWrap(at int, name string, delta int) bool {
	return strconv.IntSize == 64 && p.split(at, name, math.MinInt-delta)
}

func (p *scalarPaths) transfer(at int, test scalarTest, yes, no int) bool {
	// Split at signed overflow before translating either interval endpoint.
	if test.delta != 0 && !p.splitWrap(at, test.name, test.delta) {
		return false
	}
	if test.readOffset != 0 && test.readOffset != test.delta && !p.splitWrap(at, test.name, test.readOffset) {
		return false
	}
	cut := test.bound - test.readOffset
	switch test.op {
	case "<", ">=", "==", "!=":
		if !p.split(at, test.name, cut) {
			return false
		}
	}
	switch test.op {
	case ">", "<=", "==", "!=":
		if !p.split(at, test.name, cut+1) {
			return false
		}
	}
	p.paths = slices.DeleteFunc(p.paths, func(path scalarPath) bool { return path.next == at && !path.feasible() })
	for i := range p.paths {
		path := &p.paths[i]
		if path.next != at {
			continue
		}
		v := path.bounds(test.name, at)
		path.next = yes
		if test.op != "" {
			read := Interval(v.lo+test.readOffset, v.hi+test.readOffset)
			outcome := binary(test.op, read, Constant(test.bound))
			if !outcome.Constant() {
				return false
			}
			if outcome.Min == 0 {
				path.next = no
			}
		}
		path.values[test.name] = scalarRange{v.lo + test.delta, v.hi + test.delta, v.origin, v.reversed}
	}
	return true
}

func (p *scalarPaths) branch(at int, command string, edges []uint32) (int, int, bool) {
	if len(edges) < 2 || at+1 >= len(p.cfg.Nodes) {
		return 0, 0, false
	}
	next, _ := sourceCommandWithPolicy(p.cfg.Nodes[at+1].Source, p.cfg.SyntaxPolicy)
	// An empty true arm jumps past ENDIF. The ELSE marker and its body
	// can both be successors, but they represent the same false path.
	empty := command != "SIF" && (next == "ELSE" || next == "ELSEIF" || next == "ENDIF")
	near, far := at+1, -1
	if empty && next == "ELSE" {
		near++
	}
	found := false
	for _, edge := range edges {
		to := int(edge)
		switch {
		case to == near:
			found = true
		case to > near && far < 0:
			far = to
		case to != at+1:
			return 0, 0, false
		}
	}
	if empty {
		return far, near, found && far >= 0
	}
	return near, far, found && far >= 0
}

func (p *scalarPaths) condition(ref syntax.Ref) (scalarTest, bool) {
	flip := ref.Kind() == syntax.Unary && ref.Symbol() == "!"
	if flip {
		ref = ref.Child(ref.Node().Left)
	}
	test := scalarTest{op: "!="}
	if ref.Kind() == syntax.Binary && invertRuntimeFactComparison(ref.Symbol()) != ref.Symbol() {
		test.op = ref.Symbol()
		lhs, rhs := ref.Child(ref.Node().Left), ref.Child(ref.Node().Right)
		var ok bool
		if test.bound, ok = mutation.ExactInteger(rhs); !ok {
			test.bound, ok = mutation.ExactInteger(lhs)
			if !ok {
				return scalarTest{}, false
			}
			test.op = reverseRuntimeFactComparison(test.op)
			lhs = rhs
		}
		ref = lhs
	}
	if flip {
		test.op = invertRuntimeFactComparison(test.op)
	}
	if ref.Kind() == syntax.Unary {
		switch ref.Symbol() {
		case "++", "++post":
			test.delta = 1
		case "--", "--post":
			test.delta = -1
		}
	}
	if test.delta != 0 {
		if ref.Symbol() == "++" || ref.Symbol() == "--" {
			test.readOffset = test.delta
		}
		test.name = scalarName(ref.Child(ref.Node().Left))
	} else {
		var reversed bool
		test.name, test.readOffset, reversed = scalarTranslation(ref)
		if reversed {
			test.bound = ^test.bound
			test.op = reverseRuntimeFactComparison(test.op)
		}
	}
	return test, test.name != "" && p.numeric(test.name)
}

// A reflected translation represents ^(x + offset). Complement reverses
// signed comparisons without requiring an extra split at the minimum integer.
func scalarTranslation(ref syntax.Ref) (string, int, bool) {
	offset, reversed := 0, false
	for {
		op := ref.Symbol()
		if ref.Kind() == syntax.Unary {
			switch op {
			case "+":
			case "-":
				offset, reversed = ^offset, !reversed
			case "~":
				offset, reversed = -offset, !reversed
			default:
				return "", 0, false
			}
			ref = ref.Child(ref.Node().Left)
			continue
		}
		if ref.Kind() != syntax.Binary {
			return scalarName(ref), offset, reversed
		}
		left, right := ref.Child(ref.Node().Left), ref.Child(ref.Node().Right)
		n, ok := mutation.ExactInteger(right)
		if !ok {
			n, ok = mutation.ExactInteger(left)
			if !ok {
				return "", 0, false
			}
			left = right
			switch op {
			case "-":
				offset, reversed = ^(offset + n), !reversed
				ref = left
				continue
			case "+", "*", "&", "|", "^":
			default:
				return "", 0, false
			}
		}
		switch {
		case op == "+":
			offset += n
		case op == "-":
			offset -= n
		case op == "*" && n == -1:
			offset, reversed = ^offset, !reversed
		case (op == "*" || op == "/") && n == 1,
			(op == "<<" || op == ">>") && n&63 == 0,
			(op == "|" || op == "^") && n == 0, op == "&" && n == -1:
		default:
			return "", 0, false
		}
		ref = left
	}
}

func (p *scalarPaths) assign(at int, source string, next int) bool {
	lhs, rhs, op, ok := syntax.StatementAssignmentParts(source, p.cfg.SyntaxPolicy)
	if !ok {
		return false
	}
	target, ok := syntax.ParseExecution(p.arena, lhs, p.cfg.NamePolicy, p.cfg.SyntaxPolicy)
	if !ok {
		return false
	}
	name := scalarName(target)
	if name == "" || !p.numeric(name) {
		return false
	}
	switch op {
	case "++":
		return p.transfer(at, scalarTest{name: name, delta: 1}, next, next)
	case "--":
		return p.transfer(at, scalarTest{name: name, delta: -1}, next, next)
	}
	plan := contracts.AssignmentFor(op)
	if !plan.Accepts(false, false) {
		return false
	}
	ref, ok := syntax.ParseExecution(p.arena, rhs, p.cfg.NamePolicy, p.cfg.SyntaxPolicy)
	if !ok {
		return false
	}
	var input string
	pure := pureScalar(ref, &input)
	if !pure && !application.ReadOnlyExpression(rhs, p.cfg.NamePolicy, p.cfg.SyntaxPolicy) {
		return false
	}
	if plan.Binary == "+" || plan.Binary == "-" {
		if delta, known := mutation.ExactInteger(ref); known {
			if plan.Binary == "-" {
				delta = -delta
			}
			return p.transfer(at, scalarTest{name: name, delta: delta}, next, next)
		}
	}
	var copyName string
	var offset int
	var reversed bool
	if plan.Binary != "" || !pure || input == "" || !p.numeric(input) {
		input = ""
	} else {
		copyName, offset, reversed = scalarTranslation(ref)
		if copyName != "" && offset != 0 && !p.splitWrap(at, copyName, offset) {
			return false
		}
	}
	retained := false
	for i := range p.paths {
		path := &p.paths[i]
		if path.next != at {
			continue
		}
		path.next = next
		if copyName != "" {
			v := path.bounds(copyName, at)
			v.lo += offset
			v.hi += offset
			if reversed {
				v.lo, v.hi, v.reversed = ^v.hi, ^v.lo, !v.reversed
			}
			path.values[name] = v
			continue
		}
		var captured scalarRange
		track := input != "" && len(path.definitions) < maxScalarPaths
		if track {
			captured = path.bounds(input, at)
		}
		result := path.evaluate(ref)
		if plan.Binary != "" {
			left := path.bounds(name, at)
			result = syntax.BinaryResult(plan.Binary, syntax.KnownConstant(Interval(left.lo, left.hi)), result)
		}
		v := result.Value
		if !v.Known() && !track {
			delete(path.values, name)
			continue
		}
		if !v.Known() {
			v = Interval(math.MinInt, math.MaxInt)
		}
		output := scalarRange{v.Min, v.Max, at, false}
		path.values[name] = output
		if track && !v.Constant() && captured.lo != captured.hi {
			path.definitions = append(path.definitions, scalarDefinition{ref, captured, output})
			retained = true
		}
	}
	if retained {
		p.arena = syntax.NewArena()
	}
	return true
}

func scalarName(ref syntax.Ref) string {
	if ref.Kind() == syntax.Identifier || ref.Kind() == syntax.Array && ref.Node().Count == 1 && ref.Arg(0).Kind() == syntax.Integer && ref.Arg(0).Value() == 0 {
		return ref.Symbol()
	}
	return ""
}

func pureScalar(ref syntax.Ref, input *string) bool {
	switch ref.Kind() {
	case syntax.Integer:
		return true
	case syntax.Identifier, syntax.Array:
		name := scalarName(ref)
		if name == "" || *input != "" && *input != name {
			return false
		}
		*input = name
		return true
	case syntax.Unary:
		return (ref.Symbol() == "!" || ref.Symbol() == "-" || ref.Symbol() == "+" || ref.Symbol() == "~") && pureScalar(ref.Child(ref.Node().Left), input)
	case syntax.Conditional:
		return pureScalar(ref.Child(ref.Node().Left), input) && pureScalar(ref.Child(ref.Node().Right), input) && pureScalar(ref.Child(ref.Node().Third), input)
	case syntax.Binary:
		return pureScalar(ref.Child(ref.Node().Left), input) && pureScalar(ref.Child(ref.Node().Right), input)
	}
	return false
}
