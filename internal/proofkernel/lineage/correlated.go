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
	next   int
	values map[string]scalarRange
}

// Copies share an origin. Each range is a translation of the same input
// interval, even after incrementing one of the copies.
type scalarRange struct {
	lo, hi int
	origin int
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
	if name == "ARG" || name == "RESULT" {
		return p.shapes.NoVisibleDeclarationAt(p.owner, name, p.cfg.FunctionIdentity)
	}
	shape, ok := p.shapes.LookupAt(p.owner, name, p.cfg.FunctionIdentity)
	return ok && shape.IsNumericScalar() && !shape.IsConstant()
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
		if test, valid := p.condition(operand); valid {
			return p.transfer(at, test, yes, no)
		}
		return preservesOrdinaryStorage(p.cfg, cmd, operand) && p.fork(at, yes, no)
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
		}
		path.next = next
	}
}

const maxScalarPaths = 32

func (p *scalarPaths) fork(at, yes, no int) bool {
	for i, path := range p.paths {
		if path.next != at {
			continue
		}
		if len(p.paths) == maxScalarPaths {
			return false
		}
		p.paths[i].next = yes
		p.paths = append(p.paths, scalarPath{no, maps.Clone(path.values)})
	}
	return true
}

func (path scalarPath) bounds(name string, at int) scalarRange {
	if v, ok := path.values[name]; ok {
		return v
	}
	v := scalarRange{math.MinInt, math.MaxInt, at}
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
		upper := make(map[string]scalarRange, len(path.values))
		for key, r := range path.values {
			if r.origin == v.origin {
				boundary := r.lo + (cut - v.lo)
				path.values[key] = scalarRange{r.lo, boundary - 1, r.origin}
				r.lo = boundary
			}
			upper[key] = r
		}
		p.paths = append(p.paths, scalarPath{at, upper})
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
		path.values[test.name] = scalarRange{v.lo + test.delta, v.hi + test.delta, v.origin}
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

func (p *scalarPaths) condition(operand string) (scalarTest, bool) {
	ref, ok := syntax.ParseExecution(p.arena, operand, p.cfg.NamePolicy, p.cfg.SyntaxPolicy)
	if !ok {
		return scalarTest{}, false
	}
	flip := ref.Kind() == syntax.Unary && ref.Symbol() == "!"
	if flip {
		ref = ref.Child(ref.Node().Left)
	}
	test := scalarTest{op: "!="}
	if ref.Kind() == syntax.Binary && invertRuntimeFactComparison(ref.Symbol()) != ref.Symbol() {
		test.op = ref.Symbol()
		lhs, rhs := ref.Child(ref.Node().Left), ref.Child(ref.Node().Right)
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
	if ref.Kind() == syntax.Unary && ref.Symbol() != "+" {
		switch ref.Symbol() {
		case "++", "++post":
			test.delta = 1
		case "--", "--post":
			test.delta = -1
		default:
			return scalarTest{}, false
		}
		if ref.Symbol() == "++" || ref.Symbol() == "--" {
			test.readOffset = test.delta
		}
		test.name = scalarName(ref.Child(ref.Node().Left))
	} else {
		test.name, test.readOffset = scalarTranslation(ref)
	}
	return test, test.name != "" && p.numeric(test.name)
}

// Split at signed wrap before translating an origin interval.
func scalarTranslation(ref syntax.Ref) (string, int) {
	offset := 0
	for {
		if ref.Kind() == syntax.Unary && ref.Symbol() == "+" {
			ref = ref.Child(ref.Node().Left)
			continue
		}
		if ref.Kind() != syntax.Binary {
			return scalarName(ref), offset
		}
		op := ref.Symbol()
		left, right := ref.Child(ref.Node().Left), ref.Child(ref.Node().Right)
		n, ok := mutation.ExactInteger(right)
		if !ok {
			switch op {
			case "+", "*", "&", "|", "^":
				n, ok = mutation.ExactInteger(left)
				left = right
			}
			if !ok {
				return "", 0
			}
		}
		switch {
		case op == "+":
			offset += n
		case op == "-":
			offset -= n
		case (op == "*" || op == "/") && n == 1,
			(op == "<<" || op == ">>") && n&63 == 0,
			(op == "|" || op == "^") && n == 0, op == "&" && n == -1:
		default:
			return "", 0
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
	if !ok || !pureScalar(ref) && !application.ReadOnlyExpression(rhs, p.cfg.NamePolicy, p.cfg.SyntaxPolicy) {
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
	if plan.Binary == "" {
		copyName, offset = scalarTranslation(ref)
		if copyName != "" && !p.numeric(copyName) {
			copyName = ""
		}
		if copyName != "" && offset != 0 && !p.splitWrap(at, copyName, offset) {
			return false
		}
	}
	for i := range p.paths {
		path := &p.paths[i]
		if path.next != at {
			continue
		}
		path.next = next
		if copyName != "" {
			v := path.bounds(copyName, at)
			path.values[name] = scalarRange{v.lo + offset, v.hi + offset, v.origin}
			continue
		}
		result := syntax.EvaluateResolved(ref, func(read syntax.Ref) (Value, bool) {
			v, known := path.values[scalarName(read)]
			return Interval(v.lo, v.hi), known
		})
		if plan.Binary != "" {
			left := path.bounds(name, at)
			result = syntax.BinaryResult(plan.Binary, syntax.KnownConstant(Interval(left.lo, left.hi)), result)
		}
		if v := result.Value; v.Known() {
			path.values[name] = scalarRange{v.Min, v.Max, at}
		} else {
			delete(path.values, name)
		}
	}
	return true
}

func scalarName(ref syntax.Ref) string {
	if ref.Kind() == syntax.Identifier || ref.Kind() == syntax.Array && ref.Node().Count == 1 && ref.Arg(0).Kind() == syntax.Integer && ref.Arg(0).Value() == 0 {
		return ref.Symbol()
	}
	return ""
}

func pureScalar(ref syntax.Ref) bool {
	switch ref.Kind() {
	case syntax.Integer:
		return true
	case syntax.Identifier, syntax.Array:
		return scalarName(ref) != ""
	case syntax.Unary:
		return (ref.Symbol() == "!" || ref.Symbol() == "-" || ref.Symbol() == "+" || ref.Symbol() == "~") && pureScalar(ref.Child(ref.Node().Left))
	case syntax.Binary:
		return pureScalar(ref.Child(ref.Node().Left)) && pureScalar(ref.Child(ref.Node().Right))
	}
	return false
}
