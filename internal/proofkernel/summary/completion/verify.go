// Package completion verifies normal termination and argument-bound completion plans.
package completion

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type Call struct {
	Target         string
	Optional, Tail bool
}
type Assignment struct {
	Valid         bool
	Target, Value syntax.Ref
	Operator      string
}
type Operation struct {
	Command, Source, Target string
	Inactive, UnknownCall   bool
	Assignment              Assignment
	Operands                []syntax.Ref
	Calls                   []Call
}
type Function struct {
	Name                     string
	Policy                   policy.NamePolicy
	Valid, Complete, Defined bool
	Parameters               []string
	Kinds                    []value.ValueKind
	Refs                     []bool
	Constants                map[string]int
	Operations               []Operation
	Exit                     int
	Graph                    Graph
	LocalScalar              func(string) bool
	WritableGlobalScalar     func(string) bool
	ReadableGlobalScalar     func(string) bool
	RandomSelector           func() bool
}

// View methods and returned data must be stable for a verification session. Parse may cache results; its references must remain valid until the session ends.
type View interface {
	Key(string) string
	Function(string) (Function, bool)
	Parse(string) (syntax.Ref, bool)
	CallPreserves(string) bool
}

// Verifier memoizes results for a single immutable view of the program.
type Verifier struct {
	view View
	memo map[string]bool
}

func NewVerifier(view View, memo map[string]bool) *Verifier {
	if memo == nil {
		memo = make(map[string]bool)
	}
	return &Verifier{view: view, memo: memo}
}
func (v *Verifier) Verify(name string, visiting map[string]bool) (complete bool) {
	name = v.view.Key(name)
	if visiting[name] {
		return false
	}
	if result, ok := v.memo[name]; ok {
		return result
	}
	defer func() { v.memo[name] = complete }()
	f, ok := v.view.Function(name)
	if !ok {
		return false
	}
	if f.Complete {
		return true
	}
	if !f.Valid || f.Graph == nil {
		return false
	}
	visiting[name] = true
	defer delete(visiting, name)
	for _, op := range f.Operations {
		for _, call := range op.Calls {
			if call.Optional || call.Tail || !v.Verify(call.Target, visiting) {
				return false
			}
		}
	}
	loops, backedges, ok := v.loops(f, false)
	if !ok {
		return false
	}
	reachable := Reachable(f.Graph, loops)
	if len(reachable) == 0 || !Acyclic(f.Graph, reachable, backedges) {
		return false
	}
	for at, live := range reachable {
		if !live {
			continue
		}
		if f.Graph.IsNonReturning(at) {
			return false
		}
		if at == f.Exit {
			continue
		}
		if at >= len(f.Operations) {
			return false
		}
		op := f.Operations[at]
		if !v.operation(f, op) {
			return false
		}
		loop, inside := Enclosing(at, loops)
		command := key(op.Command)
		if (command == "BREAK" || command == "CONTINUE") && !inside {
			return false
		}
		if inside && (writesIdentifier(f, op, loop.Counter) || !v.callsPreserve(op)) {
			return false
		}
		if len(f.Graph.Successors(at)) == 0 && command != "RETURN" && command != "RETURNFORM" && command != "RETURNF" {
			return false
		}
	}
	return true
}
func key(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }
func (v *Verifier) operation(f Function, op Operation) bool {
	if op.Inactive {
		return true
	}
	if op.UnknownCall {
		return false
	}
	if op.Assignment.Valid {
		a := op.Assignment
		if !writable(f, a.Target) || !v.expression(f, a.Target, nil) && !writableGlobal(f, a.Target) || !v.expression(f, a.Value, nil) {
			return false
		}
		if a.Operator == "=" || a.Operator == "<<=" || a.Operator == ">>=" {
			return true
		}
		if len(a.Operator) != 2 || a.Operator[1] != '=' || !strings.ContainsRune("+-*/%&|^", rune(a.Operator[0])) {
			return false
		}
		return a.Operator[0] != '/' && a.Operator[0] != '%' || divisionSafe(a.Target, a.Value, f.Policy)
	}
	cmd := key(op.Command)
	if cmd == "FOR" {
		return true
	}
	if command(cmd) {
		if cmd == "RETURNF" && len(op.Operands) != 1 {
			return false
		}
		for _, expr := range op.Operands {
			if !v.expression(f, expr, nil) {
				return false
			}
		}
		return true
	}
	if directCall(cmd) {
		name := v.view.Key(f.Name)
		found := false
		for _, call := range op.Calls {
			if call.Target == v.view.Key(op.Target) {
				found = true
			}
			if call.Target == name || call.Optional || call.Tail || !v.Verify(call.Target, map[string]bool{name: true}) {
				return false
			}
		}
		if !found {
			return false
		}
		operands := op.Operands
		if len(operands) > 0 {
			operands = operands[1:]
		}
		callee, ok := v.view.Function(v.view.Key(op.Target))
		if !ok || len(operands) != len(callee.Parameters) {
			return false
		}
		for _, expr := range operands {
			if !v.expression(f, expr, nil) {
				return false
			}
		}
		return true
	}
	return false
}
func writable(f Function, r syntax.Ref) bool {
	if !r.Valid() || r.Kind() != syntax.Identifier {
		return false
	}
	name, ok := f.Policy.Normalize(policy.NameVariables, r.Symbol())
	if !ok {
		return false
	}
	if i := formal(f, name); i >= 0 {
		return i < len(f.Refs) && i < len(f.Kinds) && !f.Refs[i] && f.Kinds[i] == value.IntegerValue
	}
	return f.LocalScalar(name) || writableGlobal(f, r)
}
func writableGlobal(f Function, r syntax.Ref) bool {
	if !r.Valid() || r.Kind() != syntax.Identifier || f.WritableGlobalScalar == nil {
		return false
	}
	name, ok := f.Policy.Normalize(policy.NameVariables, r.Symbol())
	return ok && f.WritableGlobalScalar(name)
}
func formal(f Function, name string) int {
	for i, target := range f.Parameters {
		if target == name || target == name+":0" {
			return i
		}
	}
	return -1
}
func (v *Verifier) expression(f Function, r syntax.Ref, bindings map[string]int) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, ok := f.Policy.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		if _, ok = bindings[name]; ok {
			return true
		}
		if i := formal(f, name); i >= 0 {
			return i < len(f.Refs) && i < len(f.Kinds) && !f.Refs[i] && f.Kinds[i] == value.IntegerValue
		}
		_, ok = f.Constants[name]
		return ok || f.LocalScalar != nil && f.LocalScalar(name) || f.ReadableGlobalScalar != nil && f.ReadableGlobalScalar(name)
	case syntax.Array:
		name, ok := f.Policy.Normalize(policy.NameVariables, r.Symbol())
		if !ok || name != "RAND" || f.RandomSelector == nil || !f.RandomSelector() || n.Count != 1 || !v.expression(f, r.Arg(0), bindings) {
			return false
		}
		limit, state := syntax.EvaluateConstant(r.Arg(0), f.Constants, f.Policy)
		return state == syntax.ConstantKnown && limit.Kind == value.IntegerValue && limit.Constant() && limit.Min > 0
	case syntax.Unary:
		return strings.Contains(" + - ! ~ ", " "+r.Symbol()+" ") && v.expression(f, r.Child(n.Left), bindings)
	case syntax.Binary:
		if !binaryOperator(r.Symbol()) {
			return false
		}
		left, right := r.Child(n.Left), r.Child(n.Right)
		if r.Symbol() == "/" || r.Symbol() == "%" {
			return v.expression(f, right, bindings) && divisionSafe(left, right, f.Policy) && v.expression(f, left, bindings)
		}
		return v.expression(f, left, bindings) && v.expression(f, right, bindings)
	case syntax.Conditional:
		return v.expression(f, r.Child(n.Left), bindings) && v.expression(f, r.Child(n.Right), bindings) && v.expression(f, r.Child(n.Third), bindings)
	case syntax.Call:
		name := v.view.Key(r.Symbol())
		callee, ok := v.view.Function(name)
		if !ok || !callee.Defined || int(n.Count) != len(callee.Parameters) || !v.Verify(name, map[string]bool{v.view.Key(f.Name): true}) {
			return false
		}
		for i := range int(n.Count) {
			if !v.expression(f, r.Arg(i), bindings) {
				return false
			}
		}
		return true
	}
	return false
}
func divisionSafe(left, right syntax.Ref, names policy.NamePolicy) bool {
	divisor, state := syntax.EvaluateConstant(right, nil, names)
	if state != syntax.ConstantKnown || divisor.Kind != value.IntegerValue || !divisor.Constant() || divisor.Min == 0 {
		return false
	}
	if divisor.Min == -1 {
		dividend, state := syntax.EvaluateConstant(left, nil, names)
		return state == syntax.ConstantKnown && dividend.Kind == value.IntegerValue && dividend.Constant() && dividend.Min != -int(^uint(0)>>1)-1
	}
	return true
}
func binaryOperator(s string) bool {
	switch s {
	case "+", "-", "*", "/", "%", "==", "!=", "<>", "<", "<=", ">", ">=", "&&", "||", "^^", "!&", "!|", "&", "|", "^", "<<", ">>":
		return true
	}
	return false
}
func command(s string) bool {
	if s == "" || strings.HasPrefix(s, "#") {
		return true
	}
	switch s {
	case "IF", "ELSEIF", "ELSE", "ENDIF", "SIF", "RETURN", "RETURNF", "NEXT", "BREAK", "CONTINUE":
		return true
	}
	return false
}
func directCall(s string) bool {
	switch s {
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYJUMP", "TRYCCALL", "TRYCJUMP", "CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	}
	return false
}
func expressionBase(f Function, r syntax.Ref) string {
	if !r.Valid() || r.Kind() != syntax.Identifier && r.Kind() != syntax.Array {
		return ""
	}
	n, ok := f.Policy.Normalize(policy.NameVariables, r.Symbol())
	if !ok {
		return ""
	}
	return n
}
func writesIdentifier(f Function, op Operation, name string) bool {
	if op.Assignment.Valid && expressionBase(f, op.Assignment.Target) == name {
		return true
	}
	if key(op.Command) == "INC" || key(op.Command) == "DEC" {
		for _, r := range op.Operands {
			if expressionBase(f, r) == name {
				return true
			}
		}
	}
	return false
}
func (v *Verifier) callsPreserve(op Operation) bool {
	if directCall(key(op.Command)) {
		for _, c := range op.Calls {
			if !v.view.CallPreserves(c.Target) {
				return false
			}
		}
	}
	if op.Assignment.Valid {
		return v.expressionCallsPreserve(op.Assignment.Target) && v.expressionCallsPreserve(op.Assignment.Value)
	}
	for i, r := range op.Operands {
		if directCall(key(op.Command)) && i == 0 {
			continue
		}
		if !v.expressionCallsPreserve(r) {
			return false
		}
	}
	return true
}
func (v *Verifier) expressionCallsPreserve(r syntax.Ref) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Call:
		if !v.view.CallPreserves(r.Symbol()) {
			return false
		}
		for i := range int(n.Count) {
			if !v.expressionCallsPreserve(r.Arg(i)) {
				return false
			}
		}
	case syntax.Unary:
		return v.expressionCallsPreserve(r.Child(n.Left))
	case syntax.Binary:
		return v.expressionCallsPreserve(r.Child(n.Left)) && v.expressionCallsPreserve(r.Child(n.Right))
	case syntax.Conditional:
		return v.expressionCallsPreserve(r.Child(n.Left)) && v.expressionCallsPreserve(r.Child(n.Right)) && v.expressionCallsPreserve(r.Child(n.Third))
	}
	return true
}
func (v *Verifier) loops(f Function, allowUnbound bool) ([]Loop, map[int]int, bool) {
	var loops []Loop
	var open *Loop
	backedges := make(map[int]int)
	for at, op := range f.Operations {
		switch key(op.Command) {
		case "FOR":
			if open != nil {
				return nil, nil, false
			}
			parts, ok := syntax.ForHeader(op.Source, policy.DefaultSyntaxPolicy())
			if !ok {
				return nil, nil, false
			}
			counter, ok := f.Policy.Normalize(policy.NameVariables, parts[0])
			if !ok || !identifier(parts[0]) || !f.LocalScalar(counter) {
				return nil, nil, false
			}
			var vals [3]int
			known := true
			for i, s := range parts[1:] {
				r, ok := v.view.Parse(strings.TrimSpace(s))
				if !ok || !v.expression(f, r, nil) {
					return nil, nil, false
				}
				val, state := syntax.EvaluateConstant(r, f.Constants, f.Policy)
				if state != syntax.ConstantKnown || val.Kind != value.IntegerValue || !val.Constant() {
					if !allowUnbound {
						return nil, nil, false
					}
					known = false
					continue
				}
				vals[i] = val.Min
			}
			empty, safe := false, true
			if known {
				empty, safe = RangeSafe(vals[0], vals[1], vals[2])
			}
			if !safe {
				return nil, nil, false
			}
			open = &Loop{Head: at, Body: at + 1, Counter: counter, Bounds: [3]string{parts[1], parts[2], parts[3]}, Empty: empty}
		case "NEXT":
			if open == nil || !syntax.IsNext(op.Source, policy.DefaultSyntaxPolicy()) {
				return nil, nil, false
			}
			open.Next, open.After = at, at+1
			if !LoopEdges(f.Graph, *open) {
				return nil, nil, false
			}
			backedges[at] = open.Head
			loops = append(loops, *open)
			open = nil
		}
	}
	if open != nil {
		return nil, nil, false
	}
	return loops, backedges, true
}
func identifier(name string) bool {
	if name == "" || strings.ContainsAny(name, " \t\r\n,=():+-*/%!<>&|?#^~;\"'") {
		return false
	}
	switch key(name) {
	case "CONST", "REF", "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA":
		return false
	}
	first, _ := utf8.DecodeRuneInString(name)
	return first != 0 && first != utf8.RuneError && utf8.ValidString(name) && !unicode.IsDigit(first)
}

func (v *Verifier) BuildBoundPlan(name string, data PlanData) *Plan {
	f, ok := v.view.Function(v.view.Key(name))
	if !ok || !f.Valid || f.Graph == nil {
		return nil
	}
	for _, op := range f.Operations {
		if len(op.Calls) != 0 {
			return nil
		}
	}
	loops, backedges, ok := v.loops(f, true)
	if !ok || len(loops) == 0 {
		return nil
	}
	reachable := Reachable(f.Graph, nil)
	if len(reachable) == 0 || !Acyclic(f.Graph, reachable, backedges) {
		return nil
	}
	if len(data.Targets) != len(data.Kinds) || len(data.Targets) != len(data.Refs) {
		return nil
	}
	for i, k := range data.Kinds {
		if k != value.IntegerValue || data.Refs[i] {
			return nil
		}
	}
	names := map[string]bool{}
	for _, loop := range loops {
		data.Bounds = append(data.Bounds, loop.Bounds)
		for _, source := range loop.Bounds {
			r, ok := v.view.Parse(strings.TrimSpace(source))
			if !ok || !v.expression(f, r, nil) || !inputNames(r, names, f.Policy) {
				return nil
			}
		}
	}
	for at, live := range reachable {
		if !live {
			continue
		}
		if f.Graph.IsNonReturning(at) {
			return nil
		}
		if at == f.Exit {
			continue
		}
		if at >= len(f.Operations) {
			return nil
		}
		op := f.Operations[at]
		if !v.operation(f, op) {
			return nil
		}
		for name := range names {
			if writesIdentifier(f, op, name) {
				return nil
			}
		}
		loop, inside := Enclosing(at, loops)
		cmd := key(op.Command)
		if (cmd == "BREAK" || cmd == "CONTINUE") && !inside {
			return nil
		}
		if inside && (writesIdentifier(f, op, loop.Counter) || !v.callsPreserve(op)) {
			return nil
		}
		if len(f.Graph.Successors(at)) == 0 && cmd != "RETURN" && cmd != "RETURNFORM" && cmd != "RETURNF" {
			return nil
		}
	}
	return newPlan(data)
}
func inputNames(r syntax.Ref, names map[string]bool, p policy.NamePolicy) bool {
	if !r.Valid() {
		return false
	}
	n := r.Node()
	switch n.Kind {
	case syntax.Identifier:
		name, ok := p.Normalize(policy.NameVariables, r.Symbol())
		if !ok {
			return false
		}
		names[name] = true
		return true
	case syntax.Integer:
		return true
	case syntax.Unary:
		return inputNames(r.Child(n.Left), names, p)
	case syntax.Binary:
		return inputNames(r.Child(n.Left), names, p) && inputNames(r.Child(n.Right), names, p)
	case syntax.Conditional:
		return inputNames(r.Child(n.Left), names, p) && inputNames(r.Child(n.Right), names, p) && inputNames(r.Child(n.Third), names, p)
	}
	return false
}
