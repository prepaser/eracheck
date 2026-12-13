package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	"math"
	"sort"

	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type executedRange struct {
	ordinal int
	bounds  flowir.ValueRange
	regions bool
	safe    bool
	offset  int
}

type executedGuard struct {
	id    model.ExprID
	truth bool
}

func (c typedRangeIndexContext) Execution(candidate typedRangeIndexCandidate, ordinal int, proof *ForRangeProof) (*executedRange, bool) {
	conditionalBody := false
	var sourceScope proofloop.Scope
	if proof != nil && proof.Source != nil {
		if scope, ok := proof.Source.Scope(proof.headerID, model.StatementID(c.ir.Index())); ok {
			sourceScope = scope
			conditionalBody = sourceScope.HasConditionalControl()
		}
	}
	command := c.ir.Statement().Command
	plan := execution.Bind(c.ir, command)
	var roots []flowir.OperandIR
	scoped := false
	if plan.Operation == contracts.OpCondition {
		operand := c.ir.CachedExpression()
		if operand.Parsed {
			if _, ok := findReturnGuard(operand.Arena, operand.Expression, candidate.indexName, c.namePolicy); ok {
				return &executedRange{ordinal: ordinal, bounds: candidate.bounds, regions: true, offset: candidate.offset}, true
			}
		}
		if conditionalBody {
			if c.SourceGuardedSafeExecution(candidate, ordinal, proof, sourceScope) {
				return &executedRange{ordinal: ordinal, bounds: candidate.bounds, safe: true}, true
			}
			return c.SourceExecution(candidate, ordinal, proof, sourceScope)
		}
		if !operand.Parsed {
			return nil, false
		}
		roots = []flowir.OperandIR{operand}
		scoped = true
	} else if assignment, ok := c.ir.CachedAssignment(); ok {
		if !c.ExecutionAssignmentTarget(candidate.name, assignment.Target) {
			return nil, false
		}
		if conditionalBody {
			if c.SourceGuardedSafeExecution(candidate, ordinal, proof, sourceScope) {
				return &executedRange{ordinal: ordinal, bounds: candidate.bounds, safe: true}, true
			}
			return c.SourceExecution(candidate, ordinal, proof, sourceScope)
		}
		roots = []flowir.OperandIR{assignment.Target, assignment.Value}
		scoped = assignment.Target.Arena.NodeAt(assignment.Target.Expression).Kind == model.ExprName || conditionalBody
	} else if !plan.DebugOnly && (plan.Operation == contracts.OpPrintValue || plan.Operation == contracts.OpPrintString || plan.Operation == contracts.OpPrintForms) {
		if conditionalBody {
			if c.SourceGuardedSafeExecution(candidate, ordinal, proof, sourceScope) {
				return &executedRange{ordinal: ordinal, bounds: candidate.bounds, safe: true}, true
			}
			return c.SourceExecution(candidate, ordinal, proof, sourceScope)
		}
		scoped = c.ir.Statement().Command != "PRINTS" || conditionalBody
		roots = c.ExecutionOutputRoots()
		if len(roots) == 0 {
			return nil, true
		}
	} else if plan.Operation == contracts.OpSelect && conditionalBody {
		if c.SourceGuardedSafeExecution(candidate, ordinal, proof, sourceScope) {
			return &executedRange{ordinal: ordinal, bounds: candidate.bounds, safe: true}, true
		}
		return nil, true
	} else if conditionalBody && !plan.DebugOnly && plan.Operation == contracts.OpPrintForm {
		if c.SourceGuardedSafeExecution(candidate, ordinal, proof, sourceScope) {
			return &executedRange{ordinal: ordinal, bounds: candidate.bounds, safe: true}, true
		}
		return nil, true
	} else if !plan.DebugOnly && plan.Operation == contracts.OpPrintPlain {
		return nil, false
	} else {
		return nil, true
	}
	count := 0
	var guards []executedGuard
	var arena *flowir.Arena
	found, branched := false, false
	for _, root := range roots {
		if !root.Parsed {
			return nil, false
		}
		var visit func(model.ExprID, []executedGuard)
		visit = func(id model.ExprID, path []executedGuard) {
			n := root.Arena.NodeAt(id)
			if n.Kind == model.ExprArray && root.Arena.ArenaPolicy().Equal(pkpolicy.NameVariables, root.Arena.SymbolValue(n.Symbol()), candidate.name) {
				if count == ordinal {
					guards, arena, found = append([]executedGuard(nil), path...), root.Arena, true
				}
				count++
			}
			switch n.Kind {
			case model.ExprConditional:
				branched = true
				visit(n.Left, path)
				visit(n.Right, addExecutedGuard(path, n.Left, true))
				visit(n.Third, addExecutedGuard(path, n.Left, false))
			case model.ExprBinary:
				visit(n.Left, path)
				if op := root.Arena.SymbolValue(n.Symbol()); contracts.BinaryFor(op).Lazy {
					branched = true
					path = addExecutedGuard(path, n.Left, !contracts.BinaryFor(op).SkipOnTrue)
				}
				visit(n.Right, path)
			case model.ExprUnary:
				visit(n.Left, path)
			case model.ExprArray, model.ExprCall:
				for i := range int(n.Count) {
					visit(root.Arena.ArgumentAt(int(n.Left)+i), path)
				}
			}
		}
		visit(root.Expression, nil)
	}
	if !found {
		return nil, false
	}
	if len(guards) == 0 && !branched && !scoped {
		return nil, true
	}
	base := c.ranges[candidate.indexName]
	values := []flowir.ValueRange{base}
	for _, guard := range guards {
		allowed, ok := executedGuardRanges(arena, guard.id, candidate.indexName, guard.truth)
		if !ok {
			return nil, false
		}
		values = intersectExecutedRanges(values, allowed)
	}
	step := 1
	if proof.stepIR.Parsed {
		var ok bool
		step, ok = flowir.EvalOperandConst(proof.stepIR, c.constants)
		if !ok || step == 0 {
			return nil, false
		}
	}
	if step > 0 && base.Max > math.MaxInt-step || step < 0 && base.Min < math.MinInt-step {
		return nil, false
	}
	stride := uint64(step)
	if step < 0 {
		stride = uint64(-(step + 1)) + 1
	}
	var bounds flowir.ValueRange
	any := false
	for _, span := range values {
		delta := uint64(span.Min) - uint64(base.Min)
		distance := uint64(0)
		if rem := delta % stride; rem != 0 {
			distance = stride - rem
		}
		if distance > uint64(span.Max)-uint64(span.Min) {
			continue
		}
		first := int(uint64(span.Min) + distance)
		last := int(uint64(first) + (uint64(span.Max)-uint64(first))/stride*stride)
		// The nominal affine range was already overflow-checked by the producer.
		first += candidate.offset
		last += candidate.offset
		if !any || first < bounds.Min {
			bounds.Min = first
		}
		if !any || last > bounds.Max {
			bounds.Max = last
		}
		any = true
	}
	if !any || affineBoundsInRange(bounds, candidate.dimension) {
		return nil, false
	}
	return &executedRange{ordinal: ordinal, bounds: bounds}, true
}

func (c typedRangeIndexContext) SourceGuardedSafeExecution(candidate typedRangeIndexCandidate, ordinal int, proof *ForRangeProof, scope proofloop.Scope) bool {
	if proof == nil || proof.Source == nil || !proof.EnsureCertificate() || len(candidate.indices) == 0 {
		return false
	}
	if c.ir.Statement().Command == "SIF" && !scope.HasValidSIFSuccessor() {
		return false
	}
	statementID := model.StatementID(c.ir.Index())
	statement := sourceStatementText(proof.Source, statementID)
	if statement == "" {
		return false
	}
	array, ok := c.evidence[flowir.StateName(proof.namePolicy, pkpolicy.NameVariables, candidate.name)]
	if !ok {
		array, ok = globalRangeDeclarationEvidence(c.globals, candidate.name, proof.namePolicy)
	}
	if !ok {
		return false
	}
	indexSource := flowir.ExpressionSourceID(candidate.arena, candidate.indices[0])
	witness := proofloop.RangeWitness{
		IndexSource: indexSource,
		Counter:     proof.Name,
		Start:       proof.start,
		End:         proof.end,
		Step:        proof.step,
		Array:       array,
		Execution:   &proofloop.ExecutionWitness{Statement: statement, AccessOrdinal: ordinal},
	}
	state := floweval.MapStateView{Values: affineRangeProofState(c.ranges, c.constants, proof.namePolicy), NamePolicy: proof.namePolicy}
	index := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificate(flowir.ExprRef{Arena: candidate.arena, ID: candidate.indices[0]}, state, indexSource))
	return scope.CertifiesGuardedSafeIndex(index, witness)
}

func (c typedRangeIndexContext) SourceExecution(candidate typedRangeIndexCandidate, ordinal int, proof *ForRangeProof, scope proofloop.Scope) (*executedRange, bool) {
	if proof == nil || proof.Source == nil || !proof.EnsureCertificate() {
		return nil, true
	}
	if c.ir.Statement().Command == "SIF" && !scope.HasValidSIFSuccessor() {
		return nil, true
	}
	statementID := model.StatementID(c.ir.Index())
	statement := sourceStatementText(proof.Source, statementID)
	if statement == "" {
		return nil, true
	}
	array, ok := c.evidence[flowir.StateName(proof.namePolicy, pkpolicy.NameVariables, candidate.name)]
	if !ok {
		array, ok = globalRangeDeclarationEvidence(c.globals, candidate.name, proof.namePolicy)
	}
	if !ok {
		return nil, true
	}
	indexSource := flowir.ExpressionSourceID(candidate.arena, candidate.indices[0])
	witness := proofloop.RangeWitness{
		IndexSource: indexSource,
		Counter:     proof.Name,
		Start:       proof.start,
		End:         proof.end,
		Step:        proof.step,
		Array:       array,
		Execution:   &proofloop.ExecutionWitness{Statement: statement, AccessOrdinal: ordinal},
	}
	state := floweval.MapStateView{Values: affineRangeProofState(c.ranges, c.constants, proof.namePolicy), NamePolicy: proof.namePolicy}
	index := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificate(flowir.ExprRef{Arena: candidate.arena, ID: candidate.indices[0]}, state, indexSource))
	minimum, maximum, valid := scope.ExecutedIndexBounds(index, witness)
	if !valid {
		return nil, true
	}
	if affineBoundsInRange(flowir.ValueRange{Min: minimum, Max: maximum}, candidate.dimension) {
		return nil, false
	}
	return &executedRange{ordinal: ordinal, bounds: flowir.ValueRange{Min: minimum, Max: maximum}}, true
}

func (c typedRangeIndexContext) ExecutionAssignmentTarget(array string, target flowir.OperandIR) bool {
	if !target.Parsed || target.Arena == nil || !target.Arena.Contains(target.Expression) {
		return false
	}
	node := target.Arena.NodeAt(target.Expression)
	if node.Kind == model.ExprArray {
		return target.Arena.ArenaPolicy().Equal(pkpolicy.NameVariables, target.Arena.SymbolValue(node.Symbol()), array)
	}
	if node.Kind != model.ExprName || c.locals == nil {
		return false
	}
	name := flowir.StateName(target.Arena.ArenaPolicy(), pkpolicy.NameVariables, target.Arena.SymbolValue(node.Symbol()))
	decl, ok := c.locals[name]
	return ok && !decl.Ref && !decl.Constant && !decl.String && !decl.UnknownArray &&
		(len(decl.Dims) == 0 || len(decl.Dims) == 1 && decl.Dims[0] <= 1)
}

func (c typedRangeIndexContext) ExecutionOutputRoots() []flowir.OperandIR {
	evaluated, ok := c.ir.CachedEvaluatedOperands()
	if !ok {
		return nil
	}
	var roots []flowir.OperandIR
	evaluated.Each(func(operand flowir.OperandIR) bool {
		roots = append(roots, operand)
		return true
	})
	return roots
}

func addExecutedGuard(path []executedGuard, id model.ExprID, truth bool) []executedGuard {
	result := make([]executedGuard, len(path)+1)
	copy(result, path)
	result[len(path)] = executedGuard{id, truth}
	return result
}

func executedGuardRanges(arena *flowir.Arena, id model.ExprID, counter string, truth bool) ([]flowir.ValueRange, bool) {
	if value, ok := flowir.EvalConstID(arena, id, nil); ok {
		if (value != 0) == truth {
			return []flowir.ValueRange{{Min: math.MinInt, Max: math.MaxInt}}, true
		}
		return nil, true
	}
	n := arena.NodeAt(id)
	op := arena.SymbolValue(n.Symbol())
	if n.Kind == model.ExprUnary && op == "!" {
		return executedGuardRanges(arena, n.Left, counter, !truth)
	}
	if n.Kind != model.ExprBinary {
		return nil, false
	}
	if op == "&&" || op == "||" {
		left, lOK := executedGuardRanges(arena, n.Left, counter, truth)
		right, rOK := executedGuardRanges(arena, n.Right, counter, truth)
		if !lOK || !rOK {
			return nil, false
		}
		if truth == (op == "&&") {
			return intersectExecutedRanges(left, right), true
		}
		return normalizeExecutedRanges(append(left, right...)), true
	}
	left, right := n.Left, n.Right
	variable := arena.NodeAt(left)
	if variable.Kind != model.ExprName || !arena.ArenaPolicy().Equal(pkpolicy.NameVariables, arena.SymbolValue(variable.Symbol()), counter) {
		left, right = right, left
		switch op {
		case "<":
			op = ">"
		case "<=":
			op = ">="
		case ">":
			op = "<"
		case ">=":
			op = "<="
		}
	}
	variable = arena.NodeAt(left)
	constant, known := flowir.EvalConstID(arena, right, nil)
	if variable.Kind != model.ExprName || !arena.ArenaPolicy().Equal(pkpolicy.NameVariables, arena.SymbolValue(variable.Symbol()), counter) || !known {
		return nil, false
	}
	if !truth {
		switch op {
		case "<":
			op = ">="
		case "<=":
			op = ">"
		case ">":
			op = "<="
		case ">=":
			op = "<"
		case "==":
			op = "!="
		case "!=":
			op = "=="
		default:
			return nil, false
		}
	}
	switch op {
	case "==":
		return []flowir.ValueRange{{Min: constant, Max: constant}}, true
	case "<=":
		return []flowir.ValueRange{{Min: math.MinInt, Max: constant}}, true
	case ">=":
		return []flowir.ValueRange{{Min: constant, Max: math.MaxInt}}, true
	case "<", ">", "!=":
		var spans []flowir.ValueRange
		if op != ">" && constant > math.MinInt {
			spans = append(spans, flowir.ValueRange{Min: math.MinInt, Max: constant - 1})
		}
		if op != "<" && constant < math.MaxInt {
			spans = append(spans, flowir.ValueRange{Min: constant + 1, Max: math.MaxInt})
		}
		return spans, true
	}
	return nil, false
}

func intersectExecutedRanges(a, b []flowir.ValueRange) []flowir.ValueRange {
	var result []flowir.ValueRange
	for _, x := range a {
		for _, y := range b {
			lo, hi := max(x.Min, y.Min), min(x.Max, y.Max)
			if lo <= hi {
				result = append(result, flowir.ValueRange{Min: lo, Max: hi})
			}
		}
	}
	return normalizeExecutedRanges(result)
}

func normalizeExecutedRanges(spans []flowir.ValueRange) []flowir.ValueRange {
	sort.Slice(spans, func(i, j int) bool { return spans[i].Min < spans[j].Min })
	result := spans[:0]
	for _, span := range spans {
		if len(result) != 0 && result[len(result)-1].Max >= span.Min {
			result[len(result)-1].Max = max(result[len(result)-1].Max, span.Max)
		} else {
			result = append(result, span)
		}
	}
	return result
}
