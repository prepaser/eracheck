package proof

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func RecordCertifiedRangeSafe(result *WorkResult, at flowir.Location, claim proofClaim) {
	result.Metrics.RecordProofSemanticCandidate(claim.kind)
	result.Metrics.RecordProofPreClaimSuppressed(claim.kind, flowreport.ProofPreClaimCertifiedSafe)
	result.Audit.RecordProofOutcome(at, claim, false, flowreport.ProofOutcomeSuppressed, flowreport.ProofOutcomeStagePreClaim, "certified-access-in-bounds")
}

func AssessDeferredRange(claim proofClaim, plans map[string]*ReturnRegionPlan, gates map[string]proofloop.ReturnRegionsGate) (proofloop.RangeAccessStatus, *proofloop.ReturnRegionForWitness) {
	proof := claim.ForRange
	if proof == nil || proof.Source == nil || claim.RangeExecution == nil {
		return proofloop.RangeAccessUnknown, nil
	}
	guard, ok := GuardedReturnCall(claim, proof.Source)
	if !ok {
		return proofloop.RangeAccessUnknown, nil
	}
	name := flowir.StateName(proof.namePolicy, pkpolicy.NameFunctions, guard.Name)
	gate, ok := gates[name]
	plan, planOK := plans[name]
	if !ok || !planOK || plan == nil {
		return proofloop.RangeAccessUnknown, nil
	}
	if _, bound := proof.Source.Scope(proof.headerID, claim.statement); !bound {
		return proofloop.RangeAccessUnknown, nil
	}
	if !gate.ValidForIdentity(plan.Identity) {
		return proofloop.RangeAccessUnknown, nil
	}
	safe := flowReturnGuardSafe(plan, guard, claim.RangeExecution.bounds, claim.limit, claim.RangeExecution.offset)
	risk := flowReturnGuardInitialRisk(plan, guard, proof, claim.RangeExecution.offset, claim.limit)
	late := flowReturnGuardLateRisk(plan, guard, proof, claim.RangeExecution.bounds, claim.limit, claim.RangeExecution.offset)
	if !safe && !risk && !late {
		return proofloop.RangeAccessUnknown, nil
	}
	witness := kernelReturnRegionWitness(claim, guard, gate, plan.Identity)
	if witness == nil {
		return proofloop.RangeAccessUnknown, nil
	}
	status, _ := proofloop.AssessReturnRegionFor(*witness)
	if safe && status == proofloop.RangeAccessSafe ||
		risk && status == proofloop.RangeAccessRisk ||
		late && status == proofloop.RangeAccessRisk {
		return status, witness
	}
	return proofloop.RangeAccessUnknown, nil
}

func flowReturnGuardInitialRisk(plan *ReturnRegionPlan, guard returnGuard, proof *ForRangeProof, offset, limit int) bool {
	if plan == nil || proof == nil || !proof.startIR.Parsed || guard.predicate == nil {
		return false
	}
	start, ok := flowir.EvalConstID(proof.startIR.Arena, proof.startIR.Expression, proof.constants)
	if !ok {
		return false
	}
	index, indexOK := flowir.AddChecked(start, offset)
	if !indexOK || index >= 0 && index < limit {
		return false
	}
	selected, valid := flowReturnSelectedIntervals(plan, guard, start, start)
	return valid && len(selected) != 0
}

type flowReturnInterval struct{ lo, hi int }

func flowReturnGuardLateRisk(plan *ReturnRegionPlan, guard returnGuard, proof *ForRangeProof, bounds flowir.ValueRange, limit, indexOffset int) bool {
	if plan == nil || proof == nil || guard.predicate == nil || len(guard.offsets) == 0 || limit <= 0 {
		return false
	}
	low, lowOK := flowir.SubChecked(bounds.Min, indexOffset)
	high, highOK := flowir.SubChecked(bounds.Max, indexOffset)
	if !lowOK || !highOK || low > high {
		return false
	}
	step := 1
	if proof.stepIR.Parsed {
		var ok bool
		step, ok = flowir.EvalOperandConst(proof.stepIR, proof.constants)
		if !ok || step == 0 {
			return false
		}
	}
	stride := uint64(step)
	if step < 0 {
		stride = uint64(-(step + 1)) + 1
	}
	intervals, ok := flowReturnSelectedIntervals(plan, guard, low, high)
	if !ok {
		return false
	}
	for _, interval := range intervals {
		first, last, exists := flowProgressionSlice(low, stride, interval.lo, interval.hi)
		if !exists {
			continue
		}
		first, firstOK := flowir.AddChecked(first, indexOffset)
		last, lastOK := flowir.AddChecked(last, indexOffset)
		if !firstOK || !lastOK || first < 0 || first >= limit || last < 0 || last >= limit {
			return true
		}
	}
	return false
}

func flowReturnSelectedIntervals(plan *ReturnRegionPlan, guard returnGuard, low, high int) ([]flowReturnInterval, bool) {
	cuts := []int{low}
	for _, offset := range guard.offsets {
		callLow, lowOK := flowir.AddChecked(low, offset)
		callHigh, highOK := flowir.AddChecked(high, offset)
		if !lowOK || !highOK {
			return nil, false
		}
		for _, region := range plan.Regions {
			callStart := max(callLow, region.min)
			callEnd := min(callHigh, region.max)
			if callStart > callEnd {
				continue
			}
			start, startOK := flowir.SubChecked(callStart, offset)
			end, endOK := flowir.SubChecked(callEnd, offset)
			if !startOK || !endOK {
				return nil, false
			}
			if start > low && start <= high {
				cuts = append(cuts, start)
			}
			if end < high && end < flowir.IntMax() {
				next, nextOK := flowir.AddChecked(end, 1)
				if !nextOK {
					return nil, false
				}
				if next > low {
					cuts = append(cuts, next)
				}
			}
		}
	}
	sort.Ints(cuts)
	unique := cuts[:0]
	for _, cut := range cuts {
		if len(unique) == 0 || unique[len(unique)-1] != cut {
			unique = append(unique, cut)
		}
	}
	result := make([]flowReturnInterval, 0, len(unique))
	for i, start := range unique {
		end := high
		if i+1 < len(unique) {
			end, _ = flowir.SubChecked(unique[i+1], 1)
		}
		if start > end {
			continue
		}
		selected, ok := guard.predicate.MatchValues(func(offset int) (flowvalue.Value, bool) {
			actual, valid := flowir.AddChecked(start, offset)
			if !valid {
				return flowvalue.Value{}, false
			}
			for _, region := range plan.Regions {
				if actual >= region.min && actual <= region.max {
					return region.value, true
				}
			}
			return flowvalue.Value{}, false
		})
		if !ok {
			return nil, false
		}
		if selected {
			result = append(result, flowReturnInterval{lo: start, hi: end})
		}
	}
	return result, true
}

func flowProgressionSlice(base int, stride uint64, lo, hi int) (int, int, bool) {
	if stride == 0 || lo > hi || lo < base {
		return 0, 0, false
	}
	rem := (uint64(lo) - uint64(base)) % stride
	if rem != 0 {
		gap := stride - rem
		if gap > uint64(hi)-uint64(lo) {
			return 0, 0, false
		}
		lo = int(uint64(lo) + gap)
	}
	hi = int(uint64(lo) + (uint64(hi)-uint64(lo))/stride*stride)
	return lo, hi, true
}

type returnGuard struct {
	Name, counter, operator, source string `json:"-"`
	literal                         pkvalue.Value
	offset                          int
	offsets                         []int
	predicate                       *returnGuardPredicate
}

func GuardedReturnCall(claim proofClaim, source *flowcertificate.ForSourceView) (returnGuard, bool) {
	if source == nil {
		return returnGuard{}, false
	}
	record := source.File.IR.StatementRef(claim.statement)
	if record == nil || record.Location.File != source.File.ID {
		return returnGuard{}, false
	}
	view := flowir.NewModelExprArena(source.File.IR)
	ir := flowir.Statement{Model: &flowir.ModelStatementView{Arena: view, Reader: source.File.IR, Paths: []string{source.File.Path}}, ID: uint32(claim.statement)}
	expression := ir.CachedExpression()
	if !expression.Parsed || expression.Arena == nil || !expression.Arena.Contains(expression.Expression) {
		return returnGuard{}, false
	}
	guard, ok := findReturnGuard(expression.Arena, expression.Expression, claim.ForRange.Name, source.FilePolicy)
	if ok {
		guard.source = strings.TrimSpace(ir.Statement().Operands)
	}
	return guard, ok
}

func findReturnGuard(arena *flowir.Arena, id model.ExprID, counter string, policies ...pkpolicy.NamePolicy) (returnGuard, bool) {
	if arena == nil || !arena.Contains(id) {
		return returnGuard{}, false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == "&&" && arena.NodeAt(node.Right).Kind == model.ExprArray {
		id = node.Left
	}
	predicate, name, ok := parseReturnGuardPredicate(arena, id, counter, policies...)
	if !ok {
		return returnGuard{}, false
	}
	policy := pkpolicy.NamePolicy{}
	if len(policies) > 0 {
		policy = policies[0]
	}
	counterName, counterOK := policy.Normalize(pkpolicy.NameVariables, counter)
	if !counterOK {
		return returnGuard{}, false
	}
	return returnGuard{Name: name, counter: counterName, operator: predicate.op, literal: predicate.literal, offset: predicate.offset, offsets: predicate.AffineOffsets(), predicate: predicate}, true
}

func returnGuardLiteral(arena *flowir.Arena, id model.ExprID) (pkvalue.Value, bool) {
	if arena == nil || !arena.Contains(id) {
		return pkvalue.Unknown(), false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return pkvalue.Constant(node.Integer()), true
	case model.ExprString:
		return pkvalue.String(arena.SymbolValue(node.Symbol())), true
	}
	if value, ok := returnGuardConstID(arena, id); ok {
		return pkvalue.Constant(value), true
	}
	return pkvalue.Unknown(), false
}

func flowReturnGuardSafe(plan *ReturnRegionPlan, guard returnGuard, bounds flowir.ValueRange, limit, offset int) bool {
	if plan == nil || len(plan.Regions) == 0 || guard.Name == "" || guard.counter == "" || limit <= 0 || len(guard.offsets) != 1 {
		return false
	}
	low, lowOK := flowir.SubChecked(bounds.Min, offset)
	high, highOK := flowir.SubChecked(bounds.Max, offset)
	if !lowOK || !highOK {
		return false
	}
	callLow, callLowOK := flowir.AddChecked(low, guard.offset)
	callHigh, callHighOK := flowir.AddChecked(high, guard.offset)
	if !callLowOK || !callHighOK {
		return false
	}
	for _, region := range plan.Regions {
		if !guard.Matches(region.value) {
			continue
		}
		callLo, callHi := max(callLow, region.min), min(callHigh, region.max)
		if callLo > callHi {
			continue
		}
		lo, loOK := flowir.SubChecked(callLo, guard.offset)
		hi, hiOK := flowir.SubChecked(callHi, guard.offset)
		if !loOK || !hiOK {
			return false
		}
		first, firstOK := flowir.AddChecked(lo, offset)
		last, lastOK := flowir.AddChecked(hi, offset)
		if !firstOK || !lastOK || first < 0 || last >= limit {
			return false
		}
	}
	return true
}

func returnGuardMatches(value flowvalue.Value, operator string, literal pkvalue.Value) bool {
	equal := false
	if literal.Kind == pkvalue.StringValue {
		equal = value.Kind == flowvalue.StringValue && value.Text == literal.Text
	} else if value.IsConstant() {
		equal = value.Min == literal.Min
	}
	if operator == "==" {
		return equal
	}
	if operator == "!=" || operator == "<>" {
		return !equal
	}
	if literal.Kind != pkvalue.IntegerValue || !value.IsConstant() {
		return false
	}
	switch operator {
	case "<":
		return value.Min < literal.Min
	case "<=":
		return value.Min <= literal.Min
	case ">":
		return value.Min > literal.Min
	case ">=":
		return value.Min >= literal.Min
	}
	return false
}

func kernelReturnRegionWitness(claim proofClaim, guard returnGuard, gate proofloop.ReturnRegionsGate, identity proofloop.ReturnRegionIdentity) *proofloop.ReturnRegionForWitness {
	proof := claim.ForRange
	if proof == nil || proof.Source == nil || claim.RangeExecution == nil || claim.arrayEvidence.Name == "" {
		return nil
	}
	scope, ok := proof.Source.Scope(proof.headerID, claim.statement)
	if !ok {
		return nil
	}
	statement := sourceStatementText(proof.Source, claim.statement)
	if statement == "" {
		return nil
	}
	rangeClaim := proofloop.RangeWitness{
		IndexSource: claim.source, Counter: proof.Name, Start: proof.start, End: proof.end, Step: proof.step,
		Array: claim.arrayEvidence, Execution: &proofloop.ExecutionWitness{BodyIndex: -1, AccessOrdinal: claim.RangeExecution.ordinal, Statement: statement, Min: claim.RangeExecution.bounds.Min, Max: claim.RangeExecution.bounds.Max},
	}
	indexCertificate := floweval.BuildSourceProofCertificate(claim.expression, claim.state, claim.source)
	return &proofloop.ReturnRegionForWitness{
		Index: flowcertificate.KernelProofCertificate(indexCertificate), Range: rangeClaim, Scope: scope,
		Guard:     proofloop.ReturnRegionsGuard{Source: guard.source, Gate: gate, Callee: identity},
		ArrayName: claim.arrayEvidence.Name, Counter: proof.Name,
	}
}

func sourceStatementText(source *flowcertificate.ForSourceView, id model.StatementID) string {
	if source == nil {
		return ""
	}
	if record := source.File.IR.StatementRef(id); record != nil && record.Location.File == source.File.ID {
		return source.File.IR.Text(record.Text)
	}
	return ""
}
