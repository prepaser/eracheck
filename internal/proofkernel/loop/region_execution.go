package loop

import (
	"math"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	val "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type ReturnRegionForWitness struct {
	Index              expr.ExprCertificate
	Range              RangeWitness
	Scope              Scope
	Guard              ReturnRegionsGuard
	ArrayName, Counter string
}

type RangeAccessStatus uint8

const (
	RangeAccessUnknown RangeAccessStatus = iota
	RangeAccessSafe
	RangeAccessRisk
)

func AssessReturnRegionFor(w ReturnRegionForWitness) (RangeAccessStatus, VerificationFailure) {
	safe, failure := CertifiesReturnRegionFor(w)
	if safe {
		return RangeAccessSafe, failure
	}
	if failure.Reason == "return-region-first-access-out-of-bounds" ||
		failure.Reason == "return-region-late-access-out-of-bounds" {
		return RangeAccessRisk, failure
	}
	return RangeAccessUnknown, failure
}

// This capability certifies safe reads, not loop completion.
func CertifiesReturnRegionFor(w ReturnRegionForWitness) (bool, VerificationFailure) {
	claim, ok := w.Scope.rangeWitness(w.Range)
	if !ok || !w.Guard.Gate.ValidForIdentity(w.Guard.Callee) ||
		!w.Scope.source.NamePolicy.Equal(policy.NameVariables, w.Range.Counter, w.Counter) ||
		!w.Scope.source.NamePolicy.Equal(policy.NameVariables, w.ArrayName, claim.Array.Name) || !certifiesArrayDeclarationWithPolicy(claim.Array, w.Scope.source.NamePolicy) {
		return witnessFailure("source", "return-region-scope-unverified")
	}
	counterName, counterOK := w.Scope.source.NamePolicy.Normalize(policy.NameVariables, w.Counter)
	if !counterOK || !w.Scope.source.NamePolicy.Equal(policy.NameVariables, w.Counter, "LOCAL") && !claim.localScalars[counterName] {
		return witnessFailure("source", "return-region-counter-unverified")
	}
	for i := w.Scope.span.function + 1; i < len(w.Scope.source.lines); i++ {
		line := w.Scope.source.lines[i]
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			break
		}
		if name, declared := cfg.SourceDeclarationName(text); declared && w.Scope.source.NamePolicy.Equal(policy.NameVariables, name, w.Counter) {
			declaredName, declaredOK := w.Scope.source.NamePolicy.Normalize(policy.NameVariables, name)
			if !declaredOK || !claim.localScalars[declaredName] {
				return witnessFailure("source", "return-region-counter-unverified")
			}
		}
	}
	parts, ok := syntax.ForHeader(claim.Header, policy.DefaultSyntaxPolicy())
	if !ok || !sourceForCounterHeaderWithPolicy(parts[0], w.Counter, w.Scope.source.NamePolicy) || !syntax.IsNext(claim.Next, policy.DefaultSyntaxPolicy()) {
		return witnessFailure("source", "invalid-for-header")
	}
	certs := []expr.ExprCertificate{claim.Start, claim.End, claim.Step}
	var bounds [3]int
	for i, cert := range certs {
		if !expr.VerifySourceExpression(parts[i+1], cert) {
			return witnessFailure("source", "for-bound-source-mismatch")
		}
		value, valid := expr.Verify(cert)
		if !valid || !value.Constant() {
			return witnessFailure("lineage", "for-bound-not-constant")
		}
		bounds[i] = value.Min
	}
	low, high, ok := sourceForBounds(bounds[0], bounds[1], bounds[2])
	if !ok {
		return witnessFailure("lineage", "for-range-invalid")
	}
	last := high
	if bounds[2] < 0 {
		last = low
	}
	if _, ok := sourceCheckedAdd(last, bounds[2]); !ok {
		return witnessFailure("lineage", "for-counter-wrap")
	}
	offset, affine := expr.AffineCounterOffset(w.Index, w.Counter)
	if !affine || !expr.VerifySourceExpression(claim.IndexSource, w.Index) {
		return witnessFailure("source", "return-region-index-unverified")
	}
	source, complete := returnRegionBody(w.Scope, claim.Body, w.Counter, w.ArrayName)
	if !complete {
		source, complete = returnRegionLateRiskCondition(w.Scope, claim.Body, w.Counter, w.ArrayName)
	}
	if !complete || strings.TrimSpace(w.Guard.Source) != strings.TrimSpace(source) {
		return witnessFailure("source", "return-region-body-unverified")
	}
	arena := syntax.NewArena()
	guardExpr, ok := syntax.Parse(arena, source, w.Scope.source.NamePolicy, policy.DefaultSyntaxPolicy())
	if !ok || guardExpr.Node().Kind != syntax.Binary || guardExpr.Symbol() != "&&" {
		return witnessFailure("source", "return-region-guard-unverified")
	}
	condition, access := guardExpr.Child(guardExpr.Node().Left), guardExpr.Child(guardExpr.Node().Right)
	if access.Node().Kind != syntax.Array || !w.Scope.source.NamePolicy.Equal(policy.NameVariables, access.Symbol(), w.ArrayName) || access.Node().Count != 1 ||
		!expr.MatchSourceExpressionRef(access.Arg(0), w.Index, w.Index.Root) {
		return witnessFailure("source", "return-region-access-unverified")
	}
	if !regionPredicateValid(condition, w.Guard.Gate, w.Counter) {
		return witnessFailure("source", "return-region-guard-unverified")
	}
	stride := uint64(bounds[2])
	if bounds[2] < 0 {
		stride = uint64(-(bounds[2] + 1)) + 1
	}
	offsets, offsetsOK := regionPredicateOffsets(condition, w.Guard.Gate, w.Counter)
	if !offsetsOK {
		return witnessFailure("source", "return-region-offset-unverified")
	}
	selected, selectedOK := returnRegionSelectedIntervals(condition, w.Guard.Gate, w.Counter, low, high, offsets)
	if !selectedOK {
		return witnessFailure("range", "return-region-offset-overflow")
	}
	unsafe := false
	for _, interval := range selected {
		first, last, exists := ProgressionSlice(low, stride, interval.lo, interval.hi)
		if !exists {
			continue
		}
		first, firstOK := sourceCheckedAdd(first, offset)
		last, lastOK := sourceCheckedAdd(last, offset)
		if !firstOK || !lastOK || first < 0 || last >= claim.Array.Size {
			unsafe = true
		}
	}
	firstRisk := false
	loopFirst := low
	if bounds[2] < 0 {
		loopFirst = high
	}
	if selectedAtCounter(condition, w.Guard.Gate, w.Counter, loopFirst) {
		first, valid := sourceCheckedAdd(loopFirst, offset)
		firstRisk = valid && !returnRegionCharacterArray(claim.Array.Source) && (first < 0 || first >= claim.Array.Size)
	}
	if firstRisk {
		return witnessFailure("range", "return-region-first-access-out-of-bounds")
	}
	if unsafe {
		if !returnRegionCharacterArray(claim.Array.Source) &&
			returnRegionLateRiskBody(w.Scope, claim.Body, w.Counter, w.ArrayName) &&
			returnRegionLateRisk(selected, low, stride, offset, claim.Array.Size) {
			return witnessFailure("range", "return-region-late-access-out-of-bounds")
		}
		return witnessFailure("range", "return-region-index-out-of-bounds")
	}
	return true, VerificationFailure{}
}

type returnRegionInterval struct{ lo, hi int }

func returnRegionSelectedIntervals(expr syntax.Ref, gate ReturnRegionsGate, counter string, low, high int, offsets []int) ([]returnRegionInterval, bool) {
	if low > high || len(offsets) == 0 {
		return nil, false
	}
	cuts := []int{low}
	for _, offset := range offsets {
		callLow, lowOK := sourceCheckedAdd(low, offset)
		callHigh, highOK := sourceCheckedAdd(high, offset)
		if !lowOK || !highOK {
			return nil, false
		}
		for _, region := range gate.regions {
			callStart := max(callLow, region.Min)
			callEnd := min(callHigh, region.Max)
			if callStart > callEnd {
				continue
			}
			start, startOK := sourceCheckedSub(callStart, offset)
			end, endOK := sourceCheckedSub(callEnd, offset)
			if !startOK || !endOK {
				return nil, false
			}
			if start > low && start <= high {
				cuts = append(cuts, start)
			}
			if end < high && end < math.MaxInt {
				next, nextOK := sourceCheckedAdd(end, 1)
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
	intervals := make([]returnRegionInterval, 0, len(unique))
	for i, start := range unique {
		end := high
		if i+1 < len(unique) {
			end, _ = sourceCheckedSub(unique[i+1], 1)
		}
		if start > end {
			continue
		}
		selected, ok := regionPredicateValues(expr, counter, func(offset int) (val.Value, bool) {
			actual, valid := sourceCheckedAdd(start, offset)
			if !valid {
				return val.Unknown(), false
			}
			for _, region := range gate.regions {
				if actual >= region.Min && actual <= region.Max {
					return region.Value, true
				}
			}
			return val.Unknown(), false
		})
		if !ok {
			return nil, false
		}
		if selected {
			intervals = append(intervals, returnRegionInterval{lo: start, hi: end})
		}
	}
	return intervals, true
}

func selectedAtCounter(expr syntax.Ref, gate ReturnRegionsGate, counter string, value int) bool {
	selected, ok := regionPredicateValues(expr, counter, func(offset int) (val.Value, bool) {
		actual, valid := sourceCheckedAdd(value, offset)
		if !valid {
			return val.Unknown(), false
		}
		for _, region := range gate.regions {
			if actual >= region.Min && actual <= region.Max {
				return region.Value, true
			}
		}
		return val.Unknown(), false
	})
	return ok && selected
}

func returnRegionLateRisk(intervals []returnRegionInterval, low int, stride uint64, offset, limit int) bool {
	for _, interval := range intervals {
		first, last, exists := ProgressionSlice(low, stride, interval.lo, interval.hi)
		if !exists {
			continue
		}
		first, firstOK := sourceCheckedAdd(first, offset)
		last, lastOK := sourceCheckedAdd(last, offset)
		if !firstOK || !lastOK || first < 0 || first >= limit || last < 0 || last >= limit {
			return true
		}
	}
	return false
}

func returnRegionCharacterArray(source string) bool {
	_, rest := regionCommand(strings.TrimSpace(source))
	head, _, _ := strings.Cut(rest, ",")
	fields := strings.Fields(head)
	for len(fields) > 1 && regionDeclarationModifier(strings.ToUpper(fields[0])) {
		if strings.ToUpper(fields[0]) == "CHARADATA" {
			return true
		}
		fields = fields[1:]
	}
	return false
}

func returnRegionDisjointIncrement(scope Scope, source, counter string) bool {
	if !strings.HasSuffix(source, "++") {
		return false
	}
	expr, ok := syntax.ParseDefault(syntax.NewArena(), strings.TrimSpace(strings.TrimSuffix(source, "++")))
	if ok && expr.Node().Kind == syntax.Identifier {
		name, nameOK := scope.source.NamePolicy.Normalize(policy.NameVariables, expr.Symbol())
		counterName, counterOK := scope.source.NamePolicy.Normalize(policy.NameVariables, counter)
		return nameOK && counterOK && name != counterName && scope.localScalars()[name]
	}
	localName, localOK := scope.source.NamePolicy.Normalize(policy.NameVariables, "LOCAL")
	if !ok || expr.Node().Kind != syntax.Array || !localOK || !scope.source.NamePolicy.Equal(policy.NameVariables, expr.Symbol(), localName) || expr.Node().Count != 1 {
		return false
	}
	index, ok := regionConstant(expr.Arg(0))
	if !ok || !index.Constant() || index.Min <= 0 {
		return false
	}
	for i := scope.span.function + 1; i < len(scope.source.lines); i++ {
		line := scope.source.lines[i]
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			break
		}
		if name, ok := cfg.SourceDeclarationName(text); ok && scope.source.NamePolicy.Equal(policy.NameVariables, name, "LOCAL") {
			return false
		}
	}
	return true
}

func regionDeclarationModifier(s string) bool {
	switch s {
	case "DYNAMIC", "STATIC", "GLOBAL", "SAVEDATA", "CHARADATA", "CONST", "REF":
		return true
	}
	return false
}
