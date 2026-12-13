package loop

import (
	"fmt"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"testing"
)

type progressionOracleCase struct {
	start, end, step int
	indexOffset      int
	helperOffsets    []int
	helperMin        int
	helperMax        int
	operator         string
}

func TestReturnRegionForProgressionConcreteOracle(t *testing.T) {
	steps := []int{-3, -1, 1, 2}
	operators := []string{"", "&&", "||"}
	var safeCases, riskCases, lateCases, emptyCases int
	for i := 0; i < 192; i++ {
		start := i%8 - 3
		step := steps[i%len(steps)]
		count := 1 + i%5
		if i%17 == 0 {
			count = 0
		}
		end := start + count*step
		indexOffset := i%5 - 2
		helperOffset := (i/5)%5 - 2
		helperMin := i%7 - 2
		helperMax := helperMin + 2 + i%3
		operator := operators[i%len(operators)]
		helperOffsets := []int{helperOffset}
		if operator != "" {
			helperOffsets = append(helperOffsets, helperOffset+(i%3)-1)
		}
		caseData := progressionOracleCase{
			start: start, end: end, step: step, indexOffset: indexOffset,
			helperOffsets: helperOffsets, helperMin: helperMin, helperMax: helperMax,
			operator: operator,
		}
		w := progressionOracleWitness(caseData)
		status, failure := AssessReturnRegionFor(w)
		wantRisk, wantSafe := concreteProgressionOutcome(caseData)
		if wantRisk {
			riskCases++
		} else if wantSafe {
			safeCases++
		} else {
			emptyCases++
		}
		if failure.Reason == "return-region-late-access-out-of-bounds" {
			lateCases++
		}
		switch {
		case wantRisk && status != RangeAccessRisk:
			t.Fatalf("case %d expected risk, got %v (%+v): %+v", i, status, failure, caseData)
		case wantSafe && status != RangeAccessSafe:
			t.Fatalf("case %d expected safe, got %v (%+v): %+v", i, status, failure, caseData)
		case !wantRisk && !wantSafe && status != RangeAccessUnknown:
			t.Fatalf("case %d expected unknown, got %v (%+v): %+v", i, status, failure, caseData)
		}
	}
	if safeCases == 0 || riskCases == 0 || lateCases == 0 || emptyCases == 0 {
		t.Fatalf("oracle coverage: safe=%d risk=%d late=%d empty=%d", safeCases, riskCases, lateCases, emptyCases)
	}
}

func progressionOracleWitness(c progressionOracleCase) ReturnRegionForWitness {
	index := sourceIndexExpr(c.indexOffset)
	condition := sourceGuardExpr(c.helperOffsets, c.operator)
	access := condition + " && ITEM_VALUES:(" + index + ")"
	texts := []string{
		"@MAIN", "#DIM USER_COUNT", fmt.Sprintf("FOR LOCAL,%d,%d,%d", c.start, c.end, c.step),
		"SIF " + access, "USER_COUNT = 1", "NEXT",
		"@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG",
		fmt.Sprintf("CASE %d TO %d", c.helperMin, c.helperMax), `RETURNF "item"`,
		"CASEELSE", `RETURNF ""`, "ENDSELECT",
	}
	lines := make([]pksource.Line, len(texts))
	for i, text := range texts {
		lines[i] = pksource.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	source := CompileSource("MAIN.ERB", lines)
	accessID := uint64(4)
	scope, _ := source.Bind(source.Digest(), 3, accessID)
	minimum, maximum, _ := sourceForBounds(c.start, c.end, c.step)
	indexCertificate := progressionIndexCertificate(c.indexOffset, minimum, maximum)
	constant := progressionLiteralCertificate
	declaration := "#DIM SAVEDATA ITEM_VALUES,4"
	return ReturnRegionForWitness{
		Scope: scope, Counter: "LOCAL", ArrayName: "ITEM_VALUES", Index: indexCertificate,
		Range: RangeWitness{
			IndexSource: index, Counter: "LOCAL", Start: constant(c.start), End: constant(c.end), Step: constant(c.step),
			Array:     pksource.ArrayDeclarationWitness{Source: declaration, File: "ITEM.ERH", Line: 6, Name: "ITEM_VALUES", Size: 4, Dimension: 1, Digest: sourceDigest(declaration)},
			Execution: &ExecutionWitness{BodyIndex: -1, AccessOrdinal: 0, Statement: "SIF " + access, Min: minimum, Max: maximum},
		},
		Guard: ReturnRegionsGuard{
			Source: access, Gate: regionGateFromSource(source, "ITEM_LABEL"),
			Callee: regionGateFromSource(source, "ITEM_LABEL").identity,
		},
	}
}

func progressionLiteralCertificate(value int) expr.ExprCertificate {
	if value >= 0 {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: pkvalue.Constant(value), Provenance: expr.LiteralProvenance}}, Root: 1}
	}
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, {Kind: expr.ExprInteger, Value: pkvalue.Constant(-value), Provenance: expr.LiteralProvenance}, {Kind: expr.ExprUnary, Symbol: "-", Left: 1}},
		Root:  2,
	}
}

func progressionIndexCertificate(offset, minimum, maximum int) expr.ExprCertificate {
	fact := expr.ExprNode{Kind: expr.ExprFact, Symbol: "LOCAL", Value: pkvalue.Interval(minimum, maximum), Provenance: expr.MutableFactProvenance, Present: true, Auth: "for"}
	if offset == 0 {
		return expr.ExprCertificate{Nodes: []expr.ExprNode{{}, fact}, Root: 1, Source: "LOCAL", Facts: factMap{"LOCAL": {Value: pkvalue.Interval(minimum, maximum), Auth: "for"}}}
	}
	operator, amount := "+", offset
	if amount < 0 {
		operator, amount = "-", -amount
	}
	return expr.ExprCertificate{
		Nodes: []expr.ExprNode{{}, fact, {Kind: expr.ExprInteger, Value: pkvalue.Constant(amount), Provenance: expr.LiteralProvenance}, {Kind: expr.ExprBinary, Symbol: operator, Left: 1, Right: 2}},
		Root:  3, Source: sourceIndexExpr(offset), Facts: factMap{"LOCAL": {Value: pkvalue.Interval(minimum, maximum), Auth: "for"}},
	}
}

func sourceIndexExpr(offset int) string {
	if offset == 0 {
		return "LOCAL"
	}
	if offset < 0 {
		return fmt.Sprintf("LOCAL - %d", -offset)
	}
	return fmt.Sprintf("LOCAL + %d", offset)
}

func sourceGuardExpr(offsets []int, operator string) string {
	parts := make([]string, len(offsets))
	for i, offset := range offsets {
		parts[i] = fmt.Sprintf(`ITEM_LABEL(%s) != ""`, sourceIndexExpr(offset))
	}
	if operator == "" {
		return parts[0]
	}
	condition := parts[0] + " " + operator + " " + parts[1]
	if operator == "||" {
		return "(" + condition + ")"
	}
	return condition
}

func concreteProgressionOutcome(c progressionOracleCase) (risk, safe bool) {
	values := concreteProgressionValues(c.start, c.end, c.step)
	if values == nil {
		return false, false
	}
	for _, counter := range values {
		selected := c.operator == ""
		for i, offset := range c.helperOffsets {
			item := counter+offset >= c.helperMin && counter+offset <= c.helperMax
			if i == 0 {
				selected = item
			} else if c.operator == "&&" {
				selected = selected && item
			} else {
				selected = selected || item
			}
		}
		if selected && (counter+c.indexOffset < 0 || counter+c.indexOffset >= 4) {
			return true, false
		}
	}
	return false, true
}

func concreteProgressionValues(start, end, step int) []int {
	if step == 0 || step > 0 && start >= end || step < 0 && start <= end {
		return nil
	}
	values := make([]int, 0, 8)
	for value := start; step > 0 && value < end || step < 0 && value > end; {
		values = append(values, value)
		value += step
	}
	return values
}
