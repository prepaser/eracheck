package proof

import (
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"fmt"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func evaluatedConstLiteral(declaration model.DeclarationSyntax, name string, constants map[string]int) (int, bool) {
	if !declaration.HasInitializer {
		return 0, false
	}
	declaredName, dims, isConst, ok := DimDecl(declaration, constants)
	if !ok || !isConst || flowir.Key(declaredName) != flowir.Key(name) || len(dims) != 1 || dims[0] != 1 {
		return 0, false
	}
	if InitializerValueCount(declaration) != 1 {
		return 0, false
	}
	return flowir.EvalConstExpr(declaration.Initializer(0), constants)
}

func CopyConstantScope(dst, src map[string]int) map[string]int {
	if dst == nil {
		dst = make(map[string]int, len(src))
	} else {
		clear(dst)
	}
	for name, value := range src {
		dst[name] = value
	}
	return dst
}

func GlobalConstValues(globals map[string]flowir.GlobalDecl) map[string]int {
	count := 0
	for _, global := range globals {
		if global.Count == 1 && global.Known && global.ConstKnown {
			count++
		}
	}
	values := make(map[string]int, count)
	for name, global := range globals {
		if global.Count == 1 && global.Known && global.ConstKnown {
			values[name] = global.ConstValue
		}
	}
	return values
}

func CheckCaseLiterals(r *WorkResult, b *flowcfg.Block, clauses []flowir.CaseClauseIR, at flowir.Location) {
	ranges, complete := knownCaseRanges(clauses)
	reportedOverlap := false
	var suppressedCurrent, suppressedPrevious flowcfg.CaseRange
	suppressedOverlap := false
	valid := validCaseRanges(r, ranges, at)
	for _, current := range valid {
		if !reportedOverlap {
			if old, ok := firstLiteralCaseOverlap(current, b.CaseRanges, true); ok {
				addCaseOverlap(r, at, current, old)
				reportedOverlap = true
			} else if old, ok := firstLiteralCaseOverlap(current, b.CaseRanges, false); ok {
				suppressedCurrent, suppressedPrevious, suppressedOverlap = current, old, true
			}
		}
	}
	if !reportedOverlap && complete && caseRangesCovered(valid, b.CaseRanges) {
		if current, old, ok := firstComparisonCaseOverlap(valid, b.CaseRanges, true); ok {
			addCaseOverlap(r, at, current, old)
			reportedOverlap = true
		} else if current, old, ok := firstComparisonCaseOverlap(valid, b.CaseRanges, false); ok {
			suppressedCurrent, suppressedPrevious, suppressedOverlap = current, old, true
		}
	}
	if !reportedOverlap && suppressedOverlap {
		r.Audit.SuppressCaseOverlap(at, suppressedPrevious.At, caseOverlapShape(suppressedCurrent, suppressedPrevious))
	}
	b.CaseRanges = append(b.CaseRanges, valid...)
}

func validCaseRanges(r *WorkResult, ranges []flowcfg.CaseRange, at flowir.Location) []flowcfg.CaseRange {
	valid := make([]flowcfg.CaseRange, 0, len(ranges))
	for _, current := range ranges {
		current.At = at
		if current.Min <= current.Max {
			valid = append(valid, current)
			continue
		}
		if current.Comparison {
			Add(r, at, flowreport.Warn, "ERA152", "CASE comparison cannot match any integer")
		} else {
			Add(r, at, flowreport.Warn, "ERA152", fmt.Sprintf("CASE range %s is empty because its lower bound exceeds its upper bound", formatCaseRange(current)))
		}
	}
	return valid
}

func firstLiteralCaseOverlap(current flowcfg.CaseRange, ranges []flowcfg.CaseRange, executable bool) (flowcfg.CaseRange, bool) {
	if current.Comparison {
		return flowcfg.CaseRange{}, false
	}
	for _, old := range ranges {
		if old.BodyExecutable == executable && !old.Comparison && caseRangesOverlap(current, old) {
			return old, true
		}
	}
	return flowcfg.CaseRange{}, false
}

func firstComparisonCaseOverlap(current, previous []flowcfg.CaseRange, executable bool) (flowcfg.CaseRange, flowcfg.CaseRange, bool) {
	for _, value := range current {
		for _, old := range previous {
			if old.BodyExecutable == executable && (value.Comparison || old.Comparison) && caseRangesOverlap(value, old) {
				return value, old, true
			}
		}
	}
	return flowcfg.CaseRange{}, flowcfg.CaseRange{}, false
}

func caseOverlapShape(current, previous flowcfg.CaseRange) string {
	if current.Comparison || previous.Comparison {
		return "comparison-overlap"
	}
	if current.Min == current.Max && previous.Min == previous.Max && current.Min == previous.Min {
		return "duplicate"
	}
	return "literal-overlap"
}

func caseRangesOverlap(left, right flowcfg.CaseRange) bool {
	return left.Max >= right.Min && right.Max >= left.Min
}

func caseRangesCovered(current, previous []flowcfg.CaseRange) bool {
	if len(current) == 0 || len(previous) == 0 {
		return false
	}
	for _, value := range current {
		if !caseRangeCovered(value, previous) {
			return false
		}
	}
	return true
}

func caseRangeCovered(value flowcfg.CaseRange, previous []flowcfg.CaseRange) bool {
	for cursor := value.Min; ; {
		covered, found := caseRangeCoveringEnd(cursor, previous)
		if !found {
			return false
		}
		if covered >= value.Max {
			return true
		}
		cursor = covered + 1
	}
}

func caseRangeCoveringEnd(value int, ranges []flowcfg.CaseRange) (int, bool) {
	covered, found := value, false
	for _, candidate := range ranges {
		if candidate.Min <= value && value <= candidate.Max && (!found || candidate.Max > covered) {
			covered, found = candidate.Max, true
		}
	}
	return covered, found
}

func addCaseOverlap(r *WorkResult, at flowir.Location, current, old flowcfg.CaseRange) {
	if current.Min == current.Max && old.Min == old.Max && current.Min == old.Min {
		Add(r, at, flowreport.Warn, "ERA133", fmt.Sprintf("duplicate CASE value %d (first used at line %d)", current.Min, old.At.Line))
		return
	}
	Add(r, at, flowreport.Warn, "ERA133", fmt.Sprintf("CASE range %s overlaps %s first used at line %d", formatCaseRange(current), formatCaseRange(old), old.At.Line))
}

func StaticValueType(value string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl, funcs map[string]flowir.Function, contexts ...floweval.ExpressionStringTypeContext) (bool, bool) {
	var context floweval.ExpressionStringTypeContext
	if len(contexts) != 0 {
		context = contexts[0]
	}
	stringValue, known := floweval.ExpressionValueStringTypeForEngine(value, funcs, context.Engine, context.Policy)
	if !known {
		declaration, found := floweval.ExpressionDeclaration(value, locals, globals)
		stringValue, known = declaration.String, found
	}
	return stringValue, known
}

func CheckCaseTypes(r *WorkResult, b flowcfg.Block, clauses []flowir.CaseClauseIR, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl, funcs map[string]flowir.Function, at flowir.Location, context floweval.ExpressionStringTypeContext) {
	for _, clause := range clauses {
		if len(clause.Values) == 2 {
			left, leftKnown := StaticValueType(clause.Values[0].Source(), locals, globals, funcs, context)
			right, rightKnown := StaticValueType(clause.Values[1].Source(), locals, globals, funcs, context)
			if leftKnown && rightKnown && left != right {
				Add(r, at, flowreport.Error, "ERA156", "CASE range endpoints have different value types")
				return
			}
		}
	}
	if !b.ValueTypeKnown {
		return
	}
	for _, clause := range clauses {
		for _, operand := range clause.Values {
			if operand.Parsed && floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, nil) {
				return
			}
		}
	}
	for _, clause := range clauses {
		for _, value := range clause.Values {
			stringValue, known := StaticValueType(value.Source(), locals, globals, funcs, context)
			if known && stringValue != b.StringValue {
				Add(r, at, flowreport.Error, "ERA049", "CASE value type does not match SELECTCASE expression type")
				return
			}
		}
	}
}

func knownCaseRanges(clauses []flowir.CaseClauseIR) ([]flowcfg.CaseRange, bool) {
	var ranges []flowcfg.CaseRange
	for _, clause := range clauses {
		if comparison, ok := comparisonCaseRanges(clause); ok {
			ranges = append(ranges, comparison...)
			continue
		}
		if r, ok := flowcfg.LiteralCaseRange(clause); ok {
			ranges = append(ranges, r)
			continue
		}
		return ranges, false
	}
	return ranges, len(ranges) > 0
}

func comparisonCaseRanges(clause flowir.CaseClauseIR) ([]flowcfg.CaseRange, bool) {
	if !clause.Comparison || len(clause.Values) != 1 {
		return nil, false
	}
	n, ok := flowir.EvalOperandConst(clause.Values[0], nil)
	if !ok {
		return nil, false
	}
	switch clause.Operator {
	case "=", "==":
		return []flowcfg.CaseRange{{Min: n, Max: n, Comparison: true}}, true
	case "!=", "<>":
		ranges := make([]flowcfg.CaseRange, 0, 2)
		if n > flowir.IntMin() {
			ranges = append(ranges, flowcfg.CaseRange{Min: flowir.IntMin(), Max: n - 1, Comparison: true})
		}
		if n < flowir.IntMax() {
			ranges = append(ranges, flowcfg.CaseRange{Min: n + 1, Max: flowir.IntMax(), Comparison: true})
		}
		return ranges, true
	case "<":
		if n == flowir.IntMin() {
			return []flowcfg.CaseRange{{Min: 1, Max: 0, Comparison: true}}, true
		}
		return []flowcfg.CaseRange{{Min: flowir.IntMin(), Max: n - 1, Comparison: true}}, true
	case "<=":
		return []flowcfg.CaseRange{{Min: flowir.IntMin(), Max: n, Comparison: true}}, true
	case ">":
		if n == flowir.IntMax() {
			return []flowcfg.CaseRange{{Min: 1, Max: 0, Comparison: true}}, true
		}
		return []flowcfg.CaseRange{{Min: n + 1, Max: flowir.IntMax(), Comparison: true}}, true
	case ">=":
		return []flowcfg.CaseRange{{Min: n, Max: flowir.IntMax(), Comparison: true}}, true
	default:
		return nil, false
	}
}

func formatCaseRange(r flowcfg.CaseRange) string {
	if r.Min == r.Max {
		return strconv.Itoa(r.Min)
	}
	return fmt.Sprintf("%d TO %d", r.Min, r.Max)
}

func InLoop(stack []flowcfg.Block) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i].Kind {
		case "FOR", "REPEAT", "WHILE", "DO":
			return true
		}
	}
	return false
}
func UnconditionalTransfer(stack []flowcfg.Block) bool {
	for _, b := range stack {
		switch b.Kind {
		case "IF", "SELECTCASE", "FOR", "REPEAT", "WHILE", "DO", "CATCH":
			return false
		}
	}
	return true
}

func IsTryList(cmd string) bool {
	switch cmd {
	case "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		return true
	}
	return false
}

func isJoin(cmd string) bool {
	switch cmd {
	case "ELSE", "ELSEIF", "ENDIF", "CASE", "CASEELSE", "ENDSELECT", "NEXT", "REND", "WEND", "LOOP", "ENDDATA", "ENDLIST", "CATCH", "ENDCATCH", "FUNC", "ENDFUNC", "PPIF", "PPELSE", "PPELSEIF", "PPENDIF":
		return true
	}
	return false
}
func IsDirective(cmd string) bool { return strings.HasPrefix(cmd, "#") }
func CloseBlock(r *WorkResult, stack *[]flowcfg.Block, want string, at flowir.Location) {
	if len(*stack) == 0 || (*stack)[len(*stack)-1].Kind != want {
		Add(r, at, flowreport.Error, "ERA022", fmt.Sprintf("unexpected terminator for %s", want))
		return
	}
	*stack = (*stack)[:len(*stack)-1]
}
func FinishBlocks(r *WorkResult, stack []flowcfg.Block) {
	for _, b := range stack {
		Add(r, b.At, flowreport.Error, "ERA023", fmt.Sprintf("unclosed %s block", b.Kind))
	}
}
func FinishFunctionBlocks(r *WorkResult, stack []flowcfg.Block) []flowcfg.Block {
	for _, b := range stack {
		Add(r, b.At, flowreport.Error, "ERA023", fmt.Sprintf("unclosed %s block", b.Kind))
	}
	return nil
}
