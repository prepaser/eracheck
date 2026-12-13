package loop

import (
	"math"
	"sort"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestForExecutionSkipsUnevaluatedShortCircuitAndTernaryArms(t *testing.T) {
	full := []Interval{{math.MinInt, math.MaxInt}}
	for _, source := range []string{"0 && 1 / 0", "1 || 1 / 0"} {
		arena := &syntax.Arena{}
		expr, ok := parseExpressionIn(arena, source)
		if !ok || !forExecutionSupported(expr, "I", full, nil) {
			t.Fatalf("short-circuit arm was evaluated for %q", source)
		}
	}
	arena := &syntax.Arena{}
	expr, ok := parseExpressionIn(arena, "I == -1 ? 1 / 0 # 7")
	if !ok || !forExecutionSupported(expr, "I", []Interval{{0, 3}}, nil) {
		t.Fatal("unselected ternary arm was evaluated")
	}
	if forExecutionSupported(expr, "I", []Interval{{-1, 3}}, nil) {
		t.Fatal("reachable division-by-zero arm was accepted")
	}
}

func TestForExecutionSourceCertifiesLiteralStringHelperDomain(t *testing.T) {
	source := CompileSource("MAIN.ERB", []pksource.Line{
		{ID: 1, Text: "@ITEM_LABEL(ARG)", Active: true},
		{ID: 2, Text: "#FUNCTIONS", Active: true},
		{ID: 3, Text: "SELECTCASE ARG", Active: true},
		{ID: 4, Text: "CASE 1 TO 2", Active: true},
		{ID: 5, Text: `RETURNF "item"`, Active: true},
		{ID: 6, Text: "CASE 4", Active: true},
		{ID: 7, Text: `RETURNF "other"`, Active: true},
		{ID: 8, Text: "CASEELSE", Active: true},
		{ID: 9, Text: `RETURNF ""`, Active: true},
		{ID: 10, Text: "ENDSELECT", Active: true},
		{ID: 11, Text: "@MAIN", Active: true},
	})
	if source == nil {
		t.Fatal("source compilation failed")
	}
	catalog := newForExecutionTestCatalog(t, map[string][]pksource.Line{"MAIN.ERB": source.lines})
	if !source.AttachContext(NewContext(catalog)) {
		t.Fatal("failed to attach project source catalog")
	}
	resolver := newForExecutionGateResolver(source)
	if _, ok := resolver.gate("ITEM_LABEL"); !ok {
		t.Fatal("unique literal string helper was not source-certified")
	}
	arena := &syntax.Arena{}
	expression, parsed := parseExpressionIn(arena, `ITEM_LABEL(I) != ""`)
	if !parsed {
		t.Fatal("failed to parse helper predicate")
	}
	truth, ok := forGuardIntervalsWithResolver(expression, "I", true, resolver)
	want := []Interval{{1, 2}, {4, 4}}
	if !ok || !equalForIntervals(truth, want) {
		t.Fatalf("helper domain = %v/%t, want %v", truth, ok, want)
	}
	falsity, ok := forGuardIntervalsWithResolver(expression, "I", false, resolver)
	want = []Interval{{math.MinInt, 0}, {3, 3}, {5, math.MaxInt}}
	if !ok || !equalForIntervals(falsity, want) {
		t.Fatalf("helper complement = %v/%t, want %v", falsity, ok, want)
	}
}

func TestForExecutionRefusesAmbiguousStringHelper(t *testing.T) {
	lines := []pksource.Line{
		{ID: 1, Text: "@ITEM_LABEL(ARG)", Active: true},
		{ID: 2, Text: "#FUNCTIONS", Active: true},
		{ID: 3, Text: "SELECTCASE ARG", Active: true},
		{ID: 4, Text: "CASE 1", Active: true},
		{ID: 5, Text: `RETURNF "item"`, Active: true},
		{ID: 6, Text: "CASEELSE", Active: true},
		{ID: 7, Text: `RETURNF ""`, Active: true},
		{ID: 8, Text: "ENDSELECT", Active: true},
		{ID: 9, Text: "@MAIN", Active: true},
		{ID: 10, Text: "@ITEM_LABEL(ARG)", Active: true},
	}
	source := CompileSource("MAIN.ERB", lines)
	if source == nil {
		t.Fatal("source compilation failed")
	}
	if _, ok := newForExecutionGateResolver(source).gate("ITEM_LABEL"); ok {
		t.Fatal("duplicate helper was certified")
	}
}

func TestForExecutionRefusesCrossFileDuplicateStringHelper(t *testing.T) {
	mainLines := []pksource.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}}
	first := []pksource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@ITEM_LABEL(ARG)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: `RETURNF ""`, Active: true},
	}
	second := []pksource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@ITEM_LABEL(ARG)", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#FUNCTIONS", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "SELECTCASE ARG", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "CASE 1", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: `RETURNF "item"`, Active: true},
		{ID: 6, Line: 6, EndLine: 6, Text: "CASEELSE", Active: true},
		{ID: 7, Line: 7, EndLine: 7, Text: `RETURNF ""`, Active: true},
		{ID: 8, Line: 8, EndLine: 8, Text: "ENDSELECT", Active: true},
	}
	main := CompileSource("MAIN.ERB", mainLines)
	if main == nil || !main.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{
		"MAIN.ERB": mainLines, "A.ERB": first, "Z.ERB": second,
	}))) {
		t.Fatal("failed to attach project source catalog")
	}
	if _, ok := newForExecutionGateResolver(main).gate("ITEM_LABEL"); ok {
		t.Fatal("a helper shadowed by another source file was certified")
	}
	uniqueMain := CompileSource("MAIN.ERB", mainLines)
	if uniqueMain == nil || !uniqueMain.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{
		"MAIN.ERB": mainLines, "Z.ERB": second,
	}))) {
		t.Fatal("failed to attach unique sibling source catalog")
	}
	if _, ok := newForExecutionGateResolver(uniqueMain).gate("ITEM_LABEL"); !ok {
		t.Fatal("unique sibling helper was not source-authenticated on demand")
	}
}

func TestForExecutionRejectsConditionalHelperDefinition(t *testing.T) {
	lines := []pksource.Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@ITEM_LABEL(ARG)", Active: true, ConditionalDepth: 1},
		{ID: 2, Line: 2, EndLine: 2, Text: "SELECTCASE ARG", Active: true, ConditionalDepth: 1},
		{ID: 3, Line: 3, EndLine: 3, Text: "CASE 1", Active: true, ConditionalDepth: 1},
		{ID: 4, Line: 4, EndLine: 4, Text: `RETURNF "item"`, Active: true, ConditionalDepth: 1},
		{ID: 5, Line: 5, EndLine: 5, Text: "CASEELSE", Active: true, ConditionalDepth: 1},
		{ID: 6, Line: 6, EndLine: 6, Text: `RETURNF ""`, Active: true, ConditionalDepth: 1},
		{ID: 7, Line: 7, EndLine: 7, Text: "ENDSELECT", Active: true, ConditionalDepth: 1},
		{ID: 8, Line: 8, EndLine: 8, Text: "@MAIN", Active: true},
	}
	source := CompileSource("MAIN.ERB", lines)
	if source == nil || !source.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{"MAIN.ERB": lines}))) {
		t.Fatal("failed to attach project source catalog")
	}
	if _, ok := newForExecutionGateResolver(source).gate("ITEM_LABEL"); ok {
		t.Fatal("conditional helper definition was certified")
	}
}

type forExecutionTestCatalogReader struct {
	paths []string
	files map[string][]pksource.Line
}

func (r forExecutionTestCatalogReader) FileCount() int               { return len(r.paths) }
func (r forExecutionTestCatalogReader) FileIdentity(file int) string { return r.paths[file] }
func (r forExecutionTestCatalogReader) FileLineCount(file int) int {
	return len(r.files[r.paths[file]])
}
func (r forExecutionTestCatalogReader) FileLine(file, line int) pksource.Line {
	return r.files[r.paths[file]][line]
}

func newForExecutionTestCatalog(t *testing.T, files map[string][]pksource.Line) *pksource.DeclarationCatalog {
	t.Helper()
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	catalog := pksource.CompileDeclarationSnapshot(forExecutionTestCatalogReader{paths: paths, files: files}, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("failed to compile test source catalog")
	}
	return catalog
}

func TestForExecutionNarrowsLoopFromLiteralStringHelper(t *testing.T) {
	lines := []string{
		"@ITEM_LABEL(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1 TO 2", `RETURNF "item"`,
		"CASE 4", `RETURNF "other"`, "CASEELSE", `RETURNF ""`, "ENDSELECT", "@MAIN",
		"#DIM USER_I", "#DIM VALUES, 3", "FOR USER_I, 1, 61", `IF ITEM_LABEL(USER_I) != ""`, "VALUES:USER_I = 0", "ENDIF", "NEXT",
	}
	sourceLines := make([]pksource.Line, len(lines))
	var headerID, accessID uint64
	for i, line := range lines {
		id, lineNumber := uint64(i+1), uint32(i+1)
		sourceLines[i] = pksource.Line{ID: id, Line: lineNumber, EndLine: lineNumber, Text: line, Active: true}
		if strings.HasPrefix(line, "FOR ") {
			headerID = id
		}
		if line == "VALUES:USER_I = 0" {
			accessID = id
		}
	}
	source := CompileSource("MAIN.ERB", sourceLines)
	if source == nil {
		t.Fatal("source compilation failed")
	}
	if !source.AttachContext(NewContext(newForExecutionTestCatalog(t, map[string][]pksource.Line{"MAIN.ERB": sourceLines}))) {
		t.Fatal("failed to attach source catalog")
	}
	scope, ok := source.Bind(source.Digest(), headerID, accessID)
	if !ok {
		t.Fatal("failed to bind loop access")
	}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {
		Kind: expr.ExprFact, Symbol: "USER_I", Value: value.Interval(1, 60), Provenance: expr.MutableFactProvenance,
		Auth: "loop", Present: true,
	}}, Root: 1, Facts: executionFactMap{"USER_I": {Value: value.Interval(1, 60), Auth: "loop"}}}
	arraySource := "#DIM VALUES, 3"
	claim := RangeWitness{
		IndexSource: "USER_I", Counter: "USER_I", Start: constantCertificate(1), End: constantCertificate(61), Step: constantCertificate(1),
		Array:     pksource.ArrayDeclarationWitness{Source: arraySource, File: "MAIN.ERB", Line: 13, Name: "VALUES", Size: 3, Dimension: 1, Digest: sourceDigest(arraySource)},
		Execution: &ExecutionWitness{Statement: "VALUES:USER_I = 0", AccessOrdinal: 0},
	}
	minimum, maximum, valid := scope.ExecutedIndexBounds(index, claim)
	if !valid || minimum != 1 || maximum != 4 {
		t.Fatalf("executed bounds = %d..%d/%t, want 1..4", minimum, maximum, valid)
	}
}

func TestForExecutionCorrelatesShortCircuitAndTernaryArrayAccess(t *testing.T) {
	for _, test := range []struct {
		name, expression string
	}{
		{name: "ternary true arm", expression: `USER_RESULT = USER_I == -1 ? VALUES:USER_I # 7`},
		{name: "short-circuit and", expression: `USER_RESULT = USER_I == -1 && VALUES:USER_I`},
		{name: "short-circuit or", expression: `USER_RESULT = USER_I != -1 || VALUES:USER_I`},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []string{"#DIM USER_I", "#DIM USER_RESULT", "#DIM VALUES, 3", "FOR USER_I, -1, 4", test.expression, "NEXT"}
			sourceLines := make([]pksource.Line, 0, len(lines)+1)
			sourceLines = append(sourceLines, pksource.Line{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true})
			var headerID, accessID uint64
			for i, line := range lines {
				id, lineNumber := uint64(i+2), uint32(i+2)
				sourceLines = append(sourceLines, pksource.Line{ID: id, Line: lineNumber, EndLine: lineNumber, Text: line, Active: true})
				if strings.HasPrefix(line, "FOR ") {
					headerID = id
				}
				if line == test.expression {
					accessID = id
				}
			}
			source := CompileSource("MAIN.ERB", sourceLines)
			if source == nil {
				t.Fatal("source compilation failed")
			}
			scope, ok := source.Bind(source.Digest(), headerID, accessID)
			if !ok {
				t.Fatal("failed to bind loop access")
			}
			index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {
				Kind: expr.ExprFact, Symbol: "USER_I", Value: value.Interval(-1, 3), Provenance: expr.MutableFactProvenance,
				Auth: "loop", Present: true,
			}}, Root: 1, Facts: executionFactMap{"USER_I": {Value: value.Interval(-1, 3), Auth: "loop"}}}
			arraySource := "#DIM VALUES, 3"
			claim := RangeWitness{
				IndexSource: "USER_I", Counter: "USER_I", Start: constantCertificate(-1), End: constantCertificate(4), Step: constantCertificate(1),
				Array:     pksource.ArrayDeclarationWitness{Source: arraySource, File: "MAIN.ERB", Line: 4, Name: "VALUES", Size: 3, Dimension: 1, Digest: sourceDigest(arraySource)},
				Execution: &ExecutionWitness{Statement: test.expression, AccessOrdinal: 0},
			}
			minimum, maximum, valid := scope.ExecutedIndexBounds(index, claim)
			if !valid || minimum != -1 || maximum != -1 {
				t.Fatalf("executed bounds = %d..%d/%t, want -1..-1", minimum, maximum, valid)
			}
		})
	}
}

func TestForExecutionCorrelatesTernaryArrayAccessWithLoopCounter(t *testing.T) {
	expression := `L_T = (L_I == -1) ? TFLAG:PRIMARY_TARGET # ARRAY_VALUES:L_I`
	lines := []string{"#DIM L_I", "#DIM L_T", "#DIM ARRAY_VALUES, 10", "FOR L_I, -1, 10", expression, "NEXT"}
	sourceLines := []pksource.Line{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}}
	var headerID, accessID uint64
	for i, line := range lines {
		id, lineNumber := uint64(i+2), uint32(i+2)
		sourceLines = append(sourceLines, pksource.Line{ID: id, Line: lineNumber, EndLine: lineNumber, Text: line, Active: true})
		if strings.HasPrefix(line, "FOR ") {
			headerID = id
		}
		if line == expression {
			accessID = id
		}
	}
	source := CompileSource("MAIN.ERB", sourceLines)
	if source == nil {
		t.Fatal("source compilation failed")
	}
	scope, ok := source.Bind(source.Digest(), headerID, accessID)
	if !ok {
		t.Fatal("failed to bind loop access")
	}
	index := expr.ExprCertificate{Nodes: []expr.ExprNode{{}, {
		Kind: expr.ExprFact, Symbol: "L_I", Value: value.Interval(-1, 9), Provenance: expr.MutableFactProvenance,
		Auth: "loop", Present: true,
	}}, Root: 1, Facts: executionFactMap{"L_I": {Value: value.Interval(-1, 9), Auth: "loop"}}}
	arraySource := "#DIM ARRAY_VALUES, 10"
	claim := RangeWitness{
		IndexSource: "L_I", Counter: "L_I", Start: constantCertificate(-1), End: constantCertificate(10), Step: constantCertificate(1),
		Array:     pksource.ArrayDeclarationWitness{Source: arraySource, File: "MAIN.ERB", Line: 4, Name: "ARRAY_VALUES", Size: 10, Dimension: 1, Digest: sourceDigest(arraySource)},
		Execution: &ExecutionWitness{Statement: expression, AccessOrdinal: 0},
	}
	minimum, maximum, valid := scope.ExecutedIndexBounds(index, claim)
	if !valid || minimum != 0 || maximum != 9 {
		t.Fatalf("executed array bounds = %d..%d/%t, want 0..9", minimum, maximum, valid)
	}
}

func equalForIntervals(left, right []Interval) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
