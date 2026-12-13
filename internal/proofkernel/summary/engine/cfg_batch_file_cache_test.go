package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	"testing"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type changingBatchReader struct {
	cfgAuthorityReader
	reads    int
	changeAt int
}

func (r *changingBatchReader) FileLineCount(file int) int {
	if r.changeAt != 0 {
		r.reads++
		if r.reads == r.changeAt {
			r.files[r.paths[file]][5].Text = "RETURN"
		}
	}
	return r.cfgAuthorityReader.FileLineCount(file)
}

func batchFileFixture() (cfgAuthorityReader, *summaryBatchDependencySnapshot) {
	reader := cfgAuthorityReader{paths: []string{"MAIN.ERB"}, files: map[string][]proofsource.Line{
		"MAIN.ERB": {
			{ID: 1, Line: 1, EndLine: 1, Text: "@A", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "CALL B", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "@B", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "CALL C", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "@C", Active: true},
			{ID: 6, Line: 6, EndLine: 6, Text: "CALL A", Active: true},
		},
	}}
	identity, lines := "MAIN.ERB", reader.files["MAIN.ERB"]
	functions := map[string]SummaryFunction{
		"A": testSummaryFunction(identity, lines, "A"),
		"B": testSummaryFunction(identity, lines, "B"),
		"C": testSummaryFunction(identity, lines, "C"),
	}
	programs := map[string]summaryProgram{
		"A": {calls: map[int][]SummaryCall{0: {{Target: "B"}}}},
		"B": {calls: map[int][]SummaryCall{0: {{Target: "C"}}}},
		"C": {calls: map[int][]SummaryCall{0: {{Target: "A"}}}},
	}
	return reader, buildSummaryBatchDependencySnapshot(functions, programs, func(name string) string { return name })
}

func checkBatchFile(catalog *graph.Context, snapshot *summaryBatchDependencySnapshot, root string, checked map[summaryBatchDependencyKey]uint8) bool {
	return summaryBatchDependenciesMatchCatalog(&SummaryCapability{batchDependencies: snapshot, batchRoot: root}, catalog, catalog.NamePolicy(), value.EngineCommon, checked)
}

func TestBatchFileSnapshotCycleAndInvalidation(t *testing.T) {
	reader, batch := batchFileFixture()
	catalog := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	if catalog == nil || !checkBatchFile(catalog, batch, "A", make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("unchanged snapshot rejected the cycle")
	}
	reader.files["MAIN.ERB"][5].Text = "RETURN"
	if !checkBatchFile(catalog, batch, "A", make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("original snapshot changed with the reader")
	}
	changed := graph.NewContext(proofsource.CompileDeclarationSnapshot(reader))
	if changed == nil {
		t.Fatal("changed snapshot was not compiled")
	}
	defer changed.Release()
	checked := make(map[summaryBatchDependencyKey]uint8)
	if checkBatchFile(changed, batch, "A", checked) || checkBatchFile(changed, batch, "B", checked) {
		t.Fatal("stale cycle member retained dependency authority")
	}
	policy := catalog.NamePolicy()
	policy.Functions = policy2.NameMatchExact
	if summaryBatchDependenciesMatchCatalog(&SummaryCapability{batchDependencies: batch, batchRoot: "A"}, catalog, policy, value.EngineCommon, make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("snapshot with changed policy retained dependency authority")
	}
	catalog.Release()
	if checkBatchFile(catalog, batch, "A", make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("released snapshot retained dependency authority")
	}
}

func TestBatchFileLiveReaderRevalidatesEachDependency(t *testing.T) {
	reader, batch := batchFileFixture()
	live := &changingBatchReader{cfgAuthorityReader: reader}
	catalog := graph.NewContext(proofsource.CompileDeclarations(live))
	defer catalog.Release()
	if !checkBatchFile(catalog, batch, "A", make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("unchanged live source rejected the cycle")
	}
	live.changeAt = 2
	if checkBatchFile(catalog, batch, "A", make(map[summaryBatchDependencyKey]uint8)) {
		t.Fatal("live source change between dependencies was accepted")
	}
	if live.reads < 2 {
		t.Fatal("live source was not revalidated")
	}
}
