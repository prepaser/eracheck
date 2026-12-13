package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestFunctionSnapshotBoundariesAndFreshness(t *testing.T) {
	lines := []Line{
		{ID: 1, Line: 1, Text: "@FIRST", Active: true},
		{ID: 2, Line: 2, Text: "RETURN 1", Active: true},
		{ID: 3, Line: 3, Text: "  @SECOND", Active: true},
		{ID: 4, Line: 4, Text: "RETURN 2", Active: true},
		{ID: 5, Line: 5, Text: "@THIRD", Active: true},
	}
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{append([]Line(nil), lines...)}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	snapshot, ok := catalog.InspectFunctionSnapshot("FIRST")
	if !ok || !snapshot.Valid() || len(snapshot.Body()) != 2 || len(snapshot.CatalogBody()) != 4 {
		t.Fatalf("snapshot boundaries invalid: ok=%v body=%v catalogBody=%v", ok, snapshot.Body(), snapshot.CatalogBody())
	}
	body := snapshot.Body()
	body[1].Text = "RETURN 9"
	if snapshot.Body()[1].Text != "RETURN 1" {
		t.Fatal("caller modified retained snapshot")
	}
	reader.lines[0][1].Text = "RETURN 3"
	if snapshot.Valid() {
		t.Fatal("live source mutation retained a valid function snapshot")
	}
	reader.lines[0] = append([]Line(nil), lines...)
	private := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
	owned, ok := private.InspectFunctionSnapshot("FIRST")
	if !ok || !owned.Valid() {
		t.Fatal("private snapshot unavailable")
	}
	reader.lines[0][1].Text = "RETURN 4"
	if !owned.Valid() || owned.Body()[1].Text != "RETURN 1" {
		t.Fatal("private snapshot changed with the reader")
	}
	views, ok := private.FileViews()
	if !ok || len(views) != 1 || views[0].LineCount() != len(lines) {
		t.Fatal("file view unavailable")
	}
	private.Release()
	if owned.Valid() {
		t.Fatal("released catalog retained authority")
	}
	if _, ok := views[0].Line(0); ok {
		t.Fatal("file view remained readable after release")
	}
}

func TestEventSnapshotUsesOccurrenceIdentity(t *testing.T) {
	reader := &testReader{identities: []string{"A.ERB", "B.ERB"}, lines: [][]Line{
		{{ID: 1, Line: 1, Text: "@EVENTFIRST", Active: true}, {ID: 2, Line: 2, Text: "RETURN 1", Active: true}},
		{{ID: 3, Line: 1, Text: "@EVENTFIRST", Active: true}, {ID: 4, Line: 2, Text: "RETURN 2", Active: true}},
	}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	first, ok := catalog.InspectEventSnapshot("EVENTFIRST", "A.ERB:1:@EVENTFIRST")
	if !ok || !first.Valid() || first.Body()[1].Text != "RETURN 1" {
		t.Fatal("first event snapshot unavailable")
	}
	second, ok := catalog.InspectEventSnapshot("EVENTFIRST", "B.ERB:1:@EVENTFIRST")
	if !ok || !second.Valid() || second.Body()[1].Text != "RETURN 2" {
		t.Fatal("second event snapshot unavailable")
	}
	if _, ok := catalog.InspectEventSnapshot("EVENTFIRST", "A.ERB:2:@EVENTFIRST"); ok {
		t.Fatal("wrong event occurrence accepted")
	}
	if _, ok := catalog.InspectEventSnapshot("EVENTTRAIN", "A.ERB:1:@EVENTFIRST"); ok {
		t.Fatal("wrong event name accepted")
	}
	bound, ok := catalog.InspectEventStatementSnapshot("EVENTFIRST", 4)
	if !ok || !bound.Valid() || bound.Header().ID != second.Header().ID {
		t.Fatal("statement did not bind to its event occurrence")
	}
	if _, ok := catalog.InspectEventStatementSnapshot("EVENTFIRST", 3); ok {
		t.Fatal("event header accepted as an executable statement")
	}
	if _, ok := catalog.InspectEventStatementSnapshot("EVENTTRAIN", 4); ok {
		t.Fatal("statement accepted for the wrong event")
	}
	private := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
	for _, test := range []struct {
		statement uint64
		header    uint64
	}{
		{2, 1}, {4, 3},
	} {
		for range 2 {
			bound, ok := private.InspectEventStatementSnapshot("EVENTFIRST", test.statement)
			if !ok || !bound.Valid() || bound.Header().ID != test.header {
				t.Fatalf("statement %d bound to the wrong event", test.statement)
			}
		}
	}
	if _, ok := private.InspectEventStatementSnapshot("EVENTFIRST", 3); ok {
		t.Fatal("private snapshot accepted an event header as a statement")
	}
	if _, ok := private.InspectEventStatementSnapshot("EVENTTRAIN", 4); ok {
		t.Fatal("private snapshot accepted the wrong event")
	}
	private.Release()
	if _, ok := private.InspectEventStatementSnapshot("EVENTFIRST", 4); ok {
		t.Fatal("released private snapshot retained an event")
	}
	reader.lines[0][1].Text = "RETURN 3"
	if first.Valid() {
		t.Fatal("stale event source accepted")
	}
}

func TestStandaloneFunctionSnapshotPreservesLocalRules(t *testing.T) {
	lines := []Line{
		{ID: 0, Text: "@F(ARG)", Active: true, Ambiguous: true, ConditionalDepth: 1},
		{ID: 1, Text: "RETURN 1", Active: true},
	}
	snapshot, ok := InspectFileFunctionSnapshot("MAIN.ERB", lines, "F", policy.DefaultNamePolicy())
	if !ok || !snapshot.Valid() || !snapshot.IsStandalone() || snapshot.Header().ID != 0 {
		t.Fatal("valid local zero-ID conditional header rejected")
	}
	lines[1].Text = "RETURN 2"
	if snapshot.Body()[1].Text != "RETURN 1" {
		t.Fatal("standalone snapshot retained the caller's slice")
	}
	lines = append(lines, Line{ID: 1, Text: "PRINT 1", Active: true})
	if _, ok := InspectFileFunctionSnapshot("MAIN.ERB", lines, "F", policy.DefaultNamePolicy()); ok {
		t.Fatal("duplicate nonzero line IDs accepted")
	}
}

func TestDeclarationCatalogSourceMatchingModes(t *testing.T) {
	lines := []Line{{ID: 1, Line: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, Text: "RETURN 1", Active: true}}
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{append([]Line(nil), lines...)}}
	names := policy.DefaultNamePolicy()
	live, private := CompileDeclarations(reader, names), CompileDeclarationSnapshot(reader, names)
	changed := append([]Line(nil), lines...)
	changed[1].Text = "RETURN 2"
	header, digest := FileHeaderDigest(changed, names), FileDigest("MAIN.ERB", changed)
	if !live.MatchesSource("MAIN.ERB", header, digest) || private.MatchesSource("MAIN.ERB", header, digest) {
		t.Fatal("live header matching and private snapshot matching were conflated")
	}
	if live.MatchesFileDigest("MAIN.ERB", digest) {
		t.Fatal("changed full-file digest accepted")
	}
	reader.lines[0][1].Text = "RETURN 2"
	if live.SnapshotCurrent() {
		t.Fatal("changed live reader passed snapshot validation")
	}
	if !private.SnapshotCurrent() {
		t.Fatal("private snapshot followed external reader mutation")
	}
}

func TestCurrentGlobalDeclarationsFilter(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERH"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "#DIM GLOBAL FIRST", Active: true},
		{ID: 2, Line: 2, Text: "#DIM GLOBAL SECOND", Active: true},
	}}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	selected := catalog.CurrentGlobalDeclarations(map[string]bool{"FIRST": true})
	if len(selected) != 1 || selected[0].SourceAuthority == nil || selected[0].SourceAuthority.Name() != "FIRST" {
		t.Fatalf("unexpected declarations: %#v", selected)
	}
	if got := catalog.CurrentGlobalDeclarations(map[string]bool{}); len(got) != 0 {
		t.Fatalf("empty filter returned %d declarations", len(got))
	}
}

func TestFunctionInspectionCachesAndRevalidates(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "@FIRST", Active: true},
		{ID: 2, Line: 2, Text: "RETURN 1", Active: true},
		{ID: 3, Line: 3, Text: "@SECOND", Active: true},
		{ID: 4, Line: 4, Text: "RETURN 2", Active: true},
	}}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	batch, ok := catalog.BeginInspection()
	if !ok {
		t.Fatal("inspection unavailable")
	}
	first, ok := batch.Cached("FIRST")
	if !ok || !first.Valid() {
		t.Fatal("first function unavailable")
	}
	reader.lines[0][1].Text = "RETURN 3"
	if _, ok := batch.Cached("SECOND"); !ok {
		t.Fatal("cached file was not reused")
	}
	if _, ok := batch.Fresh("SECOND"); ok || batch.Valid() || first.Valid() {
		t.Fatal("inspection accepted changed live source")
	}
	catalog.Release()
	if _, ok := batch.Cached("FIRST"); ok || batch.Valid() {
		t.Fatal("inspection accepted released catalog")
	}
}
