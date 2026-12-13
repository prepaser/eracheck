package source

import (
	"strings"
	"testing"
)

func TestConditionalRegionRequiresOriginalGuardsAndPayload(t *testing.T) {
	raw := "@MAIN\n#DIM USER_K\n[IF FLAG]\nUSER_K=1\n[IF_NDEBUG]\nUSER_K=0\n[ENDIF]\n[ENDIF]\n"
	lines := []GuardedLine{
		{1, 0, 0, "@MAIN", true},
		{2, 0, 0, "#DIM USER_K", true},
		{3, 3, 0, "[IF FLAG]", true},
		{4, 3, 0, "USER_K=1", true},
		{5, 5, 0, "[IF_NDEBUG]", false},
		{6, 5, 0, "USER_K=0", true},
		{7, 3, 0, "[ENDIF]", false},
		{8, 0, 0, "[ENDIF]", true},
	}
	region := GuardRegion{First: 3, Rows: lines}
	roles, ok := ProjectConditionalRegion(raw, region)
	if !ok || roles[4] != GuardOptional || roles[6] != GuardDefinite {
		t.Fatalf("projection = %v, valid = %t", roles, ok)
	}
	for _, source := range []string{strings.Replace(raw, "USER_K=0", "RETURN", 1), strings.Replace(raw, "[IF_NDEBUG]", "#DEFINE X 1", 1)} {
		if _, ok := ProjectConditionalRegion(source, region); ok {
			t.Fatalf("admitted changed source %q", source)
		}
	}
	region.Debug = true
	if _, ok := ProjectConditionalRegion(raw, region); ok {
		t.Fatal("accepted mismatched debug setting")
	}
	region.Debug = false
	lines[6].Arm = 1
	if _, ok := ProjectConditionalRegion(raw, region); ok {
		t.Fatal("accepted a different parent arm")
	}

}

type guardedTestReader struct {
	raw     string
	regions []GuardRegion
	lines   []Line
}

func (r guardedTestReader) FileCount() int               { return 1 }
func (r guardedTestReader) FileIdentity(int) string      { return "main.erb" }
func (r guardedTestReader) FileLineCount(int) int        { return len(r.lines) }
func (r guardedTestReader) FileLine(_, i int) Line       { return r.lines[i] }
func (r guardedTestReader) FileGuardRegionCount(int) int { return len(r.regions) }
func (r guardedTestReader) FileGuardRegion(_, i int) (string, GuardRegion) {
	return r.raw, r.regions[i]
}

func TestGuardProjectionBindsOriginalSource(t *testing.T) {
	raw := "@MAIN\n#DIM USER_K\n#DIM USER_N\n[IF FLAG]\n[IF_NDEBUG]\nUSER_K=0\n[ENDIF]\nUSER_N=1\n[ENDIF]\n"
	rows := []GuardedLine{
		{1, 0, 0, "@MAIN", true}, {2, 0, 0, "#DIM USER_K", true}, {3, 0, 0, "#DIM USER_N", true},
		{4, 4, 0, "[IF FLAG]", true}, {5, 5, 0, "[IF_NDEBUG]", false}, {6, 5, 0, "USER_K=0", true},
		{7, 4, 0, "[ENDIF]", false}, {8, 4, 0, "USER_N=1", true}, {9, 0, 0, "[ENDIF]", true},
	}
	region := GuardRegion{First: 4, Rows: rows}
	roles, ok := ProjectConditionalRegion(raw, region)
	if !ok || roles[4] != GuardAnchor || roles[6] != GuardDefinite || roles[8] != GuardOptional {
		t.Fatalf("roles = %v, valid = %t", roles, ok)
	}
	reader := guardedTestReader{raw: raw, regions: []GuardRegion{region}}
	for i, row := range rows {
		role := roles[row.Line]
		line := Line{ID: uint64(i + 1), Line: row.Line, EndLine: row.Line, Text: row.Text, GuardRole: role,
			Active: role == GuardAnchor || role == GuardOptional || role == GuardDefinite || role == GuardNone}
		if role == GuardOptional {
			line.GuardGroup = 1
		}
		reader.lines = append(reader.lines, line)
	}
	if !validateGuardRegions(reader, 0, reader.lines) {
		t.Fatal("rejected original guard projection")
	}
	live := CompileDeclarations(&reader)
	private := CompileDeclarationSnapshot(&reader)
	if live == nil || private == nil || !live.SnapshotCurrent() || !private.SnapshotCurrent() {
		t.Fatal("failed to compile guarded source")
	}
	reader.raw = strings.Replace(raw, "USER_K=0", "RETURN", 1)
	if live.SnapshotCurrent() || !private.SnapshotCurrent() {
		t.Fatal("guarded source freshness ignored a physical source change")
	}
	reader.raw = raw
	reader.lines[7].GuardRole = GuardDefinite
	if validateGuardRegions(reader, 0, reader.lines) {
		t.Fatal("accepted an optional assignment as unconditional")
	}
	reader.lines[7].GuardRole = GuardOptional
	reader.raw = strings.Replace(raw, "USER_K=0", "RETURN", 1)
	if validateGuardRegions(reader, 0, reader.lines) {
		t.Fatal("accepted changed physical source")
	}
}

func TestGuardProjectionJoinsEquivalentArms(t *testing.T) {
	raw := "@MAIN\n#DIM USER_K\n[IF FLAG]\n[IF OTHER]\nUSER_K=0\n[ELSE]\nUSER_K=0\n[ENDIF]\n[ENDIF]\n"
	rows := []GuardedLine{
		{1, 0, 0, "@MAIN", true}, {2, 0, 0, "#DIM USER_K", true}, {3, 3, 0, "[IF FLAG]", true},
		{4, 4, 0, "[IF OTHER]", true}, {5, 4, 0, "USER_K=0", true}, {6, 4, 1, "[ELSE]", true},
		{7, 4, 1, "USER_K=0", true}, {8, 3, 0, "[ENDIF]", true}, {9, 0, 0, "[ENDIF]", true},
	}
	roles, ok := ProjectConditionalRegion(raw, GuardRegion{First: 3, Rows: rows})
	if !ok || roles[5] != GuardOptional || roles[7] != GuardDefinite {
		t.Fatalf("equivalent arms = %v, %t", roles, ok)
	}
	rows[6].Text = "USER_K=1"
	changed := strings.Replace(raw, "[ELSE]\nUSER_K=0", "[ELSE]\nUSER_K=1", 1)
	roles, ok = ProjectConditionalRegion(changed, GuardRegion{First: 3, Rows: rows})
	if !ok || roles[5] != GuardOptional || roles[7] != GuardOptional {
		t.Fatalf("different arms = %v, %t", roles, ok)
	}
}

func TestGuardProjectionJoinsReturns(t *testing.T) {
	raw := "@MAIN\n[IF FLAG]\n[IF OTHER]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n[ENDIF]\n"
	rows := []GuardedLine{
		{1, 0, 0, "@MAIN", true}, {2, 2, 0, "[IF FLAG]", true}, {3, 3, 0, "[IF OTHER]", true},
		{4, 3, 0, "RETURN", true}, {5, 3, 1, "[ELSE]", true}, {6, 3, 1, "RETURN", true},
		{7, 2, 0, "[ENDIF]", true}, {8, 0, 0, "[ENDIF]", true},
	}
	roles, ok := ProjectConditionalRegion(raw, GuardRegion{First: 2, Rows: rows})
	if !ok || roles[4] != GuardDefinite || roles[6] != GuardOmit {
		t.Fatalf("returns = %v, valid = %t", roles, ok)
	}
	rows[6].Text = "PRINTL still running"
	changed := strings.Replace(raw, "[ELSE]\nRETURN", "[ELSE]\nPRINTL still running", 1)
	if _, ok := ProjectConditionalRegion(changed, GuardRegion{First: 2, Rows: rows}); ok {
		t.Fatal("accepted a returning and a continuing arm as unconditional return")
	}
}
