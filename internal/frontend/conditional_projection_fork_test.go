package frontend

import (
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestReprojectFilesMatchesFullPreprocessing(t *testing.T) {
	files := []model.SourceFile{
		{ID: 1, Path: "a.erb", Text: "@FIRST\n#DIM USER_X\n[IF FLAG]\nUSER_X=0\n[ELSE]\nUSER_X=1\n[ENDIF]\nIF USER_X\nPRINTV 1/USER_X\nENDIF\nRETURN\n"},
		{ID: 2, Path: "b.erb", Text: "@SECOND\n#DIM USER_Y\n[IF OTHER]\nUSER_Y=1\n[ENDIF]\nRETURN\n"},
		{ID: 3, Path: "c.erb", Text: "@THIRD\nRETURN\n"},
	}
	request := Request{}
	base, candidates, suppressed := preprocessProjectWithSuppressions(model.NewProject([]string{"a.erb", "b.erb", "c.erb"}, files), request, nil)
	loaded := Result{Project: base, Candidates: candidates, Suppressions: suppressed, projection: &projectionContext{request: request, candidateEnd: len(candidates)}}
	baselineCount := base.SourceView()[0].IR.StatementCount()
	for _, choice := range []map[string]bool{{"FLAG": true}, {"FLAG": false}, {"FLAG": true, "OTHER": false}} {
		fast, ok := reprojectFiles(loaded, choice)
		if !ok {
			t.Fatal("fast projection unavailable")
		}
		req := request
		req.assumptions = choice
		copyFiles := append([]model.SourceFile(nil), base.SourceView()...)
		slow, c, sp := preprocessProjectWithSuppressions(base.WithFrontend(copyFiles, nil), req, nil)
		if !reflect.DeepEqual(fast.Candidates, c) || !reflect.DeepEqual(fast.Suppressions, sp) {
			t.Fatalf("choice=%v candidates=%+v/%+v suppressed=%+v/%+v", choice, fast.Candidates, c, fast.Suppressions, sp)
		}
		for i, a := range fast.Project.SourceView() {
			b := slow.SourceView()[i]
			if len(a.Lines) != len(b.Lines) || !reflect.DeepEqual(a.GuardRegions, b.GuardRegions) || !reflect.DeepEqual(a.Targets, b.Targets) {
				t.Fatalf("choice=%v file=%s metadata mismatch", choice, a.Path)
			}
			leftIDs, rightIDs := make(map[model.StatementID]int), make(map[model.StatementID]int)
			for j := range a.Lines {
				if id := a.Lines[j].Statement; id != 0 {
					leftIDs[id] = j + 1
				}
				if id := b.Lines[j].Statement; id != 0 {
					rightIDs[id] = j + 1
				}
			}
			for j, l := range a.Lines {
				r := b.Lines[j]
				leftRecord, rightRecord := a.IR.StatementRef(l.Statement), b.IR.StatementRef(r.Statement)
				if (leftRecord == nil) != (rightRecord == nil) {
					t.Fatalf("record presence differs at %s:%d", a.Path, j+1)
				}
				if leftRecord != nil {
					lb, rb := leftRecord.Block, rightRecord.Block
					lp, rp := lb.Pair, rb.Pair
					lb.Pair, rb.Pair = 0, 0
					if lb != rb || leftRecord.Flags != rightRecord.Flags || (lp == 0) != (rp == 0) || lp != 0 && (leftIDs[lp] == 0 || leftIDs[lp] != rightIDs[rp]) {
						t.Fatalf("block differs at %s:%d", a.Path, j+1)
					}
				}
				ls, rs := a.StatementAt(l.Statement), b.StatementAt(r.Statement)
				l.Statement, r.Statement = 0, 0
				l.TextRef, r.TextRef = model.TextRef{}, model.TextRef{}
				if l != r || ls != rs {
					t.Fatalf("choice=%v file=%s line=%d fast=%+v %+v slow=%+v %+v", choice, a.Path, j, l, ls, r, rs)
				}
			}
		}
	}
	for _, source := range base.SourceView() {
		if source.IR.StatementCount() != baselineCount {
			t.Fatal("base IR changed")
		}
	}
}

func TestReprojectFilesFallsBackForMacrosAndRename(t *testing.T) {
	for _, tc := range []struct {
		source  string
		request Request
	}{
		{"#DEFINE ITEM 1\n@MAIN\n[IF A]\nPRINTL ITEM\n[ENDIF]\n", Request{}},
		{"@MAIN\n[IF A]\nPRINTL X\n[ENDIF]\n", Request{Rename: model.RenameTable{Entries: map[string]string{"X": "Y"}}}},
	} {
		file := model.SourceFile{ID: 1, Path: "main.erb", Text: tc.source}
		base, candidates, suppressed := preprocessProjectWithSuppressions(model.NewProject([]string{file.Path}, []model.SourceFile{file}), tc.request, nil)
		loaded := Result{Project: base, Candidates: candidates, Suppressions: suppressed, projection: &projectionContext{request: tc.request, candidateEnd: len(candidates)}}
		if _, ok := reprojectFiles(loaded, map[string]bool{"A": true}); ok {
			t.Fatalf("unsafe fast path: %q", tc.source)
		}
	}
}
