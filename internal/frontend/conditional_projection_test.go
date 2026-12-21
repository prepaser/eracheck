package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func conditionalFiles(texts ...string) []proofsource.ConditionalFile {
	files := make([]proofsource.ConditionalFile, len(texts))
	for i, text := range texts {
		files[i] = proofsource.NewConditionalFile(text, false)
	}
	return files
}

type projectionReader struct{ files []model.SourceFile }

func (r projectionReader) FileCount() int            { return len(r.files) }
func (r projectionReader) FileIdentity(i int) string { return r.files[i].Path }
func (r projectionReader) FileLineCount(i int) int   { return len(r.files[i].Lines) }
func (r projectionReader) FileLine(i, j int) proofsource.Line {
	f := r.files[i]
	l := f.Lines[j]
	st := f.StatementAt(l.Statement)
	return proofsource.Line{ID: uint64(l.Statement), Line: l.Line, EndLine: l.EndLine, Text: st.Text, Active: l.Analyze, Ambiguous: l.Ambiguous, ConditionalDepth: l.ConditionalDepth, GuardRole: proofsource.GuardRole(l.GuardRole)}
}

type alteredProjectionReader struct {
	projectionReader
	file, line int
	text       string
}

func (r alteredProjectionReader) FileLine(file, line int) proofsource.Line {
	result := r.projectionReader.FileLine(file, line)
	if file == r.file && line == r.line {
		result.Text = r.text
	}
	return result
}

func TestConditionalProjectionsAuthenticate(t *testing.T) {
	raw := "@MAIN\n#DIM USER_K\n[IF A]\nUSER_K=1\n[IF B]\nUSER_K=2\n[ELSE]\nUSER_K=3\n[ENDIF]\nUSER_K=4\n[ELSE]\nUSER_K=5\n[ENDIF]\nRETURN\n"
	project := model.NewProject([]string{"main.erb"}, []model.SourceFile{{ID: 1, Path: "main.erb", Text: raw}}).WithSourcesComplete(true)
	request := Request{}
	base, candidates := preprocessProject(project, request, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{request: request, candidateEnd: len(candidates)}}
	choices, ok := ProjectionAssumptions(loaded, 4)
	if !ok || len(choices) != 4 {
		t.Fatalf("choices %v %v", choices, ok)
	}
	readers := make([]proofsource.Reader, 0, len(choices))
	for _, choice := range choices {
		result, ok := Reproject(loaded, choice)
		if !ok {
			t.Fatal("reproject")
		}
		readers = append(readers, projectionReader{result.Project.SourceView()})
	}
	if !proofsource.VerifyConditionalProjections(conditionalFiles(raw), choices, readers, false) {
		for i, r := range readers {
			for j := 0; j < r.FileLineCount(0); j++ {
				t.Logf("%d %+v", i, r.FileLine(0, j))
			}
		}
		t.Fatal("projection rejected")
	}
	if proofsource.VerifyConditionalProjections(conditionalFiles(raw), choices[:3], readers[:3], false) {
		t.Fatal("accepted incomplete choices")
	}
	changed := readers[0].(projectionReader)
	changed.files = append([]model.SourceFile(nil), changed.files...)
	changed.files[0].Lines = append([]model.SourceLine(nil), changed.files[0].Lines...)
	changed.files[0].Lines[3].Analyze = !changed.files[0].Lines[3].Analyze
	readers[0] = changed
	if proofsource.VerifyConditionalProjections(conditionalFiles(raw), choices, readers, false) {
		t.Fatal("accepted altered selection")
	}

}

func TestConditionalProjectionWithKnownHeaderMacro(t *testing.T) {
	header := "#DEFINE KNOWN 1\n"
	raw := "@MAIN\n[IF KNOWN]\nPRINTL known\n[ENDIF]\n[IF UNKNOWN]\nPRINTL one\n[ELSE]\nPRINTL two\n[ENDIF]\nRETURN\n"
	files := []model.SourceFile{{ID: 1, Path: "vars.erh", Text: header}, {ID: 2, Path: "main.erb", Text: raw}}
	project := model.NewProject([]string{"vars.erh", "main.erb"}, files).WithSourcesComplete(true)
	request := Request{}
	base, candidates := preprocessProject(project, request, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{request: request, candidateEnd: len(candidates)}}
	choices, ok := ProjectionAssumptions(loaded, 2)
	if !ok || len(choices) != 2 {
		t.Fatalf("choices %v %v", choices, ok)
	}
	var readers []proofsource.Reader
	for _, choice := range choices {
		result, ok := Reproject(loaded, choice)
		if !ok {
			t.Fatal("reproject")
		}
		readers = append(readers, projectionReader{result.Project.SourceView()})
	}
	if !proofsource.VerifyConditionalProjections(conditionalFiles(header, raw), choices, readers, false) {
		t.Fatal("known header rejected")
	}
}

func TestConditionalProjectionExpandedAndContinued(t *testing.T) {
	header := "#DIM GLOBAL USER_D,2\n#DEFINE BASE 1\n#DEFINE VALUE (BASE + 2)\n"
	raw := "@MAIN\n[IF FEATURE]\n{\nUSER_K=\nVALUE\n}\n[ELSE]\nUSER_K=0\n[ENDIF]\nPRINTV VALUE+1\nUSER_D:1=VALUE\nIF VALUE\nRETURN\nENDIF\n"
	files := []model.SourceFile{{ID: 1, Path: "vars.erh", Text: header}, {ID: 2, Path: "main.erb", Text: raw}}
	project := model.NewProject([]string{"vars.erh", "main.erb"}, files).WithSourcesComplete(true)
	request := Request{ExpressionPolicies: map[string]model.ExpressionPolicy{"PRINTV": {Mode: model.ExpressionEvaluationTopLevel}}}
	base, candidates := preprocessProject(project, request, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{request: request, candidateEnd: len(candidates)}}
	choices, ok := ProjectionAssumptions(loaded, 2)
	if !ok {
		t.Fatal("missing choices")
	}
	for _, choice := range choices {
		result, ok := Reproject(loaded, choice)
		if !ok {
			t.Fatal("reproject")
		}
		r := projectionReader{result.Project.SourceView()}
		if !proofsource.VerifyConditionalProjection(conditionalFiles(header, raw), choice, r, false) {
			for i := 0; i < r.FileLineCount(1); i++ {
				t.Logf("%+v", r.FileLine(1, i))
			}
			t.Fatalf("rejected choice %v", choice)
		}
		if choice["FEATURE"] {
			for i := 0; i < r.FileLineCount(1); i++ {
				line := r.FileLine(1, i)
				if line.Line == 3 {
					altered := alteredProjectionReader{projectionReader: r, file: 1, line: i, text: "USER_K=0"}
					if proofsource.VerifyConditionalProjection(conditionalFiles(header, raw), choice, altered, false) {
						t.Fatal("accepted altered expansion")
					}
				}
			}
		}
	}
}

func TestConditionalProjectionRenamedGuard(t *testing.T) {
	raw := "@MAIN\n[IF [[NAME]]]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n"
	request := Request{Rename: model.RenameTable{Entries: map[string]string{"NAME": "FLAG"}}}
	project := model.NewProject([]string{"main.erb"}, []model.SourceFile{{ID: 1, Path: "main.erb", Text: raw}}).WithSourcesComplete(true)
	base, candidates := preprocessProject(project, request, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{request: request, candidateEnd: len(candidates)}}
	names, ok := ProjectionNames(loaded)
	if !ok || len(names) != 1 || names[0] != "FLAG" {
		t.Fatalf("names = %v, valid = %v", names, ok)
	}
	result, ok := Reproject(loaded, map[string]bool{"FLAG": true})
	if !ok || !proofsource.VerifyConditionalProjection(conditionalFiles(request.Rename.Apply(raw)), map[string]bool{"FLAG": true}, projectionReader{result.Project.SourceView()}, false) {
		t.Fatal("renamed projection rejected")
	}
}

func TestConditionalProjectionGroups(t *testing.T) {
	texts := []string{
		"@FIRST\n[IF A]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n",
		"@SECOND\n[IF B]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n",
		"@THIRD\n[IF C]\nRETURN\n[ENDIF]\n[IF B]\nRETURN\n[ENDIF]\n",
	}
	files := make([]model.SourceFile, len(texts))
	paths := []string{"a.erb", "b.erb", "c.erb"}
	for i := range files {
		files[i] = model.SourceFile{ID: model.FileID(i + 1), Path: paths[i], Text: texts[i]}
	}
	project := model.NewProject(paths, files).WithSourcesComplete(true)
	base, candidates := preprocessProject(project, Request{}, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{candidateEnd: len(candidates)}}
	groups, ok := ProjectionGroups(loaded)
	if !ok || len(groups) != 2 || len(groups[0]) != 1 || len(groups[1]) != 2 {
		t.Fatalf("groups = %v, valid = %v", groups, ok)
	}
	choice := map[string]bool{"A": true}
	candidate, ok := Reproject(loaded, choice)
	if !ok {
		t.Fatal("reproject")
	}
	original := projectionReader{base.SourceView()}
	projected := projectionReader{candidate.Project.SourceView()}
	if !proofsource.VerifyConditionalGroup(conditionalFiles(texts...), choice, original, projected, false, " ") {
		t.Fatal("valid group rejected")
	}
	altered := alteredProjectionReader{projectionReader: projected, file: 1, line: 0, text: "@ALTERED"}
	if proofsource.VerifyConditionalGroup(conditionalFiles(texts...), choice, original, altered, false, " ") {
		t.Fatal("accepted altered unselected file")
	}
	if proofsource.VerifyConditionalGroup(conditionalFiles(texts...), map[string]bool{"B": true}, original, projected, false, " ") {
		t.Fatal("accepted incomplete group")
	}
}

func TestConditionalProjectionFunctionGroups(t *testing.T) {
	raw := "@FIRST\n[IF A]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n@SECOND\n[IF B]\nRETURN\n[ELSE]\nRETURN\n[ENDIF]\n"
	project := model.NewProject([]string{"main.erb"}, []model.SourceFile{{ID: 1, Path: "main.erb", Text: raw}}).WithSourcesComplete(true)
	base, candidates := preprocessProject(project, Request{}, nil)
	loaded := Result{Project: base, Candidates: candidates, projection: &projectionContext{candidateEnd: len(candidates)}}
	groups, ok := ProjectionUnitGroups(loaded)
	if !ok || len(groups) != 2 || len(groups[0].Names) != 1 || len(groups[1].Names) != 1 {
		t.Fatalf("groups=%+v valid=%t", groups, ok)
	}
	for _, v := range []bool{false, true} {
		choice := map[string]bool{"A": v}
		next, ok := Reproject(loaded, choice)
		if !ok {
			t.Fatal("reproject")
		}
		original, projected := projectionReader{base.SourceView()}, projectionReader{next.Project.SourceView()}
		if !proofsource.VerifyConditionalUnitGroup(conditionalFiles(raw), choice, original, projected, false, " ") {
			t.Fatalf("valid function group rejected for %t", v)
		}
		altered := alteredProjectionReader{projectionReader: projected, file: 0, line: 6, text: "@ALTERED"}
		if proofsource.VerifyConditionalUnitGroup(conditionalFiles(raw), choice, original, altered, false, " ") {
			t.Fatal("accepted altered unselected function")
		}
	}
}
