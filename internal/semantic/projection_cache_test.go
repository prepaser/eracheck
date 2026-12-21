package semantic

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/flow"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestProjectionCacheMatchesWholeProject(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"a.erb": "@USER_A\n#DIM USER_X\nUSER_X=1\n[IF FLAG]\nUSER_X=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n",
		"b.erb": "@USER_B\n#DIM USER_Y\nUSER_Y=1\n[IF OTHER]\nUSER_Y=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n",
		"c.erb": "@USER_C\n#DIM USER_Z\nUSER_Z=0\nUSER_Z=USER_Z && XML_REPLACE(\"missing\", \"[\")\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	facts := loaded.Project.LoaderFacts()
	facts.RepeatedSources = map[string]int{"unrelated.erb": 1}
	loaded.Project = loaded.Project.WithLoaderFacts(facts)
	baseline := Analyze(loaded.Project, config)
	cache := NewProjectionCache(loaded.Project, config, baseline)
	if cache == nil {
		t.Fatal("independent files not cached")
	}
	if _, err := flow.AnalyzeProject(root, loaded.Project, &baseline, config); err != nil {
		t.Fatal(err)
	}
	for _, value := range []bool{true, false, true} {
		projected, ok := frontend.Reproject(loaded, map[string]bool{"FLAG": value})
		if !ok {
			t.Fatal("projection failed")
		}
		got, checked, reused, ok := cache.Analyze(projected.Project)
		if !ok || checked != 0 || reused != 3 {
			t.Fatalf("checked=%d reused=%d ok=%v", checked, reused, ok)
		}
		want := Analyze(projected.Project, config)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("value=%t cached=%#v full=%#v", value, got, want)
		}
		if _, err := flow.AnalyzeProject(root, projected.Project, &got, config); err != nil {
			t.Fatal(err)
		}
	}
	facts.RepeatedSources["unrelated.erb"] = 2
	if _, _, _, ok := cache.Analyze(loaded.Project); ok {
		t.Fatal("mutated loader facts accepted")
	}
}

func TestProjectionCacheRebindsFunctionsInSameFile(t *testing.T) {
	root := t.TempDir()
	source := "@USER_A\n#DIM USER_X\nUSER_X=1\n[IF FLAG]\nUSER_X=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n" +
		"@USER_B\n#DIM USER_Y\nUSER_Y=1\n[IF OTHER]\nUSER_Y=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Y\nRETURN\n" +
		"@USER_C\n#DIM USER_Z\nUSER_Z=3\nLOCALS = text(1) {ABS(USER_Z)}\nCALLFORM %ARGS%, USER_Z\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	baseline := Analyze(loaded.Project, config)
	cache := NewProjectionCache(loaded.Project, config, baseline)
	if cache == nil {
		t.Fatal("independent functions not cached")
	}
	for _, choice := range []map[string]bool{{"FLAG": true}, {"FLAG": false}, {"FLAG": true, "OTHER": false}} {
		projected, ok := frontend.Reproject(loaded, choice)
		if !ok {
			t.Fatal("projection failed")
		}
		got, checked, reused, ok := cache.Analyze(projected.Project)
		if !ok || checked != 0 || reused != 3 {
			t.Fatalf("choice=%v checked=%d reused=%d ok=%v", choice, checked, reused, ok)
		}
		want := Analyze(projected.Project, config)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("choice=%v cached=%#v full=%#v", choice, got, want)
		}
	}
}

func TestProjectionCacheRebindsMultipleFiles(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"A", "B", "C", "D"} {
		src := "@USER_" + name + "\n#DIM USER_X\nUSER_X=1\n[IF FLAG" + name + "]\nUSER_X=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n"
		if err := os.WriteFile(filepath.Join(root, name+".erb"), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	cache := NewProjectionCache(loaded.Project, config, Analyze(loaded.Project, config))
	if cache == nil {
		t.Fatal("independent functions not cached")
	}
	for _, choice := range []map[string]bool{{"FLAGA": false, "FLAGB": false, "FLAGC": false, "FLAGD": false}, {"FLAGA": true, "FLAGB": false, "FLAGC": true, "FLAGD": false}, {"FLAGA": true, "FLAGB": true, "FLAGC": true, "FLAGD": true}} {
		next, ok := frontend.Reproject(loaded, choice)
		if !ok {
			t.Fatal("projection failed")
		}
		got, checked, reused, ok := cache.Analyze(next.Project)
		if !ok || checked != 0 || reused != 4 {
			t.Fatalf("choice=%v checked=%d reused=%d ok=%v", choice, checked, reused, ok)
		}
		if want := Analyze(next.Project, config); !reflect.DeepEqual(got, want) {
			t.Fatalf("choice %v semantic mismatch", choice)
		}
	}
}

func TestProjectionCacheRejectsForgedScalarOperand(t *testing.T) {
	root := t.TempDir()
	source := "@USER_A\n#DIM USER_X\n[IF FLAG]\nUSER_X=1\n[ENDIF]\nRETURN\n@USER_B\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
	if err != nil {
		t.Fatal(err)
	}
	cache := NewProjectionCache(loaded.Project, config, Analyze(loaded.Project, config))
	if cache == nil {
		t.Fatal("fixture not cached")
	}
	projected, ok := frontend.Reproject(loaded, map[string]bool{"FLAG": true})
	if !ok {
		t.Fatal("projection failed")
	}
	files := append([]model.SourceFile(nil), projected.Project.SourceView()...)
	files[0].Lines = append([]model.SourceLine(nil), files[0].Lines...)
	builder := model.ForkIRBuilder(files[0].IR)
	for i, line := range files[0].Lines {
		if line.Line != 4 {
			continue
		}
		record, _ := files[0].IR.Statement(line.Statement)
		detail, _ := files[0].IR.StatementDetail(record.Detail)
		assignment, _ := files[0].IR.Assignment(detail.Assignment)
		assignment.Target = assignment.Value
		detail.Assignment = builder.AddAssignment(assignment)
		record.Detail = builder.AddStatementDetail(detail)
		files[0].Lines[i].Statement = builder.AddStatement(record)
	}
	files[0].IR = builder.Reader()
	forged := projected.Project.WithFrontend(files, projected.Project.MacroView())
	if _, _, _, ok := cache.Analyze(forged); ok {
		t.Fatal("forged assignment accepted")
	}
	files = append([]model.SourceFile(nil), projected.Project.SourceView()...)
	files[0].Lines = append([]model.SourceLine(nil), files[0].Lines...)
	builder = model.ForkIRBuilder(files[0].IR)
	for i, line := range files[0].Lines {
		if line.Line != 3 {
			continue
		}
		record, _ := files[0].IR.Statement(line.Statement)
		record.Text = builder.OwnedText("[IF OTHER]")
		files[0].Lines[i].Statement = builder.AddStatement(record)
	}
	files[0].IR = builder.Reader()
	forged = projected.Project.WithFrontend(files, projected.Project.MacroView())
	if _, _, _, ok := cache.Analyze(forged); ok {
		t.Fatal("forged guard accepted")
	}
}

func TestProjectionCachePreservesGlobalHeader(t *testing.T) {
	root := t.TempDir()
	for name, source := range map[string]string{
		"vars.erh": "#DIM USER_G,3\n#DIM GLOBAL USER_H\n",
		"a.erb":    "@USER_A\n#DIM USER_X\nUSER_X=1\n[IF FLAG]\nUSER_X=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_X\nRETURN\n",
		"b.erb":    "@USER_B\nRETURN\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := frontend.ResolveConfig(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	load := func() frontend.Result {
		result, e := frontend.Analyze(frontend.Request{Root: root, Engine: config.Engine, CaptureProjections: true, TypedOperands: contracts.TypedOperandCommands(), FlowTypedOperands: contracts.FlowTypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()})
		if e != nil {
			t.Fatal(e)
		}
		return result
	}
	loaded := load()
	cache := NewProjectionCache(loaded.Project, config, Analyze(loaded.Project, config))
	if cache == nil {
		t.Fatal("static global declarations not cached")
	}
	for _, value := range []bool{true, false} {
		next, ok := frontend.Reproject(loaded, map[string]bool{"FLAG": value})
		if !ok {
			t.Fatal("projection failed")
		}
		got, checked, reused, ok := cache.Analyze(next.Project)
		if !ok || checked != 0 || reused != 2 {
			t.Fatalf("checked=%d reused=%d ok=%v", checked, reused, ok)
		}
		if want := Analyze(next.Project, config); !reflect.DeepEqual(got, want) {
			t.Fatalf("header results differ: got=%+v want=%+v", got, want)
		}
	}
}
