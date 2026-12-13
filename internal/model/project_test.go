package model

import "testing"

func TestProjectCopiesBuilderSlices(t *testing.T) {
	files := []string{"a.erb"}
	sources := []SourceFile{{ID: 1, Path: files[0], Text: "@A"}}
	project := NewProject(files, sources)
	files[0], sources[0].Path = "changed", "changed"
	if project.Files()[0] != "a.erb" || project.Sources()[0].Path != "a.erb" {
		t.Fatalf("project retained builder slices: %#v %#v", project.Files(), project.Sources())
	}
	project.Files()[0] = "mutated"
	project.Sources()[0].Path = "mutated"
	if project.Files()[0] != "a.erb" || project.Sources()[0].Path != "a.erb" {
		t.Fatal("project exposed mutable storage")
	}
}
