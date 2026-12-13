package model

import (
	"reflect"
	"testing"
)

func TestNormalizeAnalysisLevel(t *testing.T) {
	tests := []struct {
		input, want string
		ok          bool
	}{
		{"", AnalysisLevelFull, true},
		{"  MeDiUm ", AnalysisLevelMedium, true},
		{"minimal", AnalysisLevelMinimal, true},
		{"invalid", "", false},
	}
	for _, test := range tests {
		got, err := NormalizeAnalysisLevel(test.input)
		if (err == nil) != test.ok || got != test.want {
			t.Errorf("NormalizeAnalysisLevel(%q) = %q, %v; want %q, valid=%v", test.input, got, err, test.want, test.ok)
		}
	}
}

func TestAnalysisPolicyFor(t *testing.T) {
	tests := []struct {
		level string
		want  AnalysisPolicy
	}{
		{AnalysisLevelMinimal, AnalysisPolicy{Level: AnalysisLevelMinimal}},
		{AnalysisLevelLight, AnalysisPolicy{Level: AnalysisLevelLight, Semantic: true}},
		{AnalysisLevelMedium, AnalysisPolicy{Level: AnalysisLevelMedium, Semantic: true, LocalFlow: true}},
		{AnalysisLevelHeavy, AnalysisPolicy{Level: AnalysisLevelHeavy, Semantic: true, LocalFlow: true, Summaries: true}},
		{AnalysisLevelFull, AnalysisPolicy{Level: AnalysisLevelFull, Semantic: true, LocalFlow: true, Summaries: true, FormFixedPoint: true}},
		{"", AnalysisPolicy{Level: AnalysisLevelFull, Semantic: true, LocalFlow: true, Summaries: true, FormFixedPoint: true}},
		{"invalid", AnalysisPolicy{Level: AnalysisLevelFull, Semantic: true, LocalFlow: true, Summaries: true, FormFixedPoint: true}},
	}
	for _, test := range tests {
		if got := AnalysisPolicyFor(test.level); !reflect.DeepEqual(got, test.want) {
			t.Errorf("AnalysisPolicyFor(%q) = %#v, want %#v", test.level, got, test.want)
		}
	}
}

func TestAnalysisPolicyInfo(t *testing.T) {
	if got := AnalysisPolicyFor(AnalysisLevelFull).Info(); got != nil {
		t.Fatalf("full policy info = %#v, want nil", got)
	}
	got := AnalysisPolicyFor(AnalysisLevelMedium).Info()
	want := &AnalysisInfo{Level: AnalysisLevelMedium, Skipped: []string{"static-summaries", "form-fixed-point"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("medium policy info = %#v, want %#v", got, want)
	}
}

func TestAnalysisPolicyInfoRetainsIncompleteSourceMetadata(t *testing.T) {
	full := AnalysisPolicyFor(AnalysisLevelFull).InfoForSources(false)
	if full == nil || full.Level != AnalysisLevelFull || !full.IncompleteSources || len(full.Skipped) != 0 {
		t.Fatalf("full incomplete metadata = %#v", full)
	}
	medium := AnalysisPolicyFor(AnalysisLevelMedium).InfoForSources(false)
	wantMedium := &AnalysisInfo{Level: AnalysisLevelMedium, Skipped: []string{"static-summaries", "form-fixed-point"}, IncompleteSources: true}
	if !reflect.DeepEqual(medium, wantMedium) {
		t.Fatalf("medium incomplete metadata = %#v", medium)
	}
	if got := AnalysisPolicyFor(AnalysisLevelFull).InfoForSources(true); got != nil {
		t.Fatalf("complete full metadata = %#v, want nil", got)
	}
}
