package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckStructureReportsOnlyUnambiguousAnnotations(t *testing.T) {
	tests := []struct {
		name   string
		source string
		want   []string
	}{
		{name: "orphan branch", source: "@MAIN\nELSE\n", want: []string{"ERA020"}},
		{name: "orphan closer", source: "@MAIN\nENDIF\n", want: []string{"ERA022"}},
		{name: "unclosed block", source: "@MAIN\nIF 1\n", want: []string{"ERA023"}},
		{name: "unclosed for", source: "@MAIN\nFOR I,0,2\n", want: []string{"ERA023"}},
		{name: "unclosed repeat", source: "@MAIN\nREPEAT 2\n", want: []string{"ERA023"}},
		{name: "unclosed while", source: "@MAIN\nWHILE 1\n", want: []string{"ERA023"}},
		{name: "unclosed do", source: "@MAIN\nDO\n", want: []string{"ERA023"}},
		{name: "unclosed select", source: "@MAIN\nSELECTCASE 1\n", want: []string{"ERA023"}},
		{name: "orphan case", source: "@MAIN\nCASE 1\n", want: []string{"ERA024"}},
		{name: "outside function", source: "PRINTL text\n", want: nil},
		{name: "valid block", source: "@MAIN\nIF 1\nENDIF\n", want: nil},
		{name: "conditional before function", source: "[IF_A]\n; unknown branch\n[ENDIF]\n@MAIN\nELSE\n", want: []string{"ERA020"}},
		{name: "unsupported previous function", source: "@FIRST\nPRINTDATA\nDATA text\nENDDATA\n@MAIN\nELSE\n", want: []string{"ERA020"}},
		{name: "paired unsupported block preserves following check", source: "@MAIN\nPRINTDATA\nIF 1\nENDIF\nENDDATA\nELSE\n", want: []string{"ERA020"}},
		{name: "paired data block preserves following check", source: "@MAIN\nPRINTDATA\nDATA text\nENDDATA\nELSE\n", want: []string{"ERA020"}},
		{name: "paired data block preserves preceding check", source: "@MAIN\nELSE\nPRINTDATA\nDATA text\nENDDATA\n", want: []string{"ERA020"}},
		{name: "paired data block preserves unclosed following block", source: "@MAIN\nPRINTDATA\nDATA text\nENDDATA\nIF 1\n", want: []string{"ERA023"}},
		{name: "malformed data remains conservative", source: "@MAIN\nPRINTDATA\nDATA text\nELSE\n", want: nil},
		{name: "invalid control opener suppresses cascade", source: "@MAIN\nIF (1\nELSE\nENDIF\n", want: nil},
		{name: "nested data list preserves following check", source: "@MAIN\nPRINTDATA\nDATALIST\nDATA text\nENDLIST\nENDDATA\nELSE\n", want: []string{"ERA020"}},
		{name: "paired noskip preserves following check", source: "@MAIN\nNOSKIP\nPRINTL text\nENDNOSKIP\nELSE\n", want: []string{"ERA020"}},
		{name: "paired catch preserves following check", source: "@MAIN\nTRYCCALL TARGET\nCATCH\nENDCATCH\nELSE\n", want: []string{"ERA020"}},
		{name: "crossing unsupported block stays conservative", source: "@MAIN\nPRINTDATA\nIF 1\nENDDATA\nENDIF\nELSE\n", want: nil},
		{name: "recovered outer block keeps nested unsupported region conservative", source: "@MAIN\nIF 1\nPRINTDATA\nDATA text\nENDDATA\n", want: nil},
		{name: "conditional function", source: "@MAIN\n[IF_A]\nIF 1\n[ENDIF]\n", want: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file := model.SourceFile{ID: 1, Path: mainERB, Text: test.source, Encoding: string(UTF8)}
			project := model.NewProject([]string{file.Path}, []model.SourceFile{file})
			project, _ = preprocessProject(project, Request{}, nil)
			candidates := CheckStructure(project, false)
			if len(candidates) != len(test.want) {
				t.Fatalf("candidates = %#v, want codes %v", candidates, test.want)
			}
			for i, code := range test.want {
				if candidates[i].Code != code {
					t.Fatalf("candidate %d = %#v, want %s", i, candidates[i], code)
				}
			}
		})
	}
}

func TestCheckStructureRespectsExactCommandNames(t *testing.T) {
	source := model.SourceFile{ID: 1, Path: mainERB, Text: "@MAIN\nfor I,1,2,0\nRETURN\n", Encoding: string(UTF8)}
	project := model.NewProject([]string{source.Path}, []model.SourceFile{source})
	project, _ = preprocessProject(project, Request{Runtime: RuntimeConfig{
		Loaded: true, IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriEnabled,
	}}, nil)
	if candidates := CheckStructure(project, false); len(candidates) != 0 {
		t.Fatalf("exact lowercase command produced structural diagnostics: %#v", candidates)
	}
}

func TestStatementRangesMatchUnion(t *testing.T) {
	for a := model.StatementID(1); a <= 5; a++ {
		for b := a; b <= 6; b++ {
			for c := a; c <= 7; c++ {
				for d := c; d <= 8; d++ {
					var ranges statementRanges
					ranges.add(statementRange{a, b})
					ranges.add(statementRange{c, d})
					for id := model.StatementID(0); id <= 9; id++ {
						want := id >= a && id <= b || id >= c && id <= d
						if ranges.contains(id) != want {
							t.Fatalf("%v at %d: want %v", ranges, id, want)
						}
					}
				}
			}
		}
	}
	var ranges statementRanges
	ranges.add(statementRange{1, ^model.StatementID(0)})
	ranges.add(statementRange{2, 3})
	if !ranges.contains(^model.StatementID(0)) || ranges.contains(0) {
		t.Fatalf("overflow boundary: %v", ranges)
	}
}
