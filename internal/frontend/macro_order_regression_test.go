package frontend

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMacroExpansionBudgetAppliesAtUse(t *testing.T) {
	var header strings.Builder
	header.WriteString("#DEFINE MAC_0 0\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&header, "#DEFINE MAC_%d MAC_%d\n", i, i-1)
	}
	header.WriteString("#DEFINE UNUSED " + strings.TrimSuffix(strings.Repeat("MAC_0+", 101), "+") + "\n")
	for _, count := range []int{9, 10} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			body := "@MAIN\nIF " + strings.TrimSuffix(strings.Repeat("MAC_10+", count), "+") + "\nENDIF\n"
			sources := []model.SourceFile{
				{ID: 1, Path: macrosERH, Text: header.String(), Encoding: string(UTF8)},
				{ID: 2, Path: mainERB, Text: body, Encoding: string(UTF8)},
			}
			project := model.NewProject([]string{macrosERH, mainERB}, sources)
			_, candidates := preprocessProject(project, Request{Engine: "emuera-em"}, nil)
			if count == 9 && len(candidates) != 0 {
				t.Fatalf("99 expansions and unused definition: %#v", candidates)
			}
			if count == 10 && (len(candidates) != 1 || candidates[0].Code != "ERA144" || candidates[0].At.File != mainERB) {
				t.Fatalf("110 expansions: %#v", candidates)
			}
		})
	}
}

func TestMacroDefinitionsPreserveExpansionBudget(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		p := sourcePreprocessor{macros: map[string]string{}, unknownMacros: map[string]bool{}}
		for n := 0; n <= 104; n++ {
			index := n
			if reverse {
				index = 104 - n
			}
			value := "1"
			if index > 0 {
				value = fmt.Sprintf("USER_M%03d", index-1)
			}
			p.define(fmt.Sprintf("#DEFINE USER_M%03d %s", index, value), model.Location{})
		}
		if len(p.candidates) != 0 {
			t.Fatalf("reverse=%t: definitions = %#v", reverse, p.candidates)
		}
		got, cyclic, _ := ExpandMacros("PRINTV USER_M104", p.macros)
		if !cyclic {
			t.Fatalf("reverse=%t: chain exceeded budget without error: %q", reverse, got)
		}
		got, cyclic, _ = ExpandMacros("PRINTV USER_M099", p.macros)
		if cyclic || got != "PRINTV 1" {
			t.Fatalf("reverse=%t: 100-step chain = %q, cyclic=%t", reverse, got, cyclic)
		}
	}
}

func TestMacroDefinitionPropagatesUnknownReplacement(t *testing.T) {
	p := sourcePreprocessor{
		macros:        map[string]string{"KNOWN": "1"},
		unknownMacros: map[string]bool{"MAYBE": true},
	}
	p.define("#DEFINE ALIAS MAYBE", model.Location{})
	p.define("#DEFINE EXACT KNOWN", model.Location{})
	uncertain := p.uncertainMacroNames(model.DefaultSyntaxPolicy())
	if !uncertain["ALIAS"] || uncertain["EXACT"] || p.macros["EXACT"] != "KNOWN" {
		t.Fatalf("values=%v unknown=%v", p.macros, p.unknownMacros)
	}
}

func TestMacroDefinitionDoesNotCertifyUncertainCycle(t *testing.T) {
	p := sourcePreprocessor{
		macros:        map[string]string{},
		unknownMacros: map[string]bool{},
		request:       Request{Runtime: model.RuntimeSettings{Loaded: true, IgnoreCase: model.TriUnknown}},
	}
	for _, line := range []string{"#DEFINE USER_X user_y", "#DEFINE USER_Y USER_X", "#DEFINE USER_Z USER_X"} {
		p.define(line, model.Location{})
	}
	for _, candidate := range p.candidates {
		if candidate.Code == "ERA144" {
			t.Fatalf("uncertain cycle produced a definite diagnostic: %#v", p.candidates)
		}
	}
	if !p.uncertainMacroNames(requestSyntaxPolicy(p.request))["USER_Z"] {
		t.Fatalf("uncertain expansion became definite: %#v", p.unknownMacros)
	}
	definite := sourcePreprocessor{macros: map[string]string{}, unknownMacros: map[string]bool{}}
	for _, line := range []string{"#DEFINE USER_X USER_Y", "#DEFINE USER_Y USER_X", "#DEFINE USER_Z USER_X"} {
		definite.define(line, model.Location{})
	}
	if len(definite.candidates) != 0 {
		t.Fatalf("unused cycle = %#v", definite.candidates)
	}
	if _, cyclic, _ := ExpandMacros("IF USER_Z", definite.macros); !cyclic {
		t.Fatal("used cycle did not exceed the expansion budget")
	}
}

func TestMacroSourceEnvironmentIncludesDependencies(t *testing.T) {
	request := Request{}
	source := "#DEFINE OUT SOURCE\n[IF_FEATURE]\n#DEFINE CONDITIONAL 1\n[ENDIF]\n"
	full := macroEnvironment{
		values:  map[string]string{"SOURCE": "MIDDLE", "MIDDLE": "VALUE", "VALUE": "3", "UNUSED": "4"},
		unknown: map[string]bool{"FEATURE": true, "OTHER": true},
	}
	projected := macroEnvironmentForSource(source, request, full)
	for _, name := range []string{"SOURCE", "MIDDLE", "VALUE"} {
		if projected.values[name] != full.values[name] {
			t.Fatalf("dependency %q omitted: %#v", name, projected)
		}
	}
	if !projected.unknown["FEATURE"] || projected.unknown["OTHER"] || projected.values["UNUSED"] != "" {
		t.Fatalf("projected environment = %#v", projected)
	}
	file := model.SourceFile{Path: "source.erh", Text: source}
	fullReplay := replayMacroSource(file, source, request, full)
	projectedReplay := replayMacroSource(file, source, request, projected)
	if fullReplay.environment.values["OUT"] != "SOURCE" || projectedReplay.environment.values["OUT"] != "SOURCE" || fullReplay.environment.unknown["OUT"] != projectedReplay.environment.unknown["OUT"] {
		t.Fatalf("full=%#v projected=%#v", fullReplay.environment, projectedReplay.environment)
	}
	for _, replay := range []macroReplayResult{fullReplay, projectedReplay} {
		if got, cyclic, _ := ExpandMacros("PRINTV OUT", replay.environment.values); cyclic || got != "PRINTV 3" {
			t.Fatalf("replayed expansion = %q, cyclic=%t", got, cyclic)
		}
	}
}
