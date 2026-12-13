package frontend

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalState(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 1, Column: 1}
	var state ConditionalState
	if issues := state.Update("[IF_A]", "IF_A", at, map[string]bool{"A": false}); len(issues) != 0 {
		t.Fatalf("open issues = %#v", issues)
	}
	if state.Depth() != 1 || !state.Inactive(map[string]bool{"A": false}) {
		t.Fatalf("unexpected conditional state")
	}
	state.Update("[ELSE]", "ELSE", at, map[string]bool{"A": false})
	if state.Inactive(map[string]bool{"A": false}) {
		t.Fatal("else branch must be active")
	}
	state.Update("[ENDIF]", "ENDIF", at, map[string]bool{"A": false})
	if state.Depth() != 0 || len(state.Finish(at.File)) != 0 {
		t.Fatal("conditional state was not closed")
	}
}

func TestNestedConditionalOverridesAndRestoresParent(t *testing.T) {
	for _, outer := range []model.TriState{model.TriDisabled, model.TriUnknown, model.TriEnabled} {
		for _, inner := range []model.TriState{model.TriDisabled, model.TriUnknown, model.TriEnabled} {
			var state ConditionalState
			resolve := func(name string) model.TriState {
				if name == "OUTER" {
					return outer
				}
				return inner
			}
			state.UpdateResolved("[IF_OUTER]", "IF_OUTER", model.Location{}, resolve)
			state.UpdateResolved("[IF_INNER]", "IF_INNER", model.Location{}, resolve)
			if got := state.Current(); got != inner {
				t.Fatalf("outer=%v inner=%v: inner state=%v", outer, inner, got)
			}
			state.UpdateResolved("[ELSE]", "ELSE", model.Location{}, resolve)
			if got := state.Current(); got != conditionalNot(inner) {
				t.Fatalf("outer=%v inner=%v: else state=%v", outer, inner, got)
			}
			state.UpdateResolved("[ENDIF]", "ENDIF", model.Location{}, resolve)
			if got := state.Current(); got != outer {
				t.Fatalf("outer=%v inner=%v: restored state=%v", outer, inner, got)
			}
			state.UpdateResolved("[ENDIF]", "ENDIF", model.Location{}, resolve)
			if got := state.Current(); got != model.TriEnabled {
				t.Fatalf("outer=%v inner=%v: final state=%v", outer, inner, got)
			}
		}
	}
}

func TestConditionalGuardRestoresOriginalArm(t *testing.T) {
	var state ConditionalState
	resolve := func(string) model.TriState { return model.TriUnknown }
	update := func(line uint32, directive string) {
		t.Helper()
		if issues := state.UpdateResolved("["+directive+"]", directive, model.Location{Line: int(line)}, resolve); len(issues) != 0 {
			t.Fatalf("%s: %v", directive, issues)
		}
	}
	update(2, "IF_OUTER")
	outer := state.Guard()
	update(4, "IF_INNER")
	if got := state.Guard(); got.OpenLine != 4 || got.Arm != 0 {
		t.Fatalf("inner guard = %+v", got)
	}
	update(5, "ELSE")
	if got := state.Guard(); got.OpenLine != 4 || got.Arm != 1 {
		t.Fatalf("inner else guard = %+v", got)
	}
	update(6, "ENDIF")
	if got := state.Guard(); got != outer {
		t.Fatalf("restored guard = %+v, want %+v", got, outer)
	}
	update(7, "ELSE")
	if got := state.Guard(); got.OpenLine != 2 || got.Arm != 1 {
		t.Fatalf("outer else guard = %+v", got)
	}
	update(8, "ENDIF")
	if got := state.Guard(); got.OpenLine != 0 || got.State != model.TriEnabled {
		t.Fatalf("final guard = %+v", got)
	}
}

func TestGuardProjectionPreservesPhysicalDirectives(t *testing.T) {
	text := "@MAIN\n#DIM USER_K\n#DIM USER_N\n[IF FLAG]\n[IF_NDEBUG]\nUSER_K=0\n[ENDIF]\nUSER_N=1\n[ENDIF]\nRETURN\n"
	file, candidates := preprocessFixture(text, Request{Engine: "emuera-em"})
	if len(candidates) != 0 || len(file.GuardRegions) != 1 {
		t.Fatalf("guard regions = %v, candidates = %v", file.GuardRegions, candidates)
	}
	want := map[uint32]struct {
		text string
		role model.GuardRole
	}{4: {"[IF FLAG]", model.GuardAnchor}, 5: {"[IF_NDEBUG]", model.GuardOmit}, 6: {"USER_K=0", model.GuardDefinite}, 7: {"[ENDIF]", model.GuardOmit}, 8: {"USER_N=1", model.GuardOptional}, 9: {"[ENDIF]", model.GuardOmit}}
	for _, line := range file.Lines {
		if expected, ok := want[line.Line]; ok {
			statement := file.StatementAt(line.Statement)
			if statement.Text != expected.text || line.GuardRole != expected.role {
				t.Fatalf("line %d: source %q, role %d; want %q, %d", line.Line, statement.Text, line.GuardRole, expected.text, expected.role)
			}
			delete(want, line.Line)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing projected lines: %v", want)
	}
}

func TestRuntimeEndifDoesNotCloseEmptyPreprocessorBranch(t *testing.T) {
	text := "@MAIN\n[IF_NDEBUG]\n[IF OTHER]\nENDIF\n[ENDIF]\n[ENDIF]\nRETURN\n"
	file, _ := preprocessFixture(text, Request{Engine: "emuera-em"})
	for _, line := range file.Lines {
		if line.Line == 4 {
			if !line.Analyze || file.StatementAt(line.Statement).Text != "ENDIF" {
				t.Fatalf("runtime ENDIF was removed: %+v", line)
			}
			return
		}
	}
	t.Fatal("runtime ENDIF was not retained")
}

func TestRepeatedConditionalBranchConsumesMatch(t *testing.T) {
	for _, invalid := range []string{"ELSE", "ELSEIF_EXTRA"} {
		t.Run(invalid, func(t *testing.T) {
			var state ConditionalState
			defines := map[string]bool{"INNER": true}
			for _, directive := range []string{"IF_OUTER", "IF_INNER", "ELSE"} {
				if issues := state.Update("["+directive+"]", directive, model.Location{}, defines); len(issues) != 0 {
					t.Fatalf("%s: %+v", directive, issues)
				}
			}
			if issues := state.Update("["+invalid+"]", invalid, model.Location{}, defines); len(issues) != 1 || issues[0].Code != "ERA145" {
				t.Fatalf("repeated branch: %+v", issues)
			}
			if issues := state.Update("[ENDIF]", "ENDIF", model.Location{}, defines); len(issues) != 0 || state.Current() != model.TriDisabled {
				t.Fatalf("first ENDIF: state=%v issues=%+v", state.Current(), issues)
			}
			if issues := state.Update("[ENDIF]", "ENDIF", model.Location{}, defines); len(issues) != 1 || state.Current() != model.TriDisabled {
				t.Fatalf("second ENDIF: state=%v issues=%+v", state.Current(), issues)
			}
			if issues := state.Finish("test.erb"); len(issues) != 0 {
				t.Fatalf("match stack was closed: %+v", issues)
			}
		})
	}
}

func TestConditionalBranchWithoutOpening(t *testing.T) {
	for _, directive := range []string{"ELSE", "ELSEIF_DEBUG", "ELSEIF_UNKNOWN"} {
		var state ConditionalState
		issues := state.Update("["+directive+"]", directive, model.Location{}, nil)
		if len(issues) != 1 || issues[0].Code != "ERA145" || state.Depth() != 0 {
			t.Fatalf("%s: issues=%v depth=%d", directive, issues, state.Depth())
		}
	}
}

func TestSkipState(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 1, Column: 1}
	var state SkipState
	if skip, issues := state.Consume("[SKIPSTART]", "SKIPSTART", at); !skip || len(issues) != 0 {
		t.Fatalf("start = %v, %#v", skip, issues)
	}
	if skip, issues := state.Consume("PRINT 1", "PRINT", at); !skip || len(issues) != 1 || issues[0].Code != "ERA201" {
		t.Fatalf("body = %v, %#v", skip, issues)
	}
	if issues := state.Finish(); len(issues) != 1 || issues[0].Code != "ERA029" {
		t.Fatalf("finish = %#v", issues)
	}
}

func TestSkipStateDoesNotCloseAcrossConditionalDepth(t *testing.T) {
	at := model.Location{File: "test.erb", Line: 1, Column: 1}
	var state SkipState
	if skip, issues := state.ConsumeWithSyntax("[SKIPSTART]", "SKIPSTART", at, false, 2); !skip || len(issues) != 0 {
		t.Fatalf("start = %v, %#v", skip, issues)
	}
	if skip, issues := state.ConsumeWithSyntax("[SKIPEND]", "SKIPEND", at, false, 3); !skip || len(issues) != 1 || issues[0].Code != "ERA028" || !state.Active() {
		t.Fatalf("mismatched end = %v, %#v, active=%v", skip, issues, state.Active())
	}
	if skip, issues := state.ConsumeWithSyntax("[SKIPEND]", "SKIPEND", at, false, 2); !skip || len(issues) != 0 || state.Active() {
		t.Fatalf("matching end = %v, %#v, active=%v", skip, issues, state.Active())
	}
}

func TestPreprocessorValidation(t *testing.T) {
	statement := model.ParseStatement("[IF DEBUG]")
	if code, _ := PreprocessorError(statement.Text, statement); code != "" {
		t.Fatalf("valid conditional code = %s", code)
	}
	normalized := NormalizeConditionalDirective(statement)
	if normalized.Command != "IF_DEBUG" {
		t.Fatalf("normalized command = %s", normalized.Command)
	}
	if code, _ := PreprocessorError("[ELSE ARG]", model.ParseStatement("[ELSE ARG]")); code != "ERA040" {
		t.Fatalf("ELSE argument code = %s", code)
	}
	if code, _ := SharpDirectiveError("PRINT 1", "PRINT", false, true); code != "ERA044" {
		t.Fatalf("ERH source code = %s", code)
	}
	if code, _, apply := ValidatePreprocessorDirective("[IF DEBUG] trailing", model.ParseStatement("[IF DEBUG] trailing")); code != "ERA041" || !apply {
		t.Fatalf("trailing conditional = %q, apply=%v", code, apply)
	}
	validation := ValidatePreprocessorDirectiveDetailed("[IF DEBUG] trailing", model.ParseStatement("[IF DEBUG] trailing"), model.DefaultSyntaxPolicy())
	if validation.Source != "[IF DEBUG]" || validation.Statement.Command != "IF" || !validation.Apply {
		t.Fatalf("canonical conditional = %#v", validation)
	}
	validation = ValidatePreprocessorDirectiveDetailed("[IF FEATURE", model.ParseStatement("[IF FEATURE"), model.DefaultSyntaxPolicy())
	if validation.Code != "ERA041" || !validation.Apply || validation.Source != "[IF FEATURE]" || validation.Statement.Command != "IF" {
		t.Fatalf("recoverable malformed conditional = %#v", validation)
	}
	if code, _ := SharpDirectiveError("#FUNCTION NAME", "#FUNCTION", false, true); code != "ERA044" {
		t.Fatalf("ERH function prototype code = %s", code)
	}
	if code, _ := SharpDirectiveError("#FUNCTION NAME EXTRA", "#FUNCTION", false, true); code != "ERA044" {
		t.Fatalf("ERH function trailing code = %s", code)
	}
	if code, _ := SharpDirectiveTrailingWarning("#SINGLE EXTRA", "#SINGLE", true, false); code != "ERA043" {
		t.Fatalf("sharp trailing code = %s", code)
	}
	if code, _ := SharpDirectiveTrailingWarning("#DIM NAME EXTRA", "#DIM", true, false); code != "" {
		t.Fatalf("DIM trailing code = %s", code)
	}
	for _, test := range []struct {
		directive string
		want      string
	}{
		{"IF", "[IF FEATURE]"},
		{"ELSEIF", "[ELSEIF FEATURE]"},
	} {
		line := "[" + test.directive + " FEATURE EXTRA]"
		validation := ValidatePreprocessorDirectiveDetailed(line, model.ParseStatement(line), model.DefaultSyntaxPolicy())
		if validation.Code != "ERA040" || !validation.Apply || validation.Source != test.want || validation.Statement.Operands != "FEATURE" {
			t.Fatalf("recoverable extra argument %q = %#v", line, validation)
		}
	}
	for _, line := range []string{"[IF DEBUG] ", "[IF DEBUG]; comment"} {
		validation := ValidatePreprocessorDirectiveDetailed(line, model.ParseStatement(line), model.DefaultSyntaxPolicy())
		if validation.Code != "ERA041" || !validation.Apply {
			t.Fatalf("trailing preprocessor text %q = %#v", line, validation)
		}
	}
}

func TestRecoverableConditionalArgumentsUpdateState(t *testing.T) {
	for _, test := range []struct {
		name    string
		enabled bool
		analyze bool
	}{
		{name: "disabled", enabled: false, analyze: false},
		{name: "enabled", enabled: true, analyze: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			file, candidates := preprocessFixture("@MAIN\n[IF ENABLED EXTRA]\nCALL MISSING\n[ENDIF]\nRETURN\n", Request{
				Defines: map[string]bool{"ENABLED": test.enabled},
			})
			if len(candidates) != 1 || candidates[0].Code != "ERA040" {
				t.Fatalf("candidates = %#v", candidates)
			}
			if file.Lines[2].Analyze != test.analyze || len(file.Functions) != 1 {
				t.Fatalf("lines = %#v, functions = %#v", file.Lines, file.Functions)
			}
		})
	}
}
