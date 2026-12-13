package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

const (
	testMapIDStateFact     = "$STATE:MAP:id"
	testMapStateFact       = "$STATE:MAP:m"
	testDataTableStateFact = "$STATE:DT:d"
	testArrayValues0       = "$ARRAY:VALUES:0"
	testArrayValues1       = "$ARRAY:VALUES:1"
)

func certifiedEffectSummary(summary flowcall.Summary) flowcall.Summary {
	const certifiedEffects = 1<<0 | 1<<1 | 1<<2 | 1<<8
	summary.Certified |= certifiedEffects
	return summary
}

func effectInvocation(target string, args ...string) flowcall.SummaryInvocation {
	arena := flowir.NewExprArena()
	actuals := make([]flowir.ActualIR, len(args))
	for index, raw := range args {
		operand := flowir.NewOperandIRIn(arena, raw)
		actuals[index] = flowir.ActualIR{Value: ClassifyActual(operand), Parsed: operand.Parsed}
	}
	return flowcall.InvocationWithActuals(target, args, actuals, false, false)
}

func transferEffectStatement(source string, in flowvalue.Env, effects map[string]flowcall.Summary, invocations []flowcall.SummaryInvocation) flowvalue.Env {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
	return TransferAbstractIRWithAuthority(ir, in, effects, invocations, nil, false, false, nil)
}

func TestFunctionEffectsInvalidateOnlyWrittenFacts(t *testing.T) {
	in := flowvalue.Env{
		"LOCAL": flowvalue.Constant(1), "GLOBAL": flowvalue.Constant(2), "OTHER": flowvalue.Constant(3),
		"REFARG": flowvalue.Constant(4), "$ARRAY:REFARG:0": flowvalue.Constant(5), testMapIDStateFact: flowvalue.Constant(1),
	}
	summary := certifiedEffectSummary(flowcall.Summary{
		Globals: map[string]bool{"GLOBAL": true}, RefParams: map[int]bool{0: true},
	})
	out := transferEffectStatement("CALL MUTATE(REFARG)", in, map[string]flowcall.Summary{"MUTATE": summary}, []flowcall.SummaryInvocation{effectInvocation("MUTATE", "REFARG")})
	for _, name := range []string{"GLOBAL", "REFARG", "$ARRAY:REFARG:0"} {
		if _, ok := out[name]; ok {
			t.Errorf("written fact %s survived: %#v", name, out)
		}
	}
	for _, name := range []string{"LOCAL", "OTHER", testMapIDStateFact} {
		if !out[name].IsConstant() {
			t.Errorf("unrelated fact %s was discarded: %#v", name, out)
		}
	}
}

func TestUnknownFunctionEffectsRetainConservativeInvalidation(t *testing.T) {
	in := flowvalue.Env{"LOCAL": flowvalue.Constant(1), "$FUNC:F": flowvalue.Constant(1)}
	summary := flowcall.Summary{}
	flowcall.SummaryMarkUnknown(&summary)
	out := transferEffectStatement("CALL F", in, map[string]flowcall.Summary{"F": certifiedEffectSummary(summary)}, []flowcall.SummaryInvocation{{Target: "F"}})
	if _, ok := out["LOCAL"]; ok || !out["$FUNC:F"].IsConstant() {
		t.Fatalf("out = %#v", out)
	}
}

func TestConstantArrayElementEffectsPreserveSiblings(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":0": true}}})
	in := flowvalue.Env{testArrayValues0: flowvalue.Constant(1), testArrayValues1: flowvalue.Constant(2)}
	out := transferEffectStatement("CALL F(VALUES:1)", in, map[string]flowcall.Summary{"F": summary}, []flowcall.SummaryInvocation{effectInvocation("F", "VALUES:1")})
	if _, ok := out[testArrayValues0]; ok {
		t.Fatalf("written element survived: %#v", out)
	}
	if value := out[testArrayValues1]; !value.IsConstant() || value.Min != 2 {
		t.Fatalf("sibling element was discarded: %#v", out)
	}
}

func TestIndexedRefActualInvalidatesWholeArray(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}})
	in := flowvalue.Env{testArrayValues0: flowvalue.Constant(1), testArrayValues1: flowvalue.Constant(2)}
	out := transferEffectStatement("CALL F(VALUES:0)", in, map[string]flowcall.Summary{"F": summary}, []flowcall.SummaryInvocation{effectInvocation("F", "VALUES:0")})
	if _, ok := out[testArrayValues0]; ok {
		t.Fatalf("written element survived: %#v", out)
	}
	if _, ok := out[testArrayValues1]; ok {
		t.Fatalf("whole-array write retained sibling element: %#v", out)
	}
}

func TestDynamicIndexedRefActualInvalidatesWholeArray(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}})
	in := flowvalue.Env{testArrayValues0: flowvalue.Constant(1), testArrayValues1: flowvalue.Constant(2)}
	out := transferEffectStatement("CALL F(VALUES:INDEX)", in, map[string]flowcall.Summary{"F": summary}, []flowcall.SummaryInvocation{effectInvocation("F", "VALUES:INDEX")})
	if _, ok := out[testArrayValues0]; ok {
		t.Fatalf("dynamic write retained first element: %#v", out)
	}
	if _, ok := out[testArrayValues1]; ok {
		t.Fatalf("dynamic write retained second element: %#v", out)
	}
}

func TestFunctionEffectRestoresProvenElementValues(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":1": true}},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":1": flowvalue.Constant(7)}},
		CertifiedPost:    flowcall.PostValueCertification{RefElements: map[int]map[string]bool{0: {":1": true}}},
	})
	out := flowvalue.Env{"$ARRAY:VALUE:1": flowvalue.Constant(0), "$ARRAY:VALUE:2": flowvalue.Constant(2)}
	applyFunctionEffect(out, summary, effectInvocation("SET", "VALUE"))
	if got := out["$ARRAY:VALUE:1"]; !got.IsConstant() || got.Min != 7 {
		t.Fatalf("restored value = %#v", got)
	}
	if got := out["$ARRAY:VALUE:2"]; !got.IsConstant() || got.Min != 2 {
		t.Fatalf("unrelated value = %#v", got)
	}
}

func TestFunctionEffectRefElementZeroAliasesBareFact(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":0": true}},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":0": flowvalue.Constant(7)}},
		CertifiedPost:    flowcall.PostValueCertification{RefElements: map[int]map[string]bool{0: {":0": true}}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(0), "$ARRAY:VALUE:0": flowvalue.Constant(0)}
	applyFunctionEffect(out, summary, effectInvocation("SET", "VALUE"))
	if value := out["VALUE"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("bare element-zero alias was not restored: %#v", out)
	}
	if value := out["$ARRAY:VALUE:0"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("element-zero aliases were not restored: %#v", out)
	}
}

func TestFunctionEffectRefWholeArrayRestoresZeroAlias(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}, RefValues: map[int]flowvalue.Value{0: flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{0: true}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(0)}
	actual := effectInvocation("SET", "VALUE")
	actual.Actuals[0].ArrayRank = 1
	applyFunctionEffect(out, summary, actual)
	if value := out["$ARRAY:VALUE:0"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("whole REF array zero alias was not restored: %#v", out)
	}
}

func TestFunctionEffectRefWholeScalarDoesNotInventArrayAlias(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}, RefValues: map[int]flowvalue.Value{0: flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{0: true}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(0)}
	applyFunctionEffect(out, summary, effectInvocation("SET", "VALUE"))
	if _, exists := out["$ARRAY:VALUE:0"]; exists {
		t.Fatalf("scalar REF invented an array alias: %#v", out)
	}
}

func TestFunctionEffectRefWholeRankTwoDoesNotUseRankOneAlias(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}, RefValues: map[int]flowvalue.Value{0: flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{0: true}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(0)}
	actual := effectInvocation("SET", "VALUE")
	actual.Actuals[0].ArrayRank = 2
	applyFunctionEffect(out, summary, actual)
	if _, exists := out["$ARRAY:VALUE:0"]; exists {
		t.Fatalf("rank-two REF invented a rank-one alias: %#v", out)
	}
}

func TestFunctionEffectGlobalElementAliases(t *testing.T) {
	for _, test := range []struct {
		name, target string
		state        flowvalue.Env
		aliases      []string
	}{
		{name: "global", target: "$ARRAY:GLOBAL:0", state: flowvalue.Env{"GLOBAL": flowvalue.Constant(1), "$ARRAY:GLOBAL:0": flowvalue.Constant(1)}, aliases: []string{"GLOBAL", "$ARRAY:GLOBAL:0"}},
		{name: "character", target: "$ARRAY:CFLAG:0:0", state: flowvalue.Env{"TARGET": flowvalue.Constant(0), "$ARRAY:CFLAG:0": flowvalue.Constant(1), "$ARRAY:CFLAG:0:0": flowvalue.Constant(1)}, aliases: []string{"$ARRAY:CFLAG:0", "$ARRAY:CFLAG:0:0"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			summary := certifiedEffectSummary(flowcall.Summary{
				GlobalElements: map[string]bool{test.target: true}, GlobalValues: map[string]flowvalue.Value{test.target: flowvalue.Constant(7)},
				CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{test.target: true}},
			})
			applyFunctionEffect(test.state, summary, flowcall.SummaryInvocation{})
			for _, name := range test.aliases {
				value, ok := test.state[name]
				if !ok || !value.IsConstant() || value.Min != 7 {
					t.Fatalf("%s = %#v", name, value)
				}
			}
		})
	}
}

func TestFunctionEffectCharacterAliasWithUnknownTarget(t *testing.T) {
	state := flowvalue.Env{"$ARRAY:CFLAG:0": flowvalue.Constant(1), "$ARRAY:CFLAG:0:0": flowvalue.Constant(1), "$ARRAY:CFLAG:1:0": flowvalue.Constant(1)}
	summary := certifiedEffectSummary(flowcall.Summary{
		GlobalElements: map[string]bool{"$ARRAY:CFLAG:0": true}, GlobalValues: map[string]flowvalue.Value{"$ARRAY:CFLAG:0": flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{"$ARRAY:CFLAG:0": true}},
	})
	applyFunctionEffect(state, summary, flowcall.SummaryInvocation{})
	if value := state["$ARRAY:CFLAG:0"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("natural value = %#v", value)
	}
	for _, name := range []string{"$ARRAY:CFLAG:0:0", "$ARRAY:CFLAG:1:0"} {
		if _, found := state[name]; found {
			t.Fatalf("unknown TARGET retained %s", name)
		}
	}
}

func TestFunctionEffectWholeRefElementZeroAliasesElementActual(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefWhole: map[int]bool{0: true}, RefValues: map[int]flowvalue.Value{0: flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Refs: map[int]bool{0: true}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(0), "$ARRAY:VALUE:0": flowvalue.Constant(0)}
	actual := effectInvocation("SET", "VALUE:0")
	actual.Actuals[0].ArrayRank = 1
	applyFunctionEffect(out, summary, actual)
	if value := out["VALUE"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("bare element-zero alias was not restored: %#v", out)
	}
	if value := out["$ARRAY:VALUE:0"]; !value.IsConstant() || value.Min != 7 {
		t.Fatalf("element-zero aliases were not restored: %#v", out)
	}
}

func TestResolvedResourceEffectPreservesNonResourceFacts(t *testing.T) {
	in := flowvalue.Env{"X": flowvalue.Constant(1), testMapStateFact: flowvalue.Constant(0), testDataTableStateFact: flowvalue.Constant(1)}
	out := transferEffectStatement(`PRINTV MAP_CREATE("other")`, in, nil, []flowcall.SummaryInvocation{{BuiltinEffect: contracts.EffectMap}})
	if !out["X"].IsConstant() {
		t.Fatalf("resource effect discarded scalar fact: %#v", out)
	}
	if _, ok := out[testMapStateFact]; ok {
		t.Fatalf("resource effect retained resource fact: %#v", out)
	}
	if !out[testDataTableStateFact].IsConstant() {
		t.Fatalf("MAP effect discarded DataTable fact: %#v", out)
	}
}

func TestUnknownMutableWritePreservesResourceFacts(t *testing.T) {
	out := flowvalue.Env{"X": flowvalue.Constant(1), "$ARRAY:A:0": flowvalue.Constant(2), testMapIDStateFact: flowvalue.Constant(1)}
	summary := flowcall.Summary{}
	flowcall.SummaryMarkUnknownMutableWrite(&summary)
	applyFunctionEffect(out, certifiedEffectSummary(summary), flowcall.SummaryInvocation{})
	if _, ok := out["X"]; ok {
		t.Fatal("unknown variable write preserved scalar")
	}
	if _, ok := out["$ARRAY:A:0"]; ok {
		t.Fatal("unknown array write preserved element")
	}
	if !out[testMapIDStateFact].IsConstant() {
		t.Fatal("mutable write invalidated unrelated resource state")
	}
}

func TestAliasedReferencePosts(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true, 1: true}, RefElements: map[int]map[string]bool{0: {":0": true}, 1: {":0": true}},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":0": flowvalue.Constant(1)}, 1: {":0": flowvalue.Constant(2)}},
		CertifiedPost:    flowcall.PostValueCertification{RefElements: map[int]map[string]bool{1: {":0": true}}},
	})
	for range 32 {
		out := flowvalue.Env{"VALUE": flowvalue.Constant(9), "$ARRAY:VALUE:0": flowvalue.Constant(9), "$ARRAY:VALUE:1": flowvalue.Constant(8)}
		applyFunctionEffect(out, summary, effectInvocation("SET", "VALUE", "VALUE:1"))
		for name, want := range map[string]int{"VALUE": 2, "$ARRAY:VALUE:0": 2, "$ARRAY:VALUE:1": 8} {
			if got := out[name]; !got.IsConstant() || got.Min != want {
				t.Fatalf("%s = %#v, want %d", name, got, want)
			}
		}
	}
}

func TestAliasedReferenceConflictingPosts(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		GlobalElements: map[string]bool{"$ARRAY:VALUE:0": true}, GlobalValues: map[string]flowvalue.Value{"$ARRAY:VALUE:0": flowvalue.Constant(1)},
		RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":0": true}},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":0": flowvalue.Constant(2)}},
		CertifiedPost:    flowcall.PostValueCertification{Globals: map[string]bool{"$ARRAY:VALUE:0": true}, RefElements: map[int]map[string]bool{0: {":0": true}}},
	})
	out := flowvalue.Env{"VALUE": flowvalue.Constant(9), "$ARRAY:VALUE:0": flowvalue.Constant(9), "$ARRAY:VALUE:1": flowvalue.Constant(8)}
	applyFunctionEffect(out, summary, effectInvocation("SET", "VALUE"))
	for _, name := range []string{"VALUE", "$ARRAY:VALUE:0"} {
		if _, ok := out[name]; ok {
			t.Fatalf("conflicting post %s survived: %#v", name, out)
		}
	}
	if got := out["$ARRAY:VALUE:1"]; !got.IsConstant() || got.Min != 8 {
		t.Fatalf("sibling was discarded: %#v", out)
	}
}

func TestForwardedReferenceInvalidatesAliases(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		RefParams: map[int]bool{0: true}, RefElements: map[int]map[string]bool{0: {":0": true}},
		RefElementValues: map[int]map[string]flowvalue.Value{0: {":0": flowvalue.Constant(0)}},
		CertifiedPost:    flowcall.PostValueCertification{RefElements: map[int]map[string]bool{0: {":0": true}}},
	})
	out := flowvalue.Env{"$CONTEXT:HAS_REF": flowvalue.Constant(1), "$CONTEXT:REF:USER_A": flowvalue.Constant(1), "$CONTEXT:REF:USER_B": flowvalue.Constant(1), "$ARRAY:USER_A:0": flowvalue.Constant(1), "$ARRAY:USER_A:1": flowvalue.Constant(5)}
	applyFunctionEffect(out, summary, effectInvocation("SET", "USER_B"))
	if _, ok := out["$ARRAY:USER_A:0"]; ok {
		t.Fatalf("possibly aliased value survived: %#v", out)
	}
	for name, want := range map[string]int{"$ARRAY:USER_A:1": 5, "$ARRAY:USER_B:0": 0} {
		if got := out[name]; !got.IsConstant() || got.Min != want {
			t.Fatalf("%s = %#v, want %d", name, got, want)
		}
	}
}

func TestFunctionPostsUseStableCharacterSelector(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		Globals: map[string]bool{"TARGET": true}, GlobalElements: map[string]bool{"$ARRAY:CFLAG:0": true},
		GlobalValues:  map[string]flowvalue.Value{"TARGET": flowvalue.Constant(1), "$ARRAY:CFLAG:0": flowvalue.Constant(7)},
		CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{"TARGET": true, "$ARRAY:CFLAG:0": true}},
	})
	for range 32 {
		out := flowvalue.Env{"TARGET": flowvalue.Constant(0), "$ARRAY:CFLAG:0": flowvalue.Constant(1), "$ARRAY:CFLAG:0:0": flowvalue.Constant(1)}
		applyFunctionEffect(out, summary, flowcall.SummaryInvocation{})
		if got := out["TARGET"]; !got.IsConstant() || got.Min != 1 {
			t.Fatalf("TARGET = %#v", got)
		}
		if _, ok := out["$ARRAY:CFLAG:0"]; ok {
			t.Fatalf("implicit character post survived TARGET change: %#v", out)
		}
	}
}

func TestGlobalWriteInvalidatesReferenceAlias(t *testing.T) {
	summary := certifiedEffectSummary(flowcall.Summary{
		GlobalElements: map[string]bool{"$ARRAY:USER_G:0": true}, GlobalValues: map[string]flowvalue.Value{"$ARRAY:USER_G:0": flowvalue.Constant(0)},
		CertifiedPost: flowcall.PostValueCertification{Globals: map[string]bool{"$ARRAY:USER_G:0": true}},
	})
	out := flowvalue.Env{"$CONTEXT:HAS_REF": flowvalue.Constant(1), "$CONTEXT:REF:USER_A": flowvalue.Constant(1), "$ARRAY:USER_A:0": flowvalue.Constant(1), "$ARRAY:USER_A:1": flowvalue.Constant(5)}
	applyFunctionEffect(out, summary, flowcall.SummaryInvocation{})
	if _, ok := out["$ARRAY:USER_A:0"]; ok {
		t.Fatalf("possibly aliased value survived: %#v", out)
	}
	for name, want := range map[string]int{"$ARRAY:USER_A:1": 5, "$ARRAY:USER_G:0": 0} {
		if got := out[name]; !got.IsConstant() || got.Min != want {
			t.Fatalf("%s = %#v, want %d", name, got, want)
		}
	}
}
