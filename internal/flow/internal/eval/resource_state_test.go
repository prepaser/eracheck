package eval

import "testing"

const (
	testMapStateA = "$STATE:MAP:a"
	testXMLState1 = "$STATE:XML:1"
)

func TestDynamicResourceTransitionInvalidatesOnlyItsFamily(t *testing.T) {
	base := abstractEnv{
		testMapStateA:               constant(0),
		"$STATE:MAP:b":              constant(1),
		testXMLState1:               constant(1),
		"VALUE":                     constant(7),
		"RESULT":                    constant(1),
		abstractEmueraEMProfileFact: constant(1),
	}
	out := transferAbstract(parseStatement("MAP_CREATE NAME"), cloneEnv(base))
	for _, name := range []string{testMapStateA, "$STATE:MAP:b", "RESULT"} {
		if _, ok := out[name]; ok {
			t.Fatalf("%s survived dynamic MAP_CREATE: %#v", name, out)
		}
	}
	for _, name := range []string{testXMLState1, "VALUE"} {
		if _, ok := out[name]; !ok {
			t.Fatalf("%s was removed by dynamic MAP_CREATE: %#v", name, out)
		}
	}
}

func TestSpriteDisposeUnknownStateDoesNotPreserveCommandResult(t *testing.T) {
	state := abstractEnv{abstractEmueraEMProfileFact: constant(1)}
	for _, source := range []string{
		`GDISPOSE 1`,
		`SPRITEDISPOSE "B"`,
		`SPRITECREATE "B", 0`,
		`GCREATE 0, 1, 1`,
		`SPRITEDISPOSE "A"`,
	} {
		state = transferAbstract(parseStatement(source), state)
	}
	out := state
	if result, ok := out["RESULT"]; ok && result.IsConstant() && result.Min == 1 {
		t.Fatalf("unknown sprite disposal preserved stale RESULT: %#v", out)
	}
}

func TestDynamicResourceAssignmentInvalidatesFamilyAndResult(t *testing.T) {
	base := abstractEnv{
		testMapStateA:               constant(0),
		"$STATE:DT:a":               constant(1),
		"VALUE":                     constant(7),
		"OUT":                       constant(1),
		abstractEmueraEMProfileFact: constant(1),
	}
	out := transferAbstract(parseStatement("OUT = MAP_CREATE(NAME)"), cloneEnv(base))
	for _, name := range []string{testMapStateA, "OUT"} {
		if _, ok := out[name]; ok {
			t.Fatalf("%s survived dynamic MAP_CREATE assignment: %#v", name, out)
		}
	}
	for _, name := range []string{"$STATE:DT:a", "VALUE"} {
		if _, ok := out[name]; !ok {
			t.Fatalf("%s was removed by dynamic MAP_CREATE assignment: %#v", name, out)
		}
	}
}

func TestKnownTernaryResourceAssignmentTransitionsSelectedArm(t *testing.T) {
	for _, test := range []struct {
		name  string
		value int
	}{
		{name: "true arm", value: 1},
		{name: "false arm", value: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := abstractEnv{
				"N":                         constant(test.value),
				"$STATE:MAP:items":          constant(0),
				abstractEmueraEMProfileFact: constant(1),
			}
			out := transferAbstract(parseStatement(`OUT = N ? MAP_CREATE("items") # 0`), cloneEnv(state))
			got, ok := out["$STATE:MAP:items"]
			if !ok || !got.IsConstant() || got.Min != test.value {
				t.Fatalf("map state = %#v, want %d", got, test.value)
			}
			result := out["OUT"]
			if !result.IsConstant() || result.Min != test.value {
				t.Fatalf("result = %#v, want %d", result, test.value)
			}
		})
	}
}

func TestTernaryResourceAssignmentRejectsEffectfulCondition(t *testing.T) {
	state := abstractEnv{
		"$STATE:MAP:a":              constant(0),
		"$STATE:MAP:b":              constant(0),
		abstractEmueraEMProfileFact: constant(1),
	}
	out := transferAbstract(parseStatement(`OUT = MAP_CREATE("a") ? MAP_CREATE("b") # 0`), cloneEnv(state))
	for _, name := range []string{"$STATE:MAP:a", "$STATE:MAP:b"} {
		if _, ok := out[name]; ok {
			t.Fatalf("effectful condition established %s: %#v", name, out)
		}
	}
}

func TestNestedDynamicResourceCallDoesNotRetainStaleMapState(t *testing.T) {
	base := abstractEnv{
		testMapStateA: constant(0),
		testXMLState1: constant(1),
		"VALUE":       constant(7),
	}
	out := transferAbstract(parseStatement("OUT = 1 + MAP_CREATE(NAME)"), cloneEnv(base))
	if value, ok := out[testMapStateA]; ok && value.IsConstant() {
		t.Fatalf("nested dynamic resource call retained an exact map state: %#v", out)
	}
}

func TestDisabledDynamicResourceCallKeepsDisabledFallback(t *testing.T) {
	base := abstractEnv{
		"$DISABLED:MAP_CREATE": constant(1),
		testMapStateA:          constant(0),
		testXMLState1:          constant(1),
		"VALUE":                constant(7),
	}
	out := transferAbstract(parseStatement("MAP_CREATE NAME"), cloneEnv(base))
	if len(out) != 1 || !out["$DISABLED:MAP_CREATE"].IsConstant() {
		t.Fatalf("disabled resource call bypassed generic fallback: %#v", out)
	}
}

func TestSpriteAnimeCreatePublishesCommandResultOnly(t *testing.T) {
	profile := abstractEmueraEMProfileFact
	created := transferAbstract(parseStatement(`SPRITEANIMECREATE "asset", 1, 1`), abstractEnv{
		"$STATE:SPRITE:ASSET": constant(0), "RESULT": constant(7), profile: constant(1),
	})
	if got := created["RESULT"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("anime create RESULT = %#v, want 1", got)
	}
	if got := created["$STATE:SPRITEANIME:ASSET"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("anime state = %#v, want 1", got)
	}

	failed := transferAbstract(parseStatement(`SPRITEANIMECREATE "asset", 1, 1`), abstractEnv{
		"$STATE:SPRITE:ASSET":      constant(1),
		"$STATE:SPRITEANIME:ASSET": constant(0),
		"RESULT":                   constant(7),
		profile:                    constant(1),
	})
	if got := failed["RESULT"]; !got.IsConstant() || got.Min != 0 {
		t.Fatalf("failed anime create RESULT = %#v, want 0", got)
	}
	if got := failed["$STATE:SPRITEANIME:ASSET"]; !got.IsConstant() || got.Min != 0 {
		t.Fatalf("failed anime create changed subtype = %#v", got)
	}
	ordinary := transferAbstract(parseStatement(`SPRITECREATE "asset", 0`), abstractEnv{
		"$STATE:GRAPHICS:0":        constant(1),
		"$STATE:SPRITE:ASSET":      constant(1),
		"$STATE:SPRITEANIME:ASSET": constant(1),
		profile:                    constant(1),
	})
	if got := ordinary["$STATE:SPRITEANIME:ASSET"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("failed ordinary create changed subtype = %#v", got)
	}

	expression := transferAbstract(parseStatement(`N = SPRITEANIMECREATE("asset", 1, 1)`), abstractEnv{
		"$STATE:SPRITE:ASSET": constant(0), "RESULT": constant(7), profile: constant(1),
	})
	if got := expression["N"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("anime expression result = %#v, want 1", got)
	}
	if got := expression["RESULT"]; !got.IsConstant() || got.Min != 7 {
		t.Fatalf("anime expression changed RESULT = %#v, want 7", got)
	}
}

func TestGraphicsLifecycleInvalidatesSpriteState(t *testing.T) {
	state := abstractEnv{
		"$STATE:GRAPHICS:0":               constant(1),
		"$STATE:SPRITE:ASSET":             constant(1),
		"$STATE:SPRITEANIME:ASSET":        constant(1),
		abstractSpriteParentCandidateFact: constant(1),
		abstractEmueraEMProfileFact:       constant(1),
	}
	state = transferAbstract(parseStatement("GDISPOSE 0"), state)
	if _, ok := state["$STATE:SPRITE:ASSET"]; ok {
		t.Fatalf("sprite state survived graphics disposal: %#v", state)
	}
	if _, ok := state["$STATE:SPRITEANIME:ASSET"]; ok {
		t.Fatalf("sprite subtype survived graphics disposal: %#v", state)
	}
	state = transferAbstract(parseStatement(`SPRITEDISPOSE "asset"`), state)
	if _, ok := state["$STATE:SPRITE:ASSET"]; ok {
		t.Fatalf("sprite disposal certified an absent parent sprite: %#v", state)
	}
}

func TestMapLifecycleExactResults(t *testing.T) {
	for _, test := range []struct {
		transfer BuiltinResourceOperation
		present  abstractValue
		want     abstractValue
		ok       bool
	}{
		{BuiltinResourceMapGet, constant(0), stringConstant(""), true},
		{BuiltinResourceMapHas, constant(0), constant(-1), true},
		{BuiltinResourceMapSet, constant(0), constant(-1), true},
		{BuiltinResourceMapRemove, constant(0), constant(-1), true},
		{BuiltinResourceMapSize, constant(0), constant(-1), true},
		{BuiltinResourceMapClear, constant(0), constant(-1), true},
		{BuiltinResourceMapSet, constant(1), constant(1), true},
		{BuiltinResourceMapRemove, constant(1), constant(1), true},
		{BuiltinResourceMapClear, constant(1), constant(1), true},
		{BuiltinResourceMapGet, constant(1), unknown(), false},
		{BuiltinResourceMapHas, constant(1), interval(0, 1), true},
		{BuiltinResourceMapSize, constant(1), interval(0, maxInt()), true},
		{BuiltinResourceMapSet, interval(0, 1), unknown(), false},
		{BuiltinResourceOperationNone, constant(0), unknown(), false},
	} {
		got, ok := mapLifecycleExactOperationResult(test.transfer, test.present)
		if ok != test.ok || ok && got != test.want {
			t.Errorf("mapLifecycleExactOperationResult(%v, %#v) = %#v, %v; want %#v, %v", test.transfer, test.present, got, ok, test.want, test.ok)
		}
	}
}

func TestResourceAssignmentsSynchronizeAliases(t *testing.T) {
	for _, source := range []string{
		`USER_A = 1 ? 0 # 1`,
		`USER_A = MAP_EXIST("m")`,
	} {
		t.Run(source, func(t *testing.T) {
			state := abstractEnv{
				"$ARRAY:USER_A:0":           constant(1),
				"$STATE:MAP:m":              constant(0),
				abstractEmueraEMProfileFact: constant(1),
			}
			out := transferAbstract(parseStatement(source), state)
			for _, name := range []string{"USER_A", "$ARRAY:USER_A:0"} {
				got := out[name]
				if !got.IsConstant() || got.Min != 0 {
					t.Fatalf("%s = %#v, want zero", name, got)
				}
			}
		})
	}
}

func TestResourceCommandsSynchronizeResultAlias(t *testing.T) {
	for _, test := range []struct {
		source string
		known  bool
	}{
		{source: `MAP_EXIST "m"`, known: true},
		{source: `XML_RELEASE NAME`},
	} {
		t.Run(test.source, func(t *testing.T) {
			state := abstractEnv{
				"$ARRAY:RESULT:0":           constant(1),
				"$STATE:MAP:m":              constant(0),
				abstractEmueraEMProfileFact: constant(1),
			}
			out := transferAbstract(parseStatement(test.source), state)
			value, found := out["$ARRAY:RESULT:0"]
			if test.known && (!found || !value.IsConstant() || value.Min != 0) {
				t.Fatalf("RESULT:0 = %#v, want zero", value)
			}
			if !test.known && found {
				t.Fatalf("RESULT:0 = %#v after unknown resource operation", value)
			}
		})
	}
}

func TestResourceAssignmentInvalidatesSelectorAndReferences(t *testing.T) {
	t.Run("selector", func(t *testing.T) {
		state := abstractEnv{"TARGET": constant(0), "$ARRAY:CFLAG:0": constant(1)}
		out := transferAbstract(parseStatement("TARGET = 1 ? 1 # 0"), state)
		if _, ok := out["$ARRAY:CFLAG:0"]; ok {
			t.Fatalf("changed TARGET retained implicit character fact: %#v", out)
		}
		if got := out["TARGET"]; !got.IsConstant() || got.Min != 1 {
			t.Fatalf("TARGET = %#v, want 1", got)
		}
	})
	t.Run("reference", func(t *testing.T) {
		state := abstractEnv{
			"$CONTEXT:REF:USER_REF": constant(1),
			"$ARRAY:USER_G:0":       constant(1),
		}
		out := transferAbstract(parseStatement("USER_REF = 1 ? 0 # 1"), state)
		if _, ok := out["$ARRAY:USER_G:0"]; ok {
			t.Fatalf("REF write retained possibly aliased fact: %#v", out)
		}
	})
}

func TestResourceCommandInvalidatesReferenceToResult(t *testing.T) {
	state := abstractEnv{
		"$CONTEXT:HAS_REF":          constant(1),
		"$CONTEXT:REF:USER_REF":     constant(1),
		"$ARRAY:USER_REF:0":         constant(1),
		"$STATE:MAP:m":              constant(0),
		abstractEmueraEMProfileFact: constant(1),
	}
	out := transferAbstract(parseStatement(`MAP_EXIST "m"`), state)
	if _, ok := out["$ARRAY:USER_REF:0"]; ok {
		t.Fatalf("RESULT write retained possibly aliased reference: %#v", out)
	}
}
