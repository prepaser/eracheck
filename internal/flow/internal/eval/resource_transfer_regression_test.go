package eval

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestResourceEffectInvalidatesDependentSpriteFacts(t *testing.T) {
	state := abstractEnv{
		"$STATE:GRAPHICS:0": constant(1), "$STATE:SPRITE:ASSET": constant(1), "$STATE:SPRITEANIME:ASSET": constant(1),
	}
	summary := flowcall.Summary{Effects: contracts.EffectGraphics, Certified: flowcall.SummaryCertifiedEffects}
	applyFunctionEffectState(MapStateView{Values: state}, summary, flowcall.SummaryInvocation{})
	for _, name := range []string{"$STATE:GRAPHICS:0", "$STATE:SPRITE:ASSET", "$STATE:SPRITEANIME:ASSET"} {
		if _, ok := state[name]; ok {
			t.Fatalf("resource fact %s survived graphics effect: %#v", name, state)
		}
	}
}

func TestSpriteDisposeAllInvalidatesSpriteSubtype(t *testing.T) {
	state := transferAbstract(parseStatement("SPRITEDISPOSEALL 1"), abstractEnv{
		"$STATE:SPRITE:ASSET": constant(1), "$STATE:SPRITEANIME:ASSET": constant(1), abstractEmueraEMProfileFact: constant(1),
	})
	for _, name := range []string{"$STATE:SPRITE:ASSET", "$STATE:SPRITEANIME:ASSET"} {
		if _, ok := state[name]; ok {
			t.Fatalf("resource fact %s survived SPRITEDISPOSEALL: %#v", name, state)
		}
	}
}

func TestSpriteDisposeAllResultIncludesSignedDictionaryDifference(t *testing.T) {
	arena, id, ok := flowir.ParseScratchExpr("SPRITEDISPOSEALL(X)")
	if !ok {
		t.Fatal("failed to parse SPRITEDISPOSEALL")
	}
	if got := EvalAbstractID(&arena, id, abstractEnv{"X": constant(0), abstractEmueraEMProfileFact: constant(1)}); got != interval(-1<<31, 1<<31-1) {
		t.Fatalf("SPRITEDISPOSEALL result = %#v, want signed int32 bound", got)
	}
}
