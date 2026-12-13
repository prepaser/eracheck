package source

import "testing"

const (
	testGameBaseDefaultTwo = "最初からいるキャラ,2\n"
	testGameBaseIdentity   = "CSV/GameBase.csv"
)

func TestVerifyGameBaseDefaultCharacter(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		want   int64
		ok     bool
	}{
		{"positive", testGameBaseDefaultTwo, 2, true},
		{"continued row", "{\n最初からいるキャラ,\n2\n}\n", 2, true},
		{"malformed continuation", "最初からいるキャラ,2\n{\nタイトル,x\n", 0, false},
		{"ASCII whitespace", "最初からいるキャラ, 2 \n", 2, true},
		{"leading ASCII space", "  最初からいるキャラ,2\n", 2, true},
		{"leading tab", "\t最初からいるキャラ,2\n", 2, true},
		{"mixed full-width and ASCII prefix", "　  最初からいるキャラ,1\n", 1, true},
		{"numeric prefix", "最初からいるキャラ,2junk\n", 2, true},
		{"supplementary digit after prefix", "最初からいるキャラ,2𝟎junk\n", 2, true},
		{"supplementary digit prefix", "最初からいるキャラ,𝟎junk\n", 0, true},
		{"whitespace before junk", "最初からいるキャラ, 2junk\n", 0, true},
		{"overflow prefix", "最初からいるキャラ,9223372036854775808junk\n", 0, true},
		{"long overflow prefix", "最初からいるキャラ,999999999999999999999999999999junk\n", 0, true},
		{"zero", "最初からいるキャラ,0\n", 0, true},
		{"negative", "最初からいるキャラ,-1\n", -1, true},
		{"comment", "最初からいるキャラ,2 ; note\n", 2, true},
		{"negative with comment", "最初からいるキャラ,-1 ; note\n", 0, true},
		{"leading space with comment", "最初からいるキャラ, 2 ; note\n", 0, true},
		{"comment in following field", "最初からいるキャラ,-1,; note\n", -1, true},
		{"NBSP prefix", "最初からいるキャラ,\u00a02\n", 0, true},
		{"bare carriage returns", "最初からいるキャラ,2\rタイトル,x\r", 2, true},
		{"missing", "タイトル,x\n", 0, false},
		{"invalid", "最初からいるキャラ,no\n", 0, true},
		{"duplicate", "最初からいるキャラ,1\n最初からいるキャラ,2\n", 0, false},
		{"duplicate with leading space", "最初からいるキャラ,2\n  最初からいるキャラ,1\n", 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			witness := GameBaseDefaultCharacterWitness{Identity: testGameBaseIdentity, Source: test.source, SHA256: gameBaseDigest(test.source)}
			got, ok := VerifyGameBaseDefaultCharacter(witness)
			if got != test.want || ok != test.ok {
				t.Fatalf("VerifyGameBaseDefaultCharacter() = %d, %v; want %d, %v", got, ok, test.want, test.ok)
			}
		})
	}
}

func TestVerifyGameBaseDefaultCharacterRejectsTampering(t *testing.T) {
	witness := GameBaseDefaultCharacterWitness{
		Identity: testGameBaseIdentity, Source: testGameBaseDefaultTwo, SHA256: gameBaseDigest(testGameBaseDefaultTwo),
	}
	for _, mutate := range []func(*GameBaseDefaultCharacterWitness){
		func(w *GameBaseDefaultCharacterWitness) { w.Identity = "" },
		func(w *GameBaseDefaultCharacterWitness) { w.Source = "最初からいるキャラ,1\n" },
		func(w *GameBaseDefaultCharacterWitness) { w.SHA256 = "bad" },
	} {
		current := witness
		mutate(&current)
		if _, ok := VerifyGameBaseDefaultCharacter(current); ok {
			t.Fatalf("tampered witness accepted: %#v", current)
		}
	}
}

func TestGameBaseCapabilityBindsLogicalReaderContext(t *testing.T) {
	witness := GameBaseDefaultCharacterWitness{
		Identity: testGameBaseIdentity, Source: "{\n最初からいるキャラ,\n2\n}\n",
		Profile: EngineEmueraEM, Replacement: " ", ContextKnown: true,
		SyntaxPolicy: SyntaxPolicy{AllowFullWidthSpace: true, Configured: true},
	}
	witness.SHA256 = gameBaseDigest(witness.Source)
	capability, ok := IssueGameBaseDefaultCharacterCapability(witness)
	if !ok || !VerifyGameBaseDefaultCharacterCapability(witness, capability) {
		t.Fatal("matching logical reader context was rejected")
	}
	for _, mutate := range []func(*GameBaseDefaultCharacterWitness){
		func(w *GameBaseDefaultCharacterWitness) { w.Profile = EngineEmuera1824 },
		func(w *GameBaseDefaultCharacterWitness) { w.Replacement = "" },
		func(w *GameBaseDefaultCharacterWitness) { w.SyntaxPolicy.AllowFullWidthSpace = false },
	} {
		changed := witness
		mutate(&changed)
		if VerifyGameBaseDefaultCharacterCapability(changed, capability) {
			t.Fatal("changed logical reader context accepted an existing capability")
		}
	}
}

func TestGameBaseDefaultCharacterCapabilityBindsWitnessAndValue(t *testing.T) {
	witness := GameBaseDefaultCharacterWitness{
		Identity: testGameBaseIdentity, Source: testGameBaseDefaultTwo, SHA256: gameBaseDigest(testGameBaseDefaultTwo),
	}
	capability, ok := IssueGameBaseDefaultCharacterCapability(witness)
	if !ok || !VerifyGameBaseDefaultCharacterCapability(witness, capability) {
		t.Fatalf("capability = %#v, %v", capability, ok)
	}
	value, ok := QueryGameBaseDefaultCharacterCapability(capability)
	if !ok || value != 2 {
		t.Fatalf("capability value = %d, %v", value, ok)
	}

	for _, mutate := range []func(*GameBaseDefaultCharacterWitness){
		func(w *GameBaseDefaultCharacterWitness) { w.Identity = "other/GameBase.csv" },
		func(w *GameBaseDefaultCharacterWitness) { w.Source = "最初からいるキャラ,1\n" },
		func(w *GameBaseDefaultCharacterWitness) { w.SHA256 = "bad" },
	} {
		current := witness
		mutate(&current)
		if VerifyGameBaseDefaultCharacterCapability(current, capability) {
			t.Fatalf("mutated witness accepted: %#v", current)
		}
	}
}

func TestGameBaseDefaultCharacterCapabilityRejectsMutation(t *testing.T) {
	witness := GameBaseDefaultCharacterWitness{
		Identity: testGameBaseIdentity, Source: testGameBaseDefaultTwo, SHA256: gameBaseDigest(testGameBaseDefaultTwo),
	}
	capability, ok := IssueGameBaseDefaultCharacterCapability(witness)
	if !ok {
		t.Fatal("capability was not issued")
	}
	for _, mutate := range []func(*GameBaseDefaultCharacterCapability){
		func(c *GameBaseDefaultCharacterCapability) { c.identity = "other/GameBase.csv" },
		func(c *GameBaseDefaultCharacterCapability) { c.sourceHash[0] ^= 1 },
		func(c *GameBaseDefaultCharacterCapability) { c.value = 1 },
		func(c *GameBaseDefaultCharacterCapability) { c.seal[0] ^= 1 },
	} {
		current := capability
		mutate(&current)
		if _, ok := QueryGameBaseDefaultCharacterCapability(current); ok {
			t.Fatalf("mutated capability queried: %#v", current)
		}
		if VerifyGameBaseDefaultCharacterCapability(witness, current) {
			t.Fatalf("mutated capability verified: %#v", current)
		}
	}
}

func TestGameBaseDefaultCharacterCapabilityRejectsInvalidWitness(t *testing.T) {
	witness := GameBaseDefaultCharacterWitness{
		Identity: testGameBaseIdentity, Source: "最初からいるキャラ,1\n最初からいるキャラ,2\n",
	}
	witness.SHA256 = gameBaseDigest(witness.Source)
	if capability, ok := IssueGameBaseDefaultCharacterCapability(witness); ok || capability.valid() {
		t.Fatalf("invalid witness issued capability: %#v", capability)
	}
}
