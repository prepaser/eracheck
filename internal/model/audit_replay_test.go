package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditReplayContextIncludesEncoding(t *testing.T) {
	resolved := Config{AnalysisLevel: "full", Engine: "emuera-em", World: "closed", Encoding: "cp949"}
	context := NewAuditReplayContext(Config{Encoding: "cp949", World: "closed"}, resolved)
	encoded, err := json.Marshal(context)
	if err != nil || !strings.Contains(string(encoded), `"encoding":"cp949"`) {
		t.Fatalf("encoding absent from replay: %s (%v)", encoded, err)
	}
	var replay AuditReplayContext
	if err := json.Unmarshal(encoded, &replay); err != nil {
		t.Fatal(err)
	}
	if got := replay.Options("emuera-em"); got.Encoding != "cp949" || got.World != "closed" {
		t.Fatalf("replay options: %+v", got)
	}
	if !replay.Matches(resolved) {
		t.Fatal("identical configuration rejected")
	}
	for _, changed := range []Config{
		{AnalysisLevel: "full", Engine: "emuera-em", World: "closed", Encoding: "cp932"},
		{AnalysisLevel: "full", Engine: "emuera-em", World: "open", Encoding: "cp949"},
	} {
		if replay.Matches(changed) {
			t.Fatalf("different configuration accepted: %+v", changed)
		}
	}
}

func TestAuditReplayRejectsOldDigestWhenEncodingContractChanged(t *testing.T) {
	config := Config{AnalysisLevel: "full", Engine: "emuera-em", World: "closed", Encoding: "auto"}
	type legacyConfig struct {
		Exclude                      []string
		Defines, Builtins            map[string]bool
		AnalysisLevel, Engine, World string
		Debug, DebugSet, Proofs      bool
	}
	legacy, err := json.Marshal(legacyConfig{AnalysisLevel: "full", Engine: "emuera-em", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(legacy)
	context := &AuditReplayContext{ConfigSHA256: hex.EncodeToString(hash[:])}
	if context.Matches(config) {
		t.Fatal("old digest accepted under the changed encoding contract")
	}
}
