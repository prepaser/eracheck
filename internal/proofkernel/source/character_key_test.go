package source

import "testing"

func TestCharacterCSVKeyRequiresSourceEvidence(t *testing.T) {
	source := CharacterAliasSource{Identity: "CSV/ABL.csv", Source: "0,KNOWN\n"}
	source.SHA256 = TextDigest(source.Source)
	for _, test := range []struct {
		name     string
		sources  []CharacterAliasSource
		key      string
		exists   bool
		verified bool
	}{
		{"present", []CharacterAliasSource{source}, "KNOWN", true, true},
		{"absent", []CharacterAliasSource{source}, "ABSENT", false, true},
		{"wrong file", []CharacterAliasSource{{Identity: "CSV/CFLAG.csv", Source: source.Source, SHA256: source.SHA256}}, "KNOWN", false, false},
		{"wrong digest", []CharacterAliasSource{{Identity: source.Identity, Source: source.Source, SHA256: "invalid"}}, "KNOWN", false, false},
		{"duplicate source", []CharacterAliasSource{source, source}, "KNOWN", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, exists, verified := CharacterCSVKey(test.sources, "ABL", test.key, CharacterFullSpaceEnabled, 0, false)
			if exists != test.exists || verified != test.verified {
				t.Fatalf("exists = %t, verified = %t", exists, verified)
			}
		})
	}
}
