package source

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

const addCharaOne = "ADDCHARA 1"

func TestVerifyCharacterEffectAuthenticatesSourceAndCatalog(t *testing.T) {
	normal := characterCatalogTestSource("normal.csv", "NO,1\nCFLAG,0,0\n", false)
	sp := characterCatalogTestSource("sp.csv", "NO,2\nCFLAG,0,1\n", false)
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{normal, sp}, Complete: true, SPCharacters: CharacterSPEnabled}
	for _, test := range []struct {
		name    string
		source  string
		command string
		ids     []int64
		want    CharacterEffectStatus
	}{
		{"normal", addCharaOne, "ADDCHARA", []int64{1}, CharacterEffectCertified},
		{"sp", "ADDSPCHARA 2", "ADDSPCHARA", []int64{2}, CharacterEffectCertified},
		{"wrong family", "ADDSPCHARA 1", "ADDSPCHARA", []int64{1}, CharacterEffectRejected},
		{"missing", "ADDCHARA 9", "ADDCHARA", []int64{9}, CharacterEffectRejected},
		{"dynamic", "ADDCHARA ID", "ADDCHARA", nil, CharacterEffectUnknown},
		{"forged ids", addCharaOne, "ADDCHARA", []int64{2}, CharacterEffectUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := VerifyCharacterEffect(CharacterEffectWitness{Source: test.source, Command: test.command, IDs: test.ids, Catalog: catalog})
			if got != test.want {
				t.Fatalf("VerifyCharacterEffect(%q) = %v, want %v", test.source, got, test.want)
			}
		})
	}
}

func TestVerifyCharacterEffectResolvesCFLAGAlias(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,SPECIAL,1\n", false)
	alias := characterAliasTestSource("CFLAG.csv", "0,SPECIAL\n")
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, CFLAGAliases: []CharacterAliasSource{alias}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectCertified {
		t.Fatalf("alias-backed SP effect = %v", got)
	}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDCHARA 1", Command: "ADDCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectRejected {
		t.Fatalf("alias-backed normal effect = %v", got)
	}
}

func TestVerifyCharacterEffectKeepsCSVNameOverModernAliasDuplicate(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,SPECIAL,1\n", false)
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, CFLAGAliasesKnown: true, CFLAGAliasesComplete: true, CFLAGAliases: []CharacterAliasSource{
		characterAliasTestSource("CFLAG.csv", "0,SPECIAL\n"),
		characterAliasTestSource("CFLAG.als", "1,SPECIAL\n"),
	}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectCertified {
		t.Fatalf("CSV alias precedence status = %v", got)
	}
}

func TestVerifyCharacterEffectRejectsDuplicateInsideModernAliasSource(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,SPECIAL,1\n", false)
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, CFLAGAliasesKnown: true, CFLAGAliasesComplete: true, CFLAGAliases: []CharacterAliasSource{
		characterAliasTestSource("CFLAG.csv", "0,SPECIAL\n"),
		characterAliasTestSource("CFLAG.als", "1,SPECIAL\n2,SPECIAL\n0,NEW\n"),
	}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectUnknown {
		t.Fatalf("duplicate .als source status = %v", got)
	}
}

func TestVerifyCharacterEffectRejectsUnicodeWhitespaceAliasIndex(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,SPECIAL,1\n", false)
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, CFLAGAliasesKnown: true, CFLAGAliasesComplete: true, CFLAGAliases: []CharacterAliasSource{
		characterAliasTestSource("CFLAG.csv", "\u00a00,SPECIAL\n"),
	}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectUnknown {
		t.Fatalf("unicode whitespace alias index status = %v", got)
	}
}

func TestVerifyCharacterEffectUsesFinalCFLAGIndexNames(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,ALPHA,1\n", false)
	for _, test := range []struct {
		name, aliases string
		want          CharacterEffectStatus
	}{
		{"overwritten index", "0,ALPHA\n0,BETA\n", CharacterEffectRejected},
		{"duplicate name lower index wins", "1,ALPHA\n0,ALPHA\n", CharacterEffectCertified},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, CFLAGAliases: []CharacterAliasSource{characterAliasTestSource("CFLAG.csv", test.aliases)}, Complete: true, SPCharacters: CharacterSPEnabled}
			got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog})
			if got != test.want {
				t.Fatalf("status = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCharacterCatalogCFLAGWhitespaceMatchesRuntime(t *testing.T) {
	for _, test := range []struct {
		name, source string
		want         CharacterEffectStatus
	}{
		{"selector", "NO,1\nCFLAG, 0,1\n", CharacterEffectRejected},
		{"value", "NO,1\nCFLAG,0, 0\n", CharacterEffectCertified},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog := CharacterCatalog{Sources: []CharacterCatalogSource{characterCatalogTestSource("Chara1.csv", test.source, false)}, CFLAGAliasesKnown: true, CFLAGAliasesComplete: true, Complete: true, SPCharacters: CharacterSPEnabled}
			got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog})
			if got != test.want {
				t.Fatalf("status = %v, want %v", got, test.want)
			}
		})
	}
}

func TestVerifyCharacterEffectWithoutAliasEvidenceStaysUnknown(t *testing.T) {
	character := characterCatalogTestSource("Chara1.csv", "NO,1\nCFLAG,SPECIAL,1\n", false)
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{character}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDCHARA 1", Command: "ADDCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectUnknown {
		t.Fatalf("missing alias evidence normal effect = %v, want unknown", got)
	}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 1", Command: "ADDSPCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectUnknown {
		t.Fatalf("missing alias evidence SP effect = %v, want unknown", got)
	}
}

func TestVerifyCharacterEffectRejectsTamperedCatalogAndKeepsIncompleteMissingUnknown(t *testing.T) {
	source := characterCatalogTestSource("normal.csv", "NO,1\nCFLAG,0,0\n", false)
	base := CharacterCatalog{Sources: []CharacterCatalogSource{source}, Complete: true, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: addCharaOne, Command: "ADDCHARA", IDs: []int64{1}, Catalog: base}); got != CharacterEffectCertified {
		t.Fatalf("valid catalog = %v", got)
	}
	tampered := base
	tampered.Sources = append([]CharacterCatalogSource(nil), base.Sources...)
	tampered.Sources[0].Source = "NO,9\n"
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: addCharaOne, Command: "ADDCHARA", IDs: []int64{1}, Catalog: tampered}); got != CharacterEffectUnknown {
		t.Fatalf("tampered catalog = %v", got)
	}
	incomplete := CharacterCatalog{Sources: []CharacterCatalogSource{source}, Complete: false, SPCharacters: CharacterSPEnabled}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDCHARA 9", Command: "ADDCHARA", IDs: []int64{9}, Catalog: incomplete}); got != CharacterEffectUnknown {
		t.Fatalf("incomplete missing catalog = %v", got)
	}
	disabled := base
	disabled.SPCharacters = CharacterSPDisabled
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDSPCHARA 2", Command: "ADDSPCHARA", IDs: []int64{2}, Catalog: disabled}); got != CharacterEffectRejected {
		t.Fatalf("disabled SP catalog = %v", got)
	}
}

func TestCharacterCatalogDuplicateNOKeepsFirstTemplate(t *testing.T) {
	source := "NO,1\nNO,2\nCFLAG,0,1\n"
	records, runtime, ok := parseCharacterCatalogSource(source)
	if !ok || len(records) != 1 || records[0].id != 1 || runtime.id != 1 || runtime.kind != characterCatalogSP {
		t.Fatalf("records=%#v runtime=%#v ok=%v", records, runtime, ok)
	}
}

func TestCharacterCatalogNOInlineCommentIsNotParsed(t *testing.T) {
	if _, _, ok := parseCharacterCatalogSource("NO,1 ; comment\n"); ok {
		t.Fatal("inline comment changed the character number")
	}
}

func TestCharacterCatalogNumberMatchesRuntimeWhitespace(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		wantOK bool
		wantID int64
	}{
		{name: "ascii leading", source: "NO, 1\n", wantOK: true, wantID: 1},
		{name: "unicode leading nbsp", source: "NO,\u00a01\n"},
		{name: "unicode leading fullwidth", source: "NO,　1\n"},
		{name: "unicode trailing nbsp", source: "NO,1\u00a0\n", wantOK: true, wantID: 1},
		{name: "unicode trailing fullwidth", source: "NO,1　\n", wantOK: true, wantID: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			records, runtime, ok := parseCharacterCatalogSource(test.source)
			if ok != test.wantOK || (test.wantOK && (len(records) != 1 || runtime.id != test.wantID)) {
				t.Fatalf("records=%#v runtime=%#v ok=%v", records, runtime, ok)
			}
		})
	}
}

func TestCharacterCatalogMarkerContextMatchesRuntimeReader(t *testing.T) {
	source := ";!;NO,1\n;!;CFLAG,0,1\n"
	records, runtime, ok := parseCharacterCatalogSourceWithPoliciesAndMarkers(source, CharacterCaseInsensitive, CharacterFullSpaceEnabled, SourceMarkersModern, false)
	if !ok || len(records) != 1 || runtime.id != 1 || runtime.kind != characterCatalogSP {
		t.Fatalf("active marker catalog records=%#v runtime=%#v ok=%v", records, runtime, ok)
	}
	if _, _, ok := parseCharacterCatalogSourceWithPoliciesAndMarkers(source, CharacterCaseInsensitive, CharacterFullSpaceEnabled, SourceMarkersNone, false); ok {
		t.Fatal("marker-disabled catalog unexpectedly authenticated")
	}

	debugSource := ";#;NO,2\n"
	if _, _, ok := parseCharacterCatalogSourceWithPoliciesAndMarkers(debugSource, CharacterCaseInsensitive, CharacterFullSpaceEnabled, SourceMarkersModern, false); ok {
		t.Fatal("debug-disabled marker unexpectedly authenticated")
	}
	if _, runtime, ok := parseCharacterCatalogSourceWithPoliciesAndMarkers(debugSource, CharacterCaseInsensitive, CharacterFullSpaceEnabled, SourceMarkersModern, true); !ok || runtime.id != 2 {
		t.Fatalf("debug marker catalog runtime=%#v ok=%v", runtime, ok)
	}
}

func TestCharacterCatalogBindsHeaderCasePolicy(t *testing.T) {
	source := characterCatalogTestSource("lower.csv", "no,1\n", false)
	for _, test := range []struct {
		name  string
		mode  CharacterCaseMode
		known bool
		want  CharacterEffectStatus
	}{
		{"sensitive", CharacterCaseSensitive, true, CharacterEffectRejected},
		{"insensitive", CharacterCaseInsensitive, true, CharacterEffectCertified},
		{"unknown", CharacterCaseUnknown, true, CharacterEffectUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog := CharacterCatalog{Sources: []CharacterCatalogSource{source}, Complete: true, SPCharacters: CharacterSPEnabled, CaseMode: test.mode, CaseModeKnown: test.known}
			got := VerifyCharacterEffect(CharacterEffectWitness{Source: addCharaOne, Command: "ADDCHARA", IDs: []int64{1}, Catalog: catalog})
			if got != test.want {
				t.Fatalf("status = %v, want %v", got, test.want)
			}
		})
	}
}

func TestCharacterCatalogBindsFullSpacePolicy(t *testing.T) {
	source := characterCatalogTestSource("fullspace.csv", "　NO,1\nNAME,\u00a0name\n", false)
	for _, test := range []struct {
		name   string
		policy CharacterFullSpaceMode
		want   CharacterEffectStatus
	}{
		{"enabled", CharacterFullSpaceEnabled, CharacterEffectCertified},
		{"disabled", CharacterFullSpaceDisabled, CharacterEffectRejected},
		{"unknown", CharacterFullSpaceUnknown, CharacterEffectUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			catalog := CharacterCatalog{Sources: []CharacterCatalogSource{source}, Complete: true, SPCharacters: CharacterSPEnabled, FullSpace: test.policy}
			got := VerifyCharacterEffect(CharacterEffectWitness{Source: addCharaOne, Command: "ADDCHARA", IDs: []int64{1}, Catalog: catalog})
			if got != test.want {
				t.Fatalf("status = %v, want %v", got, test.want)
			}
		})
	}
}

func characterCatalogTestSource(identity, source string, conditional bool) CharacterCatalogSource {
	digest := sha256.Sum256([]byte(source))
	return CharacterCatalogSource{Identity: identity, Source: source, SHA256: hex.EncodeToString(digest[:]), Conditional: conditional}
}

func characterAliasTestSource(identity, source string) CharacterAliasSource {
	digest := sha256.Sum256([]byte(source))
	return CharacterAliasSource{Identity: identity, Source: source, SHA256: hex.EncodeToString(digest[:])}
}

func TestCharacterCatalogNumericCFLAGSelectors(t *testing.T) {
	for _, test := range []struct {
		selector string
		kind     characterCatalogKind
	}{
		{"0", characterCatalogSP}, {"0x0", characterCatalogSP}, {"0b0", characterCatalogSP},
		{"0junk", characterCatalogSP}, {"0x1", characterCatalogNormal}, {"0b1", characterCatalogNormal},
		{"0e1", characterCatalogUnknown}, {"0b02", characterCatalogUnknown}, {"0b1e-1", characterCatalogUnknown}, {"0xff", characterCatalogNormal}, {"0x0p1", characterCatalogUnknown}, {"0x_1", characterCatalogUnknown}, {"0\xff", characterCatalogUnknown},
		{"-0x8000000000000000", characterCatalogUnknown},
	} {
		t.Run(test.selector, func(t *testing.T) {
			record := characterCatalogRecord{kind: characterCatalogNormal}
			applyCharacterCatalogFlag(&record, "CFLAG", []string{"CFLAG", test.selector, "1"}, nil, true)
			if record.kind != test.kind {
				t.Fatalf("kind=%v want=%v", record.kind, test.kind)
			}
		})
	}
}
