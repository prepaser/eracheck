package source

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func BenchmarkExistCSVCapabilityQuery(b *testing.B) {
	catalog := existCSVTestCatalog(true)
	capability, ok := IssueExistCSVCapability(catalog)
	if !ok {
		b.Fatal("invalid benchmark catalog")
	}
	for _, name := range []string{"cached", "authenticate-each-query"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				current := capability
				if name != "cached" {
					current, ok = IssueExistCSVCapability(catalog)
					if !ok {
						b.Fatal("catalog authentication failed")
					}
				}
				if value, known := current.Query(EngineCommon, 1, false); !known || value != Constant(1) {
					b.Fatal("query result changed")
				}
			}
		})
	}
}

func TestIssueExistCSVCapabilityQueriesRuntimeProfiles(t *testing.T) {
	catalog := existCSVTestCatalog(true)
	capability, ok := IssueExistCSVCapability(catalog)
	if !ok || !capability.valid() {
		t.Fatal("valid catalog did not issue a capability")
	}
	tests := []struct {
		name    string
		profile EngineProfile
		id      int64
		isSP    bool
		value   int
		known   bool
	}{
		{"em normal", EngineEmueraEM, 1, false, 1, true},
		{"em sp argument uses any template", EngineEmueraEM, 1, true, 1, true},
		{"1824 normal", EngineEmuera1824, 1, false, 1, true},
		{"1824 sp absent", EngineEmuera1824, 1, true, 0, true},
		{"1824 sp", EngineEmuera1824, 2, true, 1, true},
		{"common normal agrees", EngineCommon, 1, false, 1, true},
		{"common sp disagreement", EngineCommon, 1, true, 0, false},
		{"common sp disagreement reverse", EngineCommon, 2, false, 0, false},
		{"common sp agrees", EngineCommon, 2, true, 1, true},
		{"common missing agrees", EngineCommon, 9, false, 0, true},
		{"common missing sp agrees", EngineCommon, 9, true, 0, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, known := capability.Query(test.profile, test.id, test.isSP)
			if known != test.known || test.known && (value != Constant(test.value)) {
				t.Fatalf("Query(%v, %d, %v) = %#v, %v", test.profile, test.id, test.isSP, value, known)
			}
		})
	}
}

func TestExistCSVCapabilityRequiresCompleteCatalogAndSPConfiguration(t *testing.T) {
	for _, test := range []struct {
		name    string
		catalog CharacterCatalog
	}{
		{"incomplete", CharacterCatalog{Sources: []CharacterCatalogSource{existCSVTestSource("NO,1\nCFLAG,0,0\n")}, SPCharacters: CharacterSPEnabled}},
		{"unknown sp config", CharacterCatalog{
			Sources:      existCSVTestCatalog(true).Sources,
			Complete:     true,
			SPCharacters: CharacterSPUnknown,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			capability, ok := IssueExistCSVCapability(test.catalog)
			if !ok {
				t.Fatal("authenticated partial catalog was not retained")
			}
			for _, profile := range []EngineProfile{EngineCommon, EngineEmueraEM, EngineEmuera1824} {
				if value, known := capability.Query(profile, 1, false); known || value.Tracked() {
					t.Fatalf("inexact Query(%v) = %#v, %v", profile, value, known)
				}
			}
		})
	}
	missing, ok := IssueExistCSVCapability(CharacterCatalog{SPCharacters: CharacterSPEnabled})
	if ok || missing.valid() {
		t.Fatal("missing catalog issued a capability")
	}
}

func TestExistCSVCapabilityRejectsTamperedCatalogOrUnissuedCapability(t *testing.T) {
	source := existCSVTestSource("NO,1\nCFLAG,0,0\n")
	catalog := CharacterCatalog{Sources: []CharacterCatalogSource{source}, Complete: true, SPCharacters: CharacterSPEnabled}
	if _, ok := IssueExistCSVCapability(CharacterCatalog{Sources: []CharacterCatalogSource{{Identity: source.Identity, Source: source.Source, SHA256: "bad"}}, Complete: true, SPCharacters: CharacterSPEnabled}); ok {
		t.Fatal("tampered source digest issued a capability")
	}
	if _, ok := IssueExistCSVCapability(CharacterCatalog{Sources: []CharacterCatalogSource{source, source}, Complete: true, SPCharacters: CharacterSPEnabled}); ok {
		t.Fatal("duplicate source identity issued a capability")
	}
	capability, ok := IssueExistCSVCapability(catalog)
	if !ok {
		t.Fatal("valid catalog did not issue a capability")
	}
	capability.data.issued = false
	if value, known := capability.Query(EngineEmueraEM, 1, false); known || value.Tracked() {
		t.Fatalf("tampered capability seal remained queryable: %#v, %v", value, known)
	}
}

func TestExistCSVCapabilityCopiesCatalogResultsAtIssue(t *testing.T) {
	catalog := existCSVTestCatalog(true)
	capability, ok := IssueExistCSVCapability(catalog)
	if !ok {
		t.Fatal("valid catalog did not issue a capability")
	}
	catalog.Sources[0].Source = "NO,9\nCFLAG,0,0\n"
	if value, known := capability.Query(EngineEmuera1824, 1, false); !known || value != Constant(1) {
		t.Fatalf("capability changed with input catalog mutation: %#v, %v", value, known)
	}
}

func TestExistCSVCapabilityQueriesWithoutAllocation(t *testing.T) {
	capability, ok := IssueExistCSVCapability(existCSVTestCatalog(true))
	if !ok {
		t.Fatal("valid catalog did not issue a capability")
	}
	allocations := testing.AllocsPerRun(1000, func() {
		if value, known := capability.Query(EngineEmuera1824, 2, true); !known || value != Constant(1) {
			t.Fatalf("query = %#v, %v", value, known)
		}
	})
	if allocations != 0 {
		t.Fatalf("query allocated %.2f objects", allocations)
	}
}

func TestExistCSVCapabilityRejectsUnsafeEmueraSearchIDs(t *testing.T) {
	for _, source := range []string{
		"NO,-1\nCFLAG,0,0\n",
		"NO,2147483648\nCFLAG,0,0\n",
	} {
		catalog := existCSVTestCatalog(true)
		catalog.Sources = append(catalog.Sources, existCSVTestSource(source))
		capability, ok := IssueExistCSVCapability(catalog)
		if !ok {
			t.Fatal("catalog with an outlier did not issue a capability")
		}
		if value, known := capability.Query(EngineEmueraEM, 1, false); known || value.Tracked() {
			t.Fatalf("unsafe EM catalog query = %#v, %v", value, known)
		}
		if value, known := capability.Query(EngineCommon, 1, false); known || value.Tracked() {
			t.Fatalf("unsafe common catalog query = %#v, %v", value, known)
		}
		if value, known := capability.Query(EngineEmuera1824, 1, false); !known || value != Constant(1) {
			t.Fatalf("safe 1824 catalog query = %#v, %v", value, known)
		}
	}

	capability, ok := IssueExistCSVCapability(existCSVTestCatalog(true))
	if !ok {
		t.Fatal("valid catalog did not issue a capability")
	}
	for _, id := range []int64{-1, 2147483648} {
		if value, known := capability.Query(EngineEmueraEM, id, false); known || value.Tracked() {
			t.Fatalf("out-of-range EM query(%d) = %#v, %v", id, value, known)
		}
		if value, known := capability.Query(EngineCommon, id, false); known || value.Tracked() {
			t.Fatalf("out-of-range common query(%d) = %#v, %v", id, value, known)
		}
		if value, known := capability.Query(EngineEmuera1824, id, false); !known || value != Constant(0) {
			t.Fatalf("out-of-range 1824 query(%d) = %#v, %v", id, value, known)
		}
	}
}

func existCSVTestCatalog(spEnabled bool) CharacterCatalog {
	mode := CharacterSPDisabled
	if spEnabled {
		mode = CharacterSPEnabled
	}
	return CharacterCatalog{
		Sources: []CharacterCatalogSource{
			existCSVTestSource("NO,1\nCFLAG,0,0\n"),
			existCSVTestSource("NO,2\nCFLAG,0,1\n"),
		},
		Complete: true, SPCharacters: mode,
	}
}

func existCSVTestSource(source string) CharacterCatalogSource {
	digest := sha256.Sum256([]byte(source))
	return CharacterCatalogSource{Identity: "CSV/Chara" + hex.EncodeToString(digest[:4]) + ".csv", Source: source, SHA256: hex.EncodeToString(digest[:])}
}
