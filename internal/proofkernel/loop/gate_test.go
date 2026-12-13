package loop_test

import (
	"math"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/loop"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type gateReader []source.Line

func (r gateReader) FileCount() int                { return 1 }
func (r gateReader) FileIdentity(int) string       { return "test.erb" }
func (r gateReader) FileLineCount(int) int         { return len(r) }
func (r gateReader) FileLine(_, i int) source.Line { return r[i] }

func TestReturnRegionsSource(t *testing.T) {
	truth := []loop.ReturnRegion{{Min: math.MinInt, Max: -1, Value: value.Constant(1)}, {Min: 1, Max: math.MaxInt, Value: value.Constant(1)}, {Min: 0, Max: 0, Value: value.Constant(0)}}
	cases := []struct {
		texts          []string
		formal, digest string
		regions        []loop.ReturnRegion
	}{
		{[]string{"@F(ARG)", "#FUNCTION", "IF ARG < 2", "RETURNF -1", "ELSEIF ARG == 2", "RETURNF 2", "ELSE", "RETURNF 3", "ENDIF"}, "ARG:0", "391755f3dd3639f248cf5440f87f27e679a1ae8d9a08fda4998cee02185fec8d", []loop.ReturnRegion{{Min: math.MinInt, Max: 1, Value: value.Constant(-1)}, {Min: 2, Max: 2, Value: value.Constant(2)}, {Min: 3, Max: math.MaxInt, Value: value.Constant(3)}}},
		{[]string{"@F(ARG)", "#FUNCTIONS", "SELECTCASE ARG", "CASE 1, 3 TO 4", "RETURNF \"fish\"", "CASEELSE", "RETURNF \"\"", "ENDSELECT"}, "ARG:0", "5a71bc2cbccd670f51a0003ae5cf9dfd17dacb9c1d9a7e8ea0d4c2f58583465d", []loop.ReturnRegion{{Min: 1, Max: 1, Value: value.String("fish")}, {Min: 3, Max: 4, Value: value.String("fish")}, {Min: math.MinInt, Max: 0, Value: value.String("")}, {Min: 2, Max: 2, Value: value.String("")}, {Min: 5, Max: math.MaxInt, Value: value.String("")}}},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM DYNAMIC USER_ARG", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "USER_ARG:0", "df85e9f7868d10e1b0802a627c02aef78a47432be3c0a87cbeb870ab32d04780", truth},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM STATIC USER_ARG", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "USER_ARG:0", "2522e0db8238c01f145793c8ec897c0d117052308cae1716b218ede2c6cc8e26", truth},
		{[]string{"@F(ARG:1)", "#FUNCTION", "IF ARG:1", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{"@F(ARG = )", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "ARG:0", "faede84ef2c86407c2052919694e57def5302227930bb25d1f10fba8c08543d3", truth},
		{[]string{"@F(ARG = 3)", "#FUNCTION", "IF ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM REF USER_ARG", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM GLOBAL USER_ARG", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM USER_ARG = 3", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{"@F(USER_ARG)", "#FUNCTION", "#DIM USER_ARG", "#DIM OTHER", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "", "", nil},
		{[]string{" @f ( arg ) ", "#FUNCTION", "IF arg", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}, "ARG:0", "9ecb678f76183af1db419a61eac7d4ef4df59ffb34c5b49e4177e1596afe66ea", truth},
		{[]string{"@F(ARG)", "#FUNCTION", "IF ARG", "RETURNF 1", "ENDIF"}, "", "", nil},
		{[]string{"@F(ARG)", "#FUNCTION", "SELECTCASE ARG", "CASE 1 TO 3", "RETURNF 1", "CASE 3", "RETURNF 2", "CASEELSE", "RETURNF 0", "ENDSELECT"}, "", "", nil},
	}
	for _, tc := range cases {
		lines := make(gateReader, len(tc.texts))
		for i, text := range tc.texts {
			lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
		}
		c := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
		snap, ok := c.InspectFunctionSnapshot("F")
		if !ok {
			t.Fatal("missing function")
		}
		got := loop.AuthenticateReturnRegions(snap)
		if got.Valid() != (tc.formal != "") {
			t.Fatalf("%q: validity %v", tc.texts, got.Valid())
		}
		if !got.Valid() {
			continue
		}
		if got.Name() != "F" || got.Formal() != tc.formal || got.SourceDigest() != tc.digest || got.SnapshotDigest() != snap.Digest() || !reflect.DeepEqual(got.Regions(), tc.regions) {
			t.Fatalf("%q: metadata or regions mismatch: %v", tc.texts, got.Regions())
		}
		for _, n := range []int{math.MinInt, -10, -1, 0, 1, 2, 3, 4, 5, 10, math.MaxInt} {
			var want value.Value
			found := false
			for _, r := range tc.regions {
				if n >= r.Min && n <= r.Max {
					want, found = r.Value, true
					break
				}
			}
			actual, ok := got.Evaluate(value.Constant(n))
			if ok != found || actual != want {
				t.Fatalf("%q: %d => %v/%v, want %v/%v", tc.texts, n, actual, ok, want, found)
			}
		}
		id := loop.ReturnRegionIdentity{File: "test.erb", Snapshot: got.SnapshotDigest(), Name: got.Name(), Statement: 1}
		if !got.ValidForIdentity(id) || !got.ValidForSnapshot(snap) {
			t.Fatal("source identity rejected")
		}
		id.Statement++
		if got.ValidForIdentity(id) {
			t.Fatal("changed identity accepted")
		}
		regions := got.Regions()
		regions[0].Value = value.Constant(999)
		if got.Regions()[0].Value == value.Constant(999) {
			t.Fatal("mutable regions")
		}
	}
}

func TestReturnRegionsRejectsSpoof(t *testing.T) {
	if loop.AuthenticateReturnRegions(source.FunctionSnapshot{}).Valid() {
		t.Fatal("zero snapshot accepted")
	}
	lines := gateReader{{ID: 1, Text: "@F(ARG)", Active: true}, {ID: 2, Text: "#FUNCTION", Active: true}, {ID: 3, Text: "IF ARG", Active: true}, {ID: 4, Text: "RETURNF 1", Active: true}, {ID: 5, Text: "ELSE", Active: true}, {ID: 6, Text: "RETURNF 0", Active: true}, {ID: 7, Text: "ENDIF", Active: true}}
	c := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	snap, ok := c.InspectFunctionSnapshot("F")
	if !ok {
		t.Fatal("missing function")
	}
	gate := loop.AuthenticateReturnRegions(snap)
	if !gate.Valid() {
		t.Fatal("valid source rejected")
	}
	copy := snap.Lines()
	copy[3].Text = "RETURNF 9"
	lines[3].Text = "RETURNF 9"
	if got, _ := gate.Evaluate(value.Constant(1)); got != value.Constant(1) {
		t.Fatal("source mutation changed gate")
	}
	other := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	changed, ok := other.InspectFunctionSnapshot("F")
	if !ok || gate.ValidForSnapshot(changed) {
		t.Fatal("changed source accepted")
	}
	lines[3].Ambiguous = true
	ambiguous := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	if snap, ok := ambiguous.InspectFunctionSnapshot("F"); ok && loop.AuthenticateReturnRegions(snap).Valid() {
		t.Fatal("ambiguous function accepted")
	}
	lines[3].Ambiguous = false
	lines = append(lines, source.Line{ID: 8, Text: "@F(ARG)", Active: true})
	duplicate := source.CompileDeclarationSnapshot(lines, policy.DefaultNamePolicy())
	if _, ok := duplicate.InspectFunctionSnapshot("F"); ok {
		t.Fatal("duplicate function accepted")
	}
}

func TestReturnRegionsNamePolicy(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchFold, Labels: policy.NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	texts := []string{"@Fſ(USER_ARG)", "#FUNCTION", "#DIM USER_ARG", "IF USER_ARG", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}
	lines := make(gateReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	c := source.CompileDeclarationSnapshot(lines, names)
	snap, ok := c.InspectFunctionSnapshot("Fſ")
	if !ok {
		t.Fatal("function not found")
	}
	got := loop.AuthenticateReturnRegions(snap)
	if !got.Valid() || got.Name() != "Fſ" || got.Formal() != "USER_ARG:0" {
		t.Fatal(got)
	}
	if _, ok := c.InspectFunctionSnapshot("FS"); ok {
		t.Fatal("ordinal-distinct name accepted")
	}
}

func TestReturnRegionsExactCasePolicy(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	texts := []string{"@f(arg)", "#FUNCTION", "IF arg", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}
	lines := make(gateReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	catalog := source.CompileDeclarationSnapshot(lines, names)
	snap, ok := catalog.InspectFunctionSnapshot("f")
	if !ok {
		t.Fatal("function not found")
	}
	got := loop.AuthenticateReturnRegions(snap)
	if !got.Valid() || got.Name() != "f" || got.Formal() != "arg:0" {
		t.Fatal(got)
	}
}

func TestReturnRegionsSourceChangesInvalidateBinding(t *testing.T) {
	texts := []string{"@F(USER_N)", "#FUNCTION", "#DIM USER_N", "IF USER_N", "RETURNF 1", "ELSE", "RETURNF 0", "ENDIF"}
	lines := make([]source.Line, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Text: text, Active: true}
	}
	snap, ok := source.InspectFileFunctionSnapshot("game", lines, "F", policy.DefaultNamePolicy())
	if !ok {
		t.Fatal("snapshot unavailable")
	}
	gate := loop.AuthenticateReturnRegions(snap)
	if !gate.ValidForSnapshot(snap) {
		t.Fatal("original snapshot rejected")
	}
	for index, changed := range map[int]string{0: "@F(OTHER)", 1: "#FUNCTIONS", 2: "#DIM OTHER", 3: "IF USER_N == 0"} {
		modified := append([]source.Line(nil), lines...)
		modified[index].Text = changed
		other, ok := source.InspectFileFunctionSnapshot("game", modified, "F", policy.DefaultNamePolicy())
		if !ok {
			t.Fatal("changed snapshot unavailable", changed)
		}
		if gate.ValidForSnapshot(other) {
			t.Fatal("changed snapshot accepted", changed)
		}
	}
	other, ok := source.InspectFileFunctionSnapshot("other", lines, "F", policy.DefaultNamePolicy())
	if !ok || gate.ValidForSnapshot(other) {
		t.Fatal("changed file identity accepted")
	}
}
