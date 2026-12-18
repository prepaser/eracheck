package lineage

import (
	"strings"
	"testing"
)

const runtimeMutationValueDeclaration = "#DIM VALUE"

func TestVerifyRuntimeMutation(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "VALUE", Source: runtimeMutationValueDeclaration},
		{Name: "TEXT", Source: "#DIMS TEXT"},
		{Name: "VALUES", Source: "#DIM VALUES, 2"},
		{Name: "LOCKED", Source: "#DIM CONST LOCKED = 0"},
	}
	cases := []struct {
		name  string
		claim RuntimeMutationClaim
		want  RuntimeMutationStatus
	}{
		{"direct", RuntimeMutationClaim{Source: "VALUE = 1", Target: "VALUE", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct const", RuntimeMutationClaim{Source: "LOCKED += 1", Target: "LOCKED", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationRejected},
		{"direct system numeric", RuntimeMutationClaim{Source: "RESULT = 1", Target: "RESULT", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct system string", RuntimeMutationClaim{Source: `RESULTS = "ok"`, Target: "RESULTS", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct system type", RuntimeMutationClaim{Source: `RESULT = "no"`, Target: "RESULT", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct system readonly", RuntimeMutationClaim{Source: "CHARANUM = 1", Target: "CHARANUM", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationRejected},
		{"direct system readonly array", RuntimeMutationClaim{Source: "RAND = 1", Target: "RAND", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationRejected},
		{"direct system local", RuntimeMutationClaim{Source: "LOCAL = 1", Target: "LOCAL", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct implicit local", RuntimeMutationClaim{Source: "IMPLICIT = 1", Target: "IMPLICIT", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct exact element", RuntimeMutationClaim{Source: "VALUES:1 = 1", Target: "VALUES:1", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct exact system element", RuntimeMutationClaim{Source: "RESULT:0 = 1", Target: "RESULT:0", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationCertified},
		{"direct invalid element rank", RuntimeMutationClaim{Source: "VALUES:1:0 = 1", Target: "VALUES:1:0", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationUnknown},
		{"direct dynamic element", RuntimeMutationClaim{Source: "VALUES:I = 1", Target: "VALUES:0", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationUnknown},
		{"direct source mutation", RuntimeMutationClaim{Source: "OTHER = 1", Target: "VALUE", Kind: RuntimeMutationDirectAssignment}, RuntimeMutationUnknown},
		{"setvar numeric", RuntimeMutationClaim{Source: "RESULT = SETVAR(\"VALUE\", 1)", Target: "VALUE", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar statement", RuntimeMutationClaim{Source: "SETVAR \"VALUE\", 1", Target: "VALUE", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar string", RuntimeMutationClaim{Source: "SETVAR(\"TEXT\", \"ok\")", Target: "TEXT", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar system numeric", RuntimeMutationClaim{Source: "SETVAR(\"RESULT\", 1)", Target: "RESULT", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar system string", RuntimeMutationClaim{Source: "SETVAR(\"RESULTS\", \"ok\")", Target: "RESULTS", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar system type", RuntimeMutationClaim{Source: "SETVAR(\"RESULTS\", 1)", Target: "RESULTS", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationUnknown},
		{"setvar system readonly", RuntimeMutationClaim{Source: "SETVAR(\"RAND\", 1)", Target: "RAND", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationRejected},
		{"setvar exact element", RuntimeMutationClaim{Source: "SETVAR(\"VALUES:1\", 1)", Target: "VALUES:1", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"setvar invalid element rank", RuntimeMutationClaim{Source: "SETVAR(\"VALUES:1:0\", 1)", Target: "VALUES:1:0", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationUnknown},
		{"setvar const", RuntimeMutationClaim{Source: "SETVAR(\"LOCKED\", 1)", Target: "LOCKED", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationRejected},
		{"setvar dynamic target", RuntimeMutationClaim{Source: "SETVAR(NAME, 1)", Target: "VALUE", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationUnknown},
		{"setvar type", RuntimeMutationClaim{Source: "SETVAR(\"TEXT\", 1)", Target: "TEXT", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationUnknown},
		{"varsetex target", RuntimeMutationClaim{Source: "VARSETEX(\"VALUE\", 1)", Target: "VALUE", Kind: RuntimeMutationNamedVarSetEx}, RuntimeMutationCertified},
		{"setvar whole array target", RuntimeMutationClaim{Source: "SETVAR(\"VALUES\", 1)", Target: "VALUES", Kind: RuntimeMutationNamedSetVar}, RuntimeMutationCertified},
		{"wrong command", RuntimeMutationClaim{Source: "SETVAR(\"VALUE\", 1)", Target: "VALUE", Kind: RuntimeMutationNamedVarSetEx}, RuntimeMutationUnknown},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := VerifyRuntimeMutation(test.claim, declarations); got != test.want {
				t.Fatalf("VerifyRuntimeMutation() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestVerifyRuntimeMutationReportsAuthenticatedTargetType(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "TEXT", Source: "#DIMS TEXT"}}
	verification := VerifyRuntimeMutationDetail(RuntimeMutationClaim{
		Source: `TEXT '= VALUE()`, Target: "TEXT", Kind: RuntimeMutationDirectAssignment,
	}, declarations)
	if verification.Status != RuntimeMutationCertified || !verification.TargetTypeKnown || !verification.TargetString {
		t.Fatalf("verification = %#v", verification)
	}
}

func TestVerifyRuntimeMutationCompoundString(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "TEXT", Source: "#DIMS TEXT"}}
	for _, test := range []struct {
		source string
		want   RuntimeMutationStatus
	}{
		{"TEXT *= 3", RuntimeMutationCertified},
		{"TEXT += \"x\"", RuntimeMutationCertified},
		{"TEXT -= \"x\"", RuntimeMutationUnknown},
		{"TEXT <<= 1", RuntimeMutationUnknown},
	} {
		claim := RuntimeMutationClaim{Source: test.source, Target: "TEXT", Kind: RuntimeMutationDirectAssignment}
		if got := VerifyRuntimeMutation(claim, declarations); got != test.want {
			t.Errorf("%s: got %v, want %v", test.source, got, test.want)
		}
	}
}

func TestVerifyRuntimeMutationRespectsExactNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	claim := RuntimeMutationClaim{
		Source: "value = 1", Target: "VALUE", Kind: RuntimeMutationDirectAssignment, NamePolicy: policy,
	}
	if got := VerifyRuntimeMutation(claim, []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}); got == RuntimeMutationCertified {
		t.Fatalf("exact policy accepted mismatched source spelling: %v", got)
	}
}

func TestVerifyRuntimeMutationCertifiesOnlyCompleteNamedTargets(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "VALUES", Source: "#DIM VALUES, 2"}}
	for _, test := range []struct {
		target string
		want   bool
	}{
		{"VALUES", false},
		{"VALUES:0", true},
	} {
		verification := VerifyRuntimeMutationDetail(RuntimeMutationClaim{
			Source: `SETVAR("` + test.target + `", 1)`, Target: test.target, Kind: RuntimeMutationNamedSetVar,
		}, declarations)
		if verification.TargetCertified != test.want {
			t.Fatalf("%s target certified = %v, want %v: %#v", test.target, verification.TargetCertified, test.want, verification)
		}
	}
}

func TestVerifyRuntimeMutationRejectsAmbiguousAndForgedDeclarationEvidence(t *testing.T) {
	claim := RuntimeMutationClaim{Source: "SETVAR(\"VALUE\", 1)", Target: "VALUE", Kind: RuntimeMutationNamedSetVar}
	if got := VerifyRuntimeMutation(claim, []MutationDeclaration{{Name: "VALUE", Source: "#DIM OTHER"}}); got != RuntimeMutationUnknown {
		t.Fatalf("forged declaration = %v", got)
	}
	if got := VerifyRuntimeMutation(claim, []MutationDeclaration{{Name: "VALUE", Source: runtimeMutationValueDeclaration}, {Name: "VALUE", Source: runtimeMutationValueDeclaration}}); got != RuntimeMutationUnknown {
		t.Fatalf("duplicate declaration = %v", got)
	}
	if got := VerifyRuntimeMutation(RuntimeMutationClaim{Source: "SETVAR(\"VALUE\", 1, 2)", Target: "VALUE", Kind: RuntimeMutationNamedSetVar}, []MutationDeclaration{{Name: "VALUE", Source: runtimeMutationValueDeclaration}}); got != RuntimeMutationUnknown {
		t.Fatalf("forged arity = %v", got)
	}
}

func TestLocalSizeIsNotAVariableDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name, source, declaration string
	}{
		{"LOCAL", "LOCAL=1", "#LOCALSIZE 2"},
		{"LOCAL:0", "LOCAL:0=1", "#LOCALSIZE 2"},
		{"LOCALS", `LOCALS="x"`, "#LOCALSSIZE 2"},
	} {
		base, _, _ := strings.Cut(tc.name, ":")
		declarations := []MutationDeclaration{{Name: base, Source: tc.declaration}}
		claim := RuntimeMutationClaim{Source: tc.source, Target: tc.name, Kind: RuntimeMutationDirectAssignment}
		if got := VerifyRuntimeMutation(claim, declarations); got != RuntimeMutationCertified {
			t.Fatalf("%s with %s = %v", tc.source, tc.declaration, got)
		}
		declarations = append(declarations, MutationDeclaration{Name: base, Source: "#DIM CONST " + base})
		if got := VerifyRuntimeMutation(claim, declarations); got == RuntimeMutationCertified {
			t.Fatalf("%s accepted a conflicting constant declaration", tc.source)
		}
	}
}
