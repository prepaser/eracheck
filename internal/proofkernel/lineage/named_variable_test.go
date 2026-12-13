package lineage

import "testing"

func TestVerifyNamedVariableRead(t *testing.T) {
	declarations := []MutationDeclaration{
		{Name: "VALUE", Source: "#DIM VALUE"},
		{Name: "TEXT", Source: "#DIMS TEXT"},
		{Name: "VALUES", Source: "#DIM VALUES, 2"},
	}
	for _, test := range []struct {
		name  string
		claim NamedVariableReadClaim
		want  NamedVariableReadVerification
	}{
		{"integer scalar", NamedVariableReadClaim{Source: `GETVAR("VALUE")`, Target: "VALUE", Declarations: declarations}, NamedVariableReadVerification{Certified: true}},
		{"string scalar", NamedVariableReadClaim{Source: `GETVARS("TEXT")`, Target: "TEXT", Declarations: declarations}, NamedVariableReadVerification{Certified: true, String: true}},
		{"integer element", NamedVariableReadClaim{Source: `GETVAR("VALUES:1")`, Target: "VALUES:1", Declarations: declarations}, NamedVariableReadVerification{Certified: true}},
		{"system integer element", NamedVariableReadClaim{Source: `GETVAR("FLAG:1")`, Target: "FLAG:1"}, NamedVariableReadVerification{Certified: true}},
		{"system string element", NamedVariableReadClaim{Source: `GETVARS("STR:1")`, Target: "STR:1"}, NamedVariableReadVerification{Certified: true, String: true}},
		{"whole array", NamedVariableReadClaim{Source: `GETVAR("VALUES")`, Target: "VALUES", Declarations: declarations}, NamedVariableReadVerification{}},
		{"whole system array", NamedVariableReadClaim{Source: `GETVAR("FLAG")`, Target: "FLAG"}, NamedVariableReadVerification{}},
		{"wrong getter type", NamedVariableReadClaim{Source: `GETVARS("VALUE")`, Target: "VALUE", Declarations: declarations}, NamedVariableReadVerification{}},
		{"dynamic target", NamedVariableReadClaim{Source: "GETVAR(NAME)", Target: "VALUE", Declarations: declarations}, NamedVariableReadVerification{}},
		{"forged target", NamedVariableReadClaim{Source: `GETVAR("OTHER")`, Target: "VALUE", Declarations: declarations}, NamedVariableReadVerification{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := VerifyNamedVariableRead(test.claim); got != test.want {
				t.Fatalf("VerifyNamedVariableRead() = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestVerifyNamedVariableReadUsesRuntimeNamePolicy(t *testing.T) {
	declarations := []MutationDeclaration{{Name: "XS", Source: "#DIM XS"}, {Name: "Xſ", Source: "#DIM Xſ"}}
	modern := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	for _, test := range []struct {
		name, source, target string
		want                 bool
	}{
		{"exact source", `GETVAR("Xſ")`, "Xſ", true},
		{"forged ASCII target", `GETVAR("Xſ")`, "XS", false},
		{"distinct ASCII source", `GETVAR("XS")`, "XS", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			claim := NamedVariableReadClaim{Source: test.source, Target: test.target, Declarations: declarations, NamePolicy: modern}
			if got := VerifyNamedVariableRead(claim).Certified; got != test.want {
				t.Fatalf("certified = %v, want %v", got, test.want)
			}
		})
	}
}

func TestVerifyNamedVariableReadUsesRuntimeSyntaxPolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold, Configured: true}
	declarations := []MutationDeclaration{{Name: "VALUE", Source: "#DIM VALUE"}}
	claim := NamedVariableReadClaim{Source: `GETVAR("　VALUE")`, Target: "　VALUE", Declarations: declarations, NamePolicy: policy, SyntaxPolicy: SyntaxPolicy{Configured: true}}
	if VerifyNamedVariableRead(claim).Certified {
		t.Fatal("full-width target was accepted with full-width syntax disabled")
	}
	claim.Source, claim.Target = "GETVAR\u3000(\"VALUE\")", "VALUE"
	if VerifyNamedVariableRead(claim).Certified {
		t.Fatal("full-width call separator was accepted with full-width syntax disabled")
	}
	claim.SyntaxPolicy.AllowFullWidthSpace = true
	if !VerifyNamedVariableRead(claim).Certified {
		t.Fatal("full-width target was rejected with full-width syntax enabled")
	}
}
