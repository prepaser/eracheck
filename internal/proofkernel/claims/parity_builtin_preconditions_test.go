package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/resource"
)

func definitelyInvalidBuiltinCall(name string, args []Value, profile EngineProfile) bool {
	return definitelyInvalidBuiltinCallWithState(name, args, profile, nil, nil)
}

func TestBuiltinPreconditionsKernel(t *testing.T) {
	tests := []struct {
		name, builtin string
		args          []Value
		profile       EngineProfile
		want          bool
	}{
		{"GCREATE dimensions", "GCREATE", []Value{Constant(0), Constant(0), Constant(1)}, EngineCommon, true},
		{"GCREATE valid", "GCREATE", []Value{Constant(0), Constant(1), Constant(8192)}, EngineCommon, false},
		{"POWER signed maximum", "POWER", []Value{Constant(int(^uint(0) >> 1)), Constant(1)}, EngineCommon, true},
		{"rect zero", "GFILLRECTANGLE", []Value{Constant(0), Constant(0), Constant(0), Constant(0), Constant(1)}, EngineCommon, true},
		{"dash enum", "GDASHSTYLE", []Value{Constant(0), Constant(6), Constant(0)}, EngineEmueraEM, true},
		{"dash cap one", "GDASHSTYLE", []Value{Constant(0), Constant(0), Constant(1)}, EngineEmueraEM, true},
		{"dash cap triangle", "GDASHSTYLE", []Value{Constant(0), Constant(0), Constant(3)}, EngineEmueraEM, false},
		{"font size", "GGETTEXTSIZE", []Value{String("x"), String("font"), Constant(0)}, EngineEmueraEM, true},
		{"datatable type needs column evidence", "DT_COLUMN_ADD", []Value{String("table"), String("column"), Constant(6)}, EngineEmueraEM, false},
		{"HTML empty early return", "HTML_STRINGLINES", []Value{String(""), Constant(0)}, EngineEmueraEM, false},
		{"HTML line break", "HTML_STRINGLINES", []Value{String("<br>"), Constant(0)}, EngineEmueraEM, false},
		{"HTML empty style", "HTML_STRINGLINES", []Value{String("<b></b>"), Constant(-1)}, EngineEmueraEM, false},
		{"HTML unknown content", "HTML_STRINGLINES", []Value{Unknown(), Constant(0)}, EngineEmueraEM, false},
		{"datatable unavailable", "DT_COLUMN_ADD", []Value{String("table"), String("column"), Constant(6)}, EngineEmuera1824, false},
		{"unknown is safe", "GCREATE", []Value{Constant(0), Unknown(), Constant(1)}, EngineCommon, false},
		{"display line negative", "GETDISPLAYLINE", []Value{Constant(-1)}, EngineEmueraEM, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := definitelyInvalidBuiltinCall(test.builtin, test.args, test.profile); got != test.want {
				t.Fatalf("definitelyInvalidBuiltinCall = %v, want %v", got, test.want)
			}
		})
	}
}

func TestSpriteRectanglePreconditionsKernel(t *testing.T) {
	args := []Value{String("s"), Constant(0), Constant(8192), Constant(0), Constant(1), Constant(1)}
	if !definitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmueraEM) {
		t.Fatal("EMUERA-EM sprite rectangle outside image was accepted")
	}
	args[2], args[4] = Constant(8191), Constant(2)
	if definitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmueraEM) {
		t.Fatal("EMUERA-EM accepted boundary crossing as invalid")
	}
	if !definitelyInvalidBuiltinCall("SPRITECREATE", args, EngineEmuera1824) {
		t.Fatal("EMUERA-1824 sprite rectangle boundary was accepted")
	}
}

func TestBuiltinPreconditionAdapter(t *testing.T) {
	lookup := func(_ string, key string) (Value, bool) {
		if key == "$STATE:GRAPHICS:0" {
			return Constant(1), true
		}
		return Unknown(), false
	}
	args := []Value{Constant(0), Constant(0), Constant(0)}
	if definitelyInvalidBuiltinCallWithState("GCREATE", args, EngineCommon, lookup, nil) || !definitelyInvalidBuiltinCallWithState("GCREATE", args, EngineCommon, nil, nil) {
		t.Fatal("resource lookup was not forwarded")
	}
	width := []Value{String("x"), Constant(-100000000)}
	if definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", width, EngineEmueraEM, nil, nil, 24) || !definitelyInvalidBuiltinCallWithState("HTML_STRINGLINES", width, EngineEmueraEM, nil, nil, 18) {
		t.Fatal("font size was not forwarded")
	}
}

func TestInvalidCallsDoNotProduceKernelResults(t *testing.T) {
	tests := []struct {
		name  string
		nodes []ExprNode
		args  []uint32
		root  uint32
	}{
		{
			name: "HTML_STRINGLINES",
			nodes: []ExprNode{{},
				{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "x"},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "HTML_STRINGLINES", First: 0, Count: 2},
			},
			args: []uint32{1, 2}, root: 3,
		},
		{
			name: "GCREATE",
			nodes: []ExprNode{{},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GCREATE", First: 0, Count: 3},
			},
			args: []uint32{1, 2, 3}, root: 4,
		},
	}
	for _, test := range tests {
		certificate := ExprCertificate{
			Nodes: test.nodes, Args: test.args, Root: test.root,
			Contracts: VerifierContracts, Profile: EngineEmueraEM,
		}
		if value, ok := Verify(certificate); ok {
			t.Errorf("%s invalid call produced %+v", test.name, value)
		}
		valid := certificate
		valid.Nodes = append([]ExprNode(nil), certificate.Nodes...)
		valid.Nodes[2].Value = Constant(1)
		if _, ok := Verify(valid); !ok {
			t.Errorf("%s valid width was rejected", test.name)
		}
	}
}

func TestResourceWitnessRejectsInvalidCreate(t *testing.T) {
	witness := resource.ResourceStateWitness{
		Source: "GCREATE(3, 0, 1)", Engine: EngineCommon,
		Family: "graphics", Key: "3", Previous: Constant(0), Value: Constant(1),
	}
	if resource.VerifyResourceState(witness) {
		t.Fatal("invalid graphics dimensions established a resource witness")
	}
	witness.Previous = Constant(1)
	if !resource.VerifyResourceState(witness) {
		t.Fatal("existing graphics did not preserve the runtime early return")
	}
}

func TestResourceWitnessRejectsInvalidXMLDocument(t *testing.T) {
	for _, source := range []string{
		`XML_DOCUMENT(1, "<")`,
		`XML_DOCUMENT(1, "<xml:r xmlns:xml='urn:wrong'/>")`,
		`XML_DOCUMENT(1, "<ª/>")`,
	} {
		witness := resource.ResourceStateWitness{
			Source: source, Engine: EngineEmueraEM,
			Family: "xml", Key: "1", Previous: Constant(0), Value: Constant(1),
		}
		if resource.VerifyResourceState(witness) {
			t.Fatalf("invalid XML document established a resource witness: %s", source)
		}
	}
	witness := resource.ResourceStateWitness{
		Source: `XML_DOCUMENT(1, "<xml:r xmlns:xml='urn:wrong'/>")`, Engine: EngineEmueraEM,
		Family: "xml", Key: "1", Previous: Constant(1), Value: Constant(1),
	}
	if !resource.VerifyResourceState(witness) {
		t.Fatal("existing XML document did not preserve the runtime early return")
	}
}
