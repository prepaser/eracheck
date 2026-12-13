package eval

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestAbstractReplaceLiteralPrecision(t *testing.T) {
	tests := []struct {
		name string
		args []flowvalue.Value
		want string
		ok   bool
	}{
		{"plain", []flowvalue.Value{flowvalue.StringConstant("abcabc"), flowvalue.StringConstant("ab"), flowvalue.StringConstant("X")}, "XcXc", true},
		{"empty-pattern", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant(""), flowvalue.StringConstant("X")}, "", false},
		{"regex-metachar", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("."), flowvalue.StringConstant("X")}, "", false},
		{"escape", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant(`\\`), flowvalue.StringConstant("X")}, "", false},
		{"replacement-substitution", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("a"), flowvalue.StringConstant("$1")}, "", false},
		{"unicode-pattern", []flowvalue.Value{flowvalue.StringConstant("漢字漢"), flowvalue.StringConstant("漢"), flowvalue.StringConstant("語")}, "語字語", true},
		{"supplementary-pattern", []flowvalue.Value{flowvalue.StringConstant("A🜁B🜁"), flowvalue.StringConstant("🜁"), flowvalue.StringConstant("x")}, "AxBx", true},
		{"combining-pattern", []flowvalue.Value{flowvalue.StringConstant("e\u0301e"), flowvalue.StringConstant("e\u0301"), flowvalue.StringConstant("é")}, "ée", true},
		{"invalid-source-utf8", []flowvalue.Value{flowvalue.StringConstant("\xffa"), flowvalue.StringConstant("a"), flowvalue.StringConstant("X")}, "", false},
		{"invalid-pattern-utf8", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("\xff"), flowvalue.StringConstant("X")}, "", false},
		{"invalid-replacement-utf8", []flowvalue.Value{flowvalue.StringConstant("abc"), flowvalue.StringConstant("a"), flowvalue.StringConstant("\xff")}, "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := abstractReplaceLiteral(test.args)
			if ok != test.ok || ok && got.Text != test.want {
				t.Fatalf("got %#v, %t", got, ok)
			}
		})
	}
}

func TestExplicitAlignmentDomain(t *testing.T) {
	for _, value := range []string{"LEFT", "CENTER", "RIGHT", " CENTER "} {
		if _, ok := abstractAlignmentLiteral(value); !ok {
			t.Fatalf("alignment %q rejected", value)
		}
	}
	for _, value := range []string{"", "MIDDLE", "JUSTIFY", "LEFTX", "left", " center "} {
		if _, ok := abstractAlignmentLiteral(value); ok {
			t.Fatalf("alignment %q accepted", value)
		}
	}
}

func TestAlignmentLineageRequiresOrigin(t *testing.T) {
	state := flowvalue.Env{}
	view := MapStateView{Values: state}
	if !transferAbstractAlignment(3, "LEFT", view) {
		t.Fatal("alignment transfer failed")
	}
	if value := abstractCurrentAlignment(view); value.Kind != flowvalue.StringValue {
		t.Fatal("certified alignment was not readable")
	}
	state[flowvalue.AbstractAlignmentFact] = flowvalue.StringConstant("LEFT")
	if value := abstractCurrentAlignment(view); value.Kind == flowvalue.StringValue {
		t.Fatal("alignment without origin was accepted")
	}
}
