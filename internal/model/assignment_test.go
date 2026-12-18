package model

import "testing"

func TestAssignmentPartsOperatorAndSpans(t *testing.T) {
	for _, test := range []struct {
		source, target, operator, value string
	}{
		{" LX <<= 2", " LX ", "<<=", " 2"},
		{"VALUE:(I == 2) >>= 1", "VALUE:(I == 2) ", ">>=", " 1"},
		{"STR '= \"a=b\"", "STR ", "'=", " \"a=b\""},
		{"LX *= CALLF(\"=\")", "LX ", "*=", " CALLF(\"=\")"},
	} {
		p, ok := ParseAssignmentParts(test.source, DefaultSyntaxPolicy())
		if !ok || p.Operator != test.operator || test.source[:p.Start] != test.target || test.source[p.Equal+1:] != test.value {
			t.Errorf("%q: parts=%+v found=%v", test.source, p, ok)
		}
	}
	for _, source := range []string{`STR ' = "a=b"`, "IF X <= 1", "IF X >= 1", "IF X == 1", "IF X != 1", `CALL F("a=b")`, `CALL F((X = 1))`} {
		if p, ok := ParseAssignmentParts(source, DefaultSyntaxPolicy()); ok {
			t.Errorf("%q: unexpected assignment %+v", source, p)
		}
	}
}

func TestIncrementParts(t *testing.T) {
	for _, test := range []struct {
		source, target string
		delta          int8
	}{
		{"  ++VALUE  ", "VALUE", 1},
		{" VALUE:INDEX -- ", "VALUE:INDEX", -1},
		{"　VALUE++　", "VALUE", 1},
	} {
		parts, ok := ParseIncrement(test.source, DefaultSyntaxPolicy())
		if !ok || parts.Delta != test.delta || TrimSyntaxSpace(test.source[parts.Start:parts.End], DefaultSyntaxPolicy()) != test.target {
			t.Errorf("%q: parts=%+v found=%v", test.source, parts, ok)
		}
	}
}
