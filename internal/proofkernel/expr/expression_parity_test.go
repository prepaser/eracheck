package expr

import (
	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"testing"
)

const resourceReleaseTransfer = "resource-release"

type factMap map[string]Fact

func (facts factMap) Lookup(name string) (Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}

func TestVerifyExactGetBit(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1610)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(5)},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GETBIT", Count: 2},
		},
		Args: []uint32{1, 2}, Root: 3, Contracts: proofcontracts.VerifierContracts,
	}
	value, ok := Verify(certificate)
	if !ok || !value.Constant() || value.Min != 0 {
		t.Fatalf("GETBIT certificate = %#v, %v", value, ok)
	}
	certificate.Nodes[2].Value = Constant(64)
	if value, ok := Verify(certificate); !ok || value.Tracked() {
		t.Fatalf("out-of-range GETBIT certificate = %#v, %v", value, ok)
	}
}

func TestVerifyStatefulCallSnapshotBoundary(t *testing.T) {
	contracts := map[string]Contract{
		"MUTATE": {
			Result: ResultExact, Minimum: 1, Maximum: 1,
			MinArity: 0, MaxArity: 0, ResultMinArity: 0, ResultMaxArity: 0,
			ArgumentPolicy: "eager", Effect: "engine", Disposition: "modeled",
		},
	}
	call := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MUTATE"}
	fact := ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(0), Auth: "x", Present: true}
	literal := ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)}

	valid := ExprCertificate{
		Nodes: []ExprNode{{}, call, {Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, {Kind: ExprBinary, Symbol: "==", Left: 1, Right: 2}},
		Root:  3, Source: "MUTATE() == 1", Contracts: contracts,
	}
	if value, ok := Verify(valid); !ok || value != Constant(1) {
		t.Fatalf("literal stateful result = %#v, %v", value, ok)
	}

	for _, test := range []struct {
		name   string
		nodes  []ExprNode
		args   []uint32
		root   uint32
		source string
	}{
		{
			name:  "comparison-fact",
			nodes: []ExprNode{{}, call, fact, {Kind: ExprBinary, Symbol: "==", Left: 1, Right: 2}},
			root:  3, source: "MUTATE() == X",
		},
		{
			name:  "and-fact",
			nodes: []ExprNode{{}, call, fact, literal, {Kind: ExprBinary, Symbol: "==", Left: 2, Right: 3}, {Kind: ExprBinary, Symbol: "&&", Left: 1, Right: 4}},
			root:  5, source: "MUTATE() && X == 0",
		},
		{
			name:  "conditional-fact",
			nodes: []ExprNode{{}, call, fact, literal, {Kind: ExprBinary, Symbol: "==", Left: 2, Right: 3}, {Kind: ExprConditional, Left: 1, Right: 4, Third: 3}},
			root:  5, source: "MUTATE() ? X == 0 # 0",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := ExprCertificate{Nodes: test.nodes, Args: test.args, Root: test.root, Source: test.source, Facts: factMap{"X": {Value: Constant(0), Auth: "x"}}, Contracts: contracts}
			if _, ok := Verify(certificate); ok {
				t.Fatal("mutable fact after stateful call was accepted")
			}
		})
	}
}

func TestVerifyRejectsNamedReadAfterStatefulCall(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "X"},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "SETVAR", First: 0, Count: 2},
			{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "X"},
			{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GETVAR", First: 2, Count: 1},
			{Kind: ExprBinary, Symbol: "+", Left: 3, Right: 5},
		},
		Args: []uint32{1, 2, 4}, Root: 6, Source: `SETVAR("X", 2) + GETVAR("X")`,
		Facts: factMap{"X": {Value: Constant(2), Auth: "read"}}, Contracts: proofcontracts.VerifierContracts,
		Profile: EngineEmueraEM, UseVerifierContracts: true,
	}
	baseline := certificate
	baseline.Root, baseline.Source = 5, `GETVAR("X")`
	if value, ok := Verify(baseline); !ok || value != Constant(2) {
		t.Fatalf("authenticated named read = %#v, %v", value, ok)
	}
	if _, ok, failure := VerifyWithFailure(certificate); ok || failure.Reason != "mutable-fact-after-stateful-call" {
		t.Fatalf("named-variable read rejection = %+v, valid=%v", failure, ok)
	}
}

func TestVerifyArrayBindsFactToSourceArrayAndIndexes(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$ARRAY:B:0", Value: Constant(7), Auth: "b", Present: true},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprArray, Symbol: "A", First: 0, Count: 1, Left: 1},
		},
		Args: []uint32{2}, Root: 3, Source: "A:0",
		Facts: factMap{"$ARRAY:B:0": {Value: Constant(7), Auth: "b"}},
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("array read accepted a fact from another array")
	}

	certificate.Nodes[1].Symbol = "$ARRAY:A:0"
	certificate.Facts = factMap{"$ARRAY:A:0": {Value: Constant(7), Auth: "b"}}
	if value, ok := Verify(certificate); !ok || value != Constant(7) {
		t.Fatalf("valid array fact rejected: %#v, %v", value, ok)
	}
}

func TestVerifyArrayBindsCharacterSelectorAliases(t *testing.T) {
	implicit := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$ARRAY:CFLAG:5:0", Value: Constant(7), Auth: "value", Present: true},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprArray, Symbol: "CFLAG", First: 0, Count: 1, Left: 1},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "TARGET", Value: Constant(5), Auth: "target", Present: true},
		},
		Args: []uint32{2}, Root: 3, Source: "CFLAG:0",
		Facts: factMap{
			"$ARRAY:CFLAG:5:0": {Value: Constant(7), Auth: "value"},
			"TARGET":           {Value: Constant(5), Auth: "target"},
		},
	}
	if value, ok := Verify(implicit); !ok || value != Constant(7) {
		t.Fatalf("implicit TARGET alias rejected: %#v, %v", value, ok)
	}
	implicit.Facts = factMap{
		"$ARRAY:CFLAG:5:0": {Value: Constant(7), Auth: "value"},
		"TARGET":           {Value: Constant(6), Auth: "target"},
	}
	if _, ok := Verify(implicit); ok {
		t.Fatal("implicit TARGET alias survived a selector mutation")
	}
	implicit.Facts = factMap{
		"$ARRAY:CFLAG:5:0": {Value: Constant(7), Auth: "value"},
		"TARGET":           {Value: Constant(5), Auth: "forged"},
	}
	if _, ok := Verify(implicit); ok {
		t.Fatal("implicit TARGET alias accepted a forged selector")
	}
	implicit.Facts = factMap{
		"$ARRAY:CFLAG:5:0": {Value: Constant(7), Auth: "value"},
		"TARGET":           {Value: Constant(5), Auth: "target"},
	}
	missing := implicit
	missing.Nodes = append([]ExprNode(nil), implicit.Nodes[:4]...)
	if _, ok := Verify(missing); ok {
		t.Fatal("implicit TARGET alias accepted a selector without a leaf")
	}

	explicit := ExprCertificate{
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$ARRAY:CFLAG:0", Value: Constant(9), Auth: "value", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ARG", Value: Constant(5), Auth: "arg", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "TARGET", Value: Constant(5), Auth: "target", Present: true},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprArray, Symbol: "CFLAG", First: 0, Count: 2, Left: 1},
		},
		Args: []uint32{2, 4}, Root: 5, Source: "CFLAG:ARG:0",
		Facts: factMap{
			"$ARRAY:CFLAG:0": {Value: Constant(9), Auth: "value"},
			"TARGET":         {Value: Constant(5), Auth: "target"},
			"ARG":            {Value: Constant(5), Auth: "arg"},
		},
	}
	if value, ok := Verify(explicit); !ok || value != Constant(9) {
		t.Fatalf("explicit ARG alias rejected: %#v, %v", value, ok)
	}
	explicit.Nodes[4].Value = Constant(1)
	explicit.Source = "CFLAG:ARG:1"
	if _, ok := Verify(explicit); ok {
		t.Fatal("explicit ARG alias survived an index mutation")
	}
}

func TestVerifyCharacterSelectorRespectsExactNamePolicy(t *testing.T) {
	policy := NamePolicy{Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact, Configured: true}
	certificate := ExprCertificate{
		NamePolicy: policy,
		Nodes: []ExprNode{
			{},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$ARRAY:CFLAG:0", Value: Constant(9), Auth: "value", Present: true},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ARG", Value: Constant(5), Auth: "arg", Present: true},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprArray, Symbol: "CFLAG", First: 0, Count: 2, Left: 1},
			{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "TARGET", Value: Constant(5), Auth: "target", Present: true},
		},
		Args: []uint32{2, 3}, Root: 4, Source: "CFLAG:ARG:0", Facts: factMap{
			"$ARRAY:CFLAG:0": {Value: Constant(9), Auth: "value"},
			"ARG":            {Value: Constant(5), Auth: "arg"},
			"TARGET":         {Value: Constant(5), Auth: "target"},
		},
	}
	if value, ok := Verify(certificate); !ok || value != Constant(9) {
		t.Fatalf("uppercase ARG alias = %#v, %v", value, ok)
	}
	certificate.Nodes[2].Symbol = "arg"
	certificate.Source = "CFLAG:arg:0"
	certificate.Facts = factMap{
		"$ARRAY:CFLAG:0": {Value: Constant(9), Auth: "value"},
		"arg":            {Value: Constant(5), Auth: "arg"},
		"TARGET":         {Value: Constant(5), Auth: "target"},
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("lowercase arg was folded into ARG under exact policy")
	}
}

func TestVerifyExactGroupComparison(t *testing.T) {
	for _, test := range []struct {
		name string
		want int
	}{
		{"GROUPMATCH", 1},
		{"NOSAMES", 0},
		{"ALLSAMES", 0},
	} {
		certificate := ExprCertificate{
			Nodes: []ExprNode{
				{},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(7)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(8)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(7)},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: test.name, Count: 3},
			},
			Args: []uint32{1, 2, 3}, Root: 4, Contracts: proofcontracts.VerifierContracts,
		}
		value, ok := Verify(certificate)
		if !ok || !value.Constant() || value.Min != test.want {
			t.Errorf("%s certificate = %#v, %v", test.name, value, ok)
		}
	}
}

func TestBuiltinResultFamilies(t *testing.T) {
	tests := []struct {
		name string
		args []Value
		want Value
		ok   bool
	}{
		{"ABS", []Value{Constant(-3)}, Constant(3), true},
		{"RAND", []Value{Constant(4)}, Interval(0, 3), true},
		{"TOSTR", []Value{Constant(12)}, String("12"), true},
		{"TOINT", []Value{String("12.9")}, Constant(12), true},
		{"TOINT", []Value{String("0x10")}, Constant(16), true},
		{"TOUPPER", []Value{String("abc")}, String("ABC"), true},
		{"TOLOWER", []Value{String("ABC")}, String("abc"), true},
		{"NOSAMES", []Value{Constant(0), Constant(-1), Constant(0)}, Constant(0), true},
		{"NOSAMES", []Value{String(""), String("0"), String("1")}, Constant(1), true},
		{"NOSAMES", []Value{String("a"), String("b"), String("a")}, Constant(0), true},
		{"GETDISPLAYLINE", []Value{Constant(-1)}, Unknown(), false},
		{"UNKNOWN", []Value{Constant(1)}, Unknown(), false},
	}
	for _, test := range tests {
		got, ok := builtinResult(test.name, test.args)
		if ok != test.ok || ok && got != test.want {
			t.Errorf("builtinResult(%s) = %#v, %v", test.name, got, ok)
		}
	}
}

func TestUnaryAndBinaryValueLattices(t *testing.T) {
	for _, test := range []struct {
		op    string
		value Value
		want  Value
	}{
		{"+", Interval(1, 2), Interval(1, 2)},
		{"-", Interval(1, 2), Interval(-2, -1)},
		{"!", Constant(0), Constant(1)},
		{"!", Interval(1, 2), Constant(0)},
		{"~", Interval(1, 2), Interval(^2, ^1)},
	} {
		if got := unary(test.op, test.value); got != test.want {
			t.Errorf("unary(%s, %#v) = %#v", test.op, test.value, got)
		}
	}
	for _, test := range []struct {
		op          string
		left, right Value
		want        Value
	}{
		{"+", Interval(1, 2), Interval(3, 4), Interval(4, 6)},
		{"-", Interval(1, 2), Interval(3, 4), Interval(-3, -1)},
		{"*", Interval(-2, 3), Interval(2, 4), Interval(-8, 12)},
		{"/", Interval(4, 8), Interval(2, 2), Interval(2, 4)},
		{"%", Interval(-5, 5), Constant(3), Interval(-2, 2)},
		{"==", Interval(1, 2), Interval(3, 4), Constant(0)},
		{"!=", Interval(1, 2), Interval(3, 4), Constant(1)},
		{"<", Interval(1, 2), Interval(3, 4), Constant(1)},
		{">=", Interval(1, 2), Interval(3, 4), Constant(0)},
		{"&&", Constant(0), Unknown(), Constant(0)},
		{"||", Constant(1), Unknown(), Constant(1)},
		{"^^", Constant(1), Constant(0), Constant(1)},
		{"!&", Constant(1), Constant(1), Constant(0)},
		{"!|", Constant(0), Constant(0), Constant(1)},
		{"+", String("a"), String("b"), String("ab")},
		{"==", String("a"), String("b"), Constant(0)},
	} {
		if got := binary(test.op, test.left, test.right); got != test.want {
			t.Errorf("binary(%s, %#v, %#v) = %#v", test.op, test.left, test.right, got)
		}
	}
}

func TestIncrementReplayPreservesIntervals(t *testing.T) {
	for _, test := range []struct {
		op   string
		want Value
	}{
		{op: "++", want: Interval(1, 2)},
		{op: "--", want: Interval(-1, 0)},
		{op: "++post", want: Interval(0, 1)},
		{op: "--post", want: Interval(0, 1)},
	} {
		got, valid := replayUnaryValue(test.op, Interval(0, 1), true)
		if !valid || got != test.want {
			t.Fatalf("%s replay=%+v/%v, want %+v/true", test.op, got, valid, test.want)
		}
	}
}

func TestHasZeroDivisionWalksExpressionDAG(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(4)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2},
		{Kind: ExprUnary, Symbol: "-", Left: 3},
	}, Root: 4}
	if !HasZeroDivision(certificate) {
		t.Fatal("zero division was not found")
	}
	certificate.Nodes[2].Value = Constant(2)
	if HasZeroDivision(certificate) {
		t.Fatal("nonzero divisor was rejected")
	}
}

func TestHasZeroDivisionRejectsUnverifiedStructure(t *testing.T) {
	valid := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2},
	}, Root: 3}
	if !HasZeroDivision(valid) {
		t.Fatal("valid zero division was not observed")
	}
	mutated := valid
	mutated.Nodes = append([]ExprNode(nil), valid.Nodes...)
	mutated.Nodes[1] = ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "UNKNOWN", First: 3, Count: 1}
	if HasZeroDivision(mutated) {
		t.Fatal("zero divisor hid an unauthenticated numerator binding")
	}
	mutated = valid
	mutated.Nodes = append([]ExprNode(nil), valid.Nodes...)
	mutated.Nodes[2] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ZERO", Value: Constant(0), Present: true}
	if HasZeroDivision(mutated) {
		t.Fatal("unauthenticated fact was accepted as zero division")
	}
	mutated = valid
	mutated.Nodes = append([]ExprNode(nil), valid.Nodes...)
	mutated.Nodes = append(mutated.Nodes, ExprNode{Kind: ExprUnary, Symbol: "INVALID", Left: 3})
	mutated.Root = 4
	if HasZeroDivision(mutated) {
		t.Fatal("invalid unary wrapper was accepted as zero division")
	}
	mutated = valid
	mutated.Nodes = append([]ExprNode(nil), valid.Nodes...)
	mutated.Nodes = append(mutated.Nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "UNKNOWN", First: 0, Count: 1})
	mutated.Args = []uint32{3}
	mutated.Root = 4
	if HasZeroDivision(mutated) {
		t.Fatal("invalid call wrapper was accepted as zero division")
	}
	mutated = valid
	mutated.Nodes = append([]ExprNode(nil), valid.Nodes...)
	mutated.Nodes = append(mutated.Nodes, ExprNode{Kind: ExprBinary, Symbol: "INVALID", Left: 1, Right: 3})
	mutated.Root = 4
	if HasZeroDivision(mutated) {
		t.Fatal("invalid binary wrapper was accepted as zero division")
	}
}

func TestHasZeroDivisionRequiresAllUnknownBranches(t *testing.T) {
	base := []ExprNode{
		{},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "FLAG", Value: Unknown(), Present: false},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 3},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
		{Kind: ExprConditional, Left: 1, Right: 4, Third: 5},
	}
	certificate := ExprCertificate{Nodes: base, Root: 6, Facts: factMap{}}
	if HasZeroDivision(certificate) {
		t.Fatal("one unknown conditional branch was treated as definite")
	}
	certificate.Nodes[5] = ExprNode{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 3}
	if !HasZeroDivision(certificate) {
		t.Fatal("both unknown conditional branches were not observed")
	}
	for _, operator := range []string{"&&", "||", "!&", "!|"} {
		certificate.Nodes[6] = ExprNode{Kind: ExprBinary, Symbol: operator, Left: 1, Right: 4}
		if HasZeroDivision(certificate) {
			t.Fatalf("unknown %s condition treated its right operand as mandatory", operator)
		}
	}
}

func TestIntegerBinaryOperatorsAndOverflow(t *testing.T) {
	tests := []struct {
		op          string
		left, right int
		want        int
		ok          bool
	}{
		{"+", 2, 3, 5, true}, {"-", 2, 3, -1, true}, {"*", 2, 3, 6, true},
		{"/", 7, 2, 3, true}, {"%", 7, 3, 1, true},
		{"==", 2, 2, 1, true}, {"!=", 2, 2, 0, true}, {"<>", 2, 3, 1, true},
		{"<", 2, 3, 1, true}, {"<=", 3, 3, 1, true}, {">", 3, 2, 1, true}, {">=", 3, 3, 1, true},
		{"&&", 1, 0, 0, true}, {"||", 1, 0, 1, true}, {"^^", 1, 0, 1, true},
		{"!&", 1, 1, 0, true}, {"!|", 0, 0, 1, true},
		{"&", 6, 3, 2, true}, {"|", 4, 1, 5, true}, {"^", 6, 3, 5, true},
		{"<<", 1, 2, 4, true}, {">>", 4, 2, 1, true},
		{"/", 1, 0, 0, false}, {"<<", 1, -1, 0, false}, {"?", 1, 1, 0, false},
		{"+", maxInt(), 1, 0, false}, {"-", minInt(), 1, 0, false}, {"*", maxInt(), 2, 0, false},
	}
	for _, test := range tests {
		got, ok := intBinary(test.op, test.left, test.right)
		if ok != test.ok || ok && got != test.want {
			t.Errorf("intBinary(%q, %d, %d) = %d, %v", test.op, test.left, test.right, got, ok)
		}
	}
}

func TestVerifyExpressionNodeFamilies(t *testing.T) {
	facts := factMap{
		"X": {Value: Interval(1, 3), Auth: "x"},
		"C": {Value: Interval(0, 1), Auth: "c"},
	}
	tests := []struct {
		name string
		cert ExprCertificate
		want Value
		ok   bool
	}{
		{
			name: "fact",
			cert: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Interval(1, 3), Auth: "x", Present: true}}, Root: 1, Facts: facts},
			want: Interval(1, 3), ok: true,
		},
		{
			name: "missing-fact",
			cert: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "Y"}}, Root: 1, Facts: facts},
			want: Unknown(), ok: true,
		},
		{
			name: "conditional-join",
			cert: ExprCertificate{Nodes: []ExprNode{
				{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "C", Value: Interval(0, 1), Auth: "c", Present: true},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(2)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(4)},
				{Kind: ExprConditional, Left: 1, Right: 2, Third: 3},
			}, Root: 4, Facts: facts},
			want: Interval(2, 4), ok: true,
		},
		{
			name: "exact-contract",
			cert: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "EXACT"}}, Root: 1, Contracts: map[string]Contract{"EXACT": {Disposition: "modeled", Result: ResultExact, Minimum: 3, Maximum: 3, MinArity: 0, MaxArity: 0, ResultMinArity: 0, ResultMaxArity: 0}}},
			want: Constant(3), ok: true,
		},
		{
			name: "void-contract",
			cert: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "VOID"}}, Root: 1, Contracts: map[string]Contract{"VOID": {Disposition: "modeled", Result: ResultVoid, MinArity: 0, MaxArity: 0}}},
			want: Unknown(), ok: true,
		},
		{
			name: "invalid-cycle",
			cert: ExprCertificate{Nodes: []ExprNode{{}, {Kind: ExprUnary, Symbol: "-", Left: 1}}, Root: 1},
			want: Unknown(), ok: false,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := Verify(test.cert)
			if got != test.want || ok != test.ok {
				t.Fatalf("Verify() = %#v, %v", got, ok)
			}
		})
	}
}

func TestZeroDivisionRespectsConditionalAndEagerArguments(t *testing.T) {
	nodes := []ExprNode{
		{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(-1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GCLEAR", First: 0, Count: 2},
	}
	certificate := ExprCertificate{Nodes: nodes, Args: []uint32{1, 3}, Root: 4, UseVerifierContracts: true}
	if HasZeroDivision(certificate) {
		t.Fatal("GCLEAR evaluated an argument after an invalid id")
	}
	certificate.Nodes[1].Value = Constant(1)
	if !HasZeroDivision(certificate) {
		t.Fatal("GCLEAR skipped an argument after a valid id")
	}
	certificate.Nodes = append(certificate.Nodes,
		ExprNode{Kind: ExprConditional, Left: 1, Right: 3, Third: 2},
	)
	certificate.Root = 5
	if !HasZeroDivision(certificate) {
		t.Fatal("selected conditional division was not found")
	}
}

func TestZeroDivisionChecksPresentResourceArguments(t *testing.T) {
	certificate := func(present int) ExprCertificate {
		return ExprCertificate{
			Nodes: []ExprNode{
				{},
				{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "m"},
				{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "k"},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
				{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
				{Kind: ExprBinary, Symbol: "/", Left: 3, Right: 4},
				{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:MAP:m", Value: Constant(present), Auth: "resource-state", Present: true},
				{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAP_SET", First: 0, Count: 3, Left: 6},
			},
			Args: []uint32{1, 2, 5}, Root: 7, Facts: factMap{"$STATE:MAP:m": {Value: Constant(present), Auth: "resource-state"}},
			Contracts: proofcontracts.VerifierContracts, Profile: EngineEmueraEM, UseVerifierContracts: true,
		}
	}
	if !HasZeroDivision(certificate(1)) {
		t.Fatal("present resource did not evaluate the late argument")
	}
	if HasZeroDivision(certificate(0)) {
		t.Fatal("absent resource evaluated the late argument")
	}
	if !HasLiteralZeroDivision(certificate(0)) {
		t.Fatal("literal load-time divisor was not found in an absent resource call")
	}
	literal := certificate(0)
	literal.Nodes[4] = ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "Z", Value: Constant(0), Auth: "z", Present: true}
	literal.Facts = factMap{"$STATE:MAP:m": {Value: Constant(0), Auth: "resource-state"}, "Z": {Value: Constant(0), Auth: "z"}}
	if HasLiteralZeroDivision(literal) {
		t.Fatal("mutable divisor was treated as a load-time literal")
	}
	for name, mutate := range map[string]func(*ExprCertificate){
		"missing state node auth": func(c *ExprCertificate) { c.Nodes[6].Auth = "" },
		"mismatched state fact": func(c *ExprCertificate) {
			c.Facts = factMap{"$STATE:MAP:other": {Value: Constant(1), Auth: "resource-state"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := certificate(1)
			mutate(&candidate)
			if HasZeroDivision(candidate) {
				t.Fatal("late argument used an unauthenticated resource state")
			}
		})
	}
}

func TestZeroDivisionChecksPresentDataTableCellArgument(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "table"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "id"},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "Z", Value: Constant(0), Auth: "z", Present: true},
		{Kind: ExprBinary, Symbol: "/", Left: 4, Right: 5},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ABS", First: 4, Count: 1, Left: 0},
		{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "$STATE:DT:table", Value: Constant(1), Auth: "dt", Present: true},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "DT_CELL_GET", First: 0, Count: 4, Left: 8},
	}, Args: []uint32{1, 2, 3, 7, 6}, Root: 9, Facts: factMap{
		"Z": {Value: Constant(0), Auth: "z"}, "$STATE:DT:table": {Value: Constant(1), Auth: "dt"},
	}, Contracts: proofcontracts.VerifierContracts, Profile: EngineEmueraEM, UseVerifierContracts: true}
	if !HasZeroDivision(c) {
		t.Fatal("present datatable did not evaluate its late argument")
	}
}

func TestAuthenticatedCurrentAlignmentComparison(t *testing.T) {
	certificate := ExprCertificate{Nodes: []ExprNode{
		{},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "CURRENTALIGN"},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "INVALID"},
		{Kind: ExprBinary, Symbol: "==", Left: 1, Right: 2},
	}, Root: 3, Source: `CURRENTALIGN() == "INVALID"`, UseVerifierContracts: true}
	if value, ok := Verify(certificate); !ok || value != Constant(0) {
		t.Fatalf("generated alignment domain comparison = %#v, %v", value, ok)
	}
	certificate.UseVerifierContracts = false
	if _, ok := Verify(certificate); ok {
		t.Fatal("unauthenticated alignment comparison was accepted")
	}
}

func TestCurrentAlignmentRequiresGeneratedContractOrCapability(t *testing.T) {
	certificate := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "CURRENTALIGN"}},
		Root:  1, Source: "CURRENTALIGN()",
		Contracts: map[string]Contract{"CURRENTALIGN": {
			Result: ResultUnknown, MinArity: 0, MaxArity: 0, Disposition: "modeled",
		}},
	}
	baseline := certificate
	baseline.UseVerifierContracts = true
	if value, ok := Verify(baseline); !ok || value.Tracked() {
		t.Fatalf("generated alignment contract = %#v, %v", value, ok)
	}
	if _, ok := Verify(certificate); ok {
		t.Fatal("custom CURRENTALIGN contract supplied an enum-domain value")
	}
}

func TestReplayFactRequiresAuthenticationForPresentFacts(t *testing.T) {
	facts := factMap{"VALUE": {Value: Constant(1), Auth: "value"}}
	base := ExprCertificate{
		Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "VALUE", Value: Constant(1), Auth: "value", Present: true}},
		Root:  1, Facts: facts,
	}
	if value, ok := Verify(base); !ok || value != Constant(1) {
		t.Fatalf("authenticated fact = %#v, %v", value, ok)
	}
	for name, certificate := range map[string]ExprCertificate{
		"missing node auth": func() ExprCertificate {
			clone := base
			clone.Nodes = append([]ExprNode(nil), base.Nodes...)
			clone.Nodes[1].Auth = ""
			return clone
		}(),
		"missing fact auth": func() ExprCertificate {
			clone := base
			clone.Facts = factMap{"VALUE": {Value: Constant(1)}}
			return clone
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := Verify(certificate); ok {
				t.Fatal("present fact without authentication was accepted")
			}
		})
	}
}

func TestResourceResultTransitions(t *testing.T) {
	tests := []struct {
		effect, transfer string
		current          Value
		want             Value
	}{
		{"map", "resource-exist", Constant(1), Constant(1)},
		{"map", "resource-exist", Unknown(), Interval(0, 1)},
		{"map", "resource-create", Constant(0), Constant(1)},
		{"map", "resource-conditional-create", Constant(1), Constant(0)},
		{"map", resourceReleaseTransfer, Unknown(), Constant(1)},
		{"datatable", resourceReleaseTransfer, Unknown(), Constant(1)},
		{"xml", resourceReleaseTransfer, Constant(0), Constant(0)},
		{"xml", resourceReleaseTransfer, Unknown(), Interval(0, 1)},
	}
	for _, test := range tests {
		if got := resourceResult(test.effect, test.transfer, test.current); got != test.want {
			t.Errorf("resourceResult(%q, %q, %#v) = %#v", test.effect, test.transfer, test.current, got)
		}
	}
}

func TestVerifierTextPrimitives(t *testing.T) {
	if !verifierASCII("ASCII") || verifierASCII("한글") {
		t.Fatal("ASCII verifier accepted the wrong domain")
	}
	for source, want := range map[string]int{"": 0, " 1": 0, "12": 12, "12.9": 12, "0b10": 2, "0x_1": 0, "0b_1": 0, "0x1_0": 0, "0b1_0": 0} {
		if got, ok := verifierToInt(source); !ok || got != want {
			t.Errorf("verifierToInt(%q) = %d, %v", source, got, ok)
		}
	}
	for _, source := range []string{"1.x", "0x1.0", "overflow999999999999999999999", "0x10000000000000000_1"} {
		if _, ok := verifierToInt(source); ok {
			t.Errorf("verifierToInt(%q) succeeded", source)
		}
	}
}

func TestReplayBuiltinSummaryFactUsesOnlyDerivedFactKeys(t *testing.T) {
	fact := func(symbol string) ExprCertificate {
		return ExprCertificate{
			Nodes: []ExprNode{{}, {Kind: ExprFact, Provenance: ImmutableFactProvenance, Symbol: symbol, Present: true, Value: Constant(1)}},
			Contracts: map[string]proofcontracts.Contract{
				"GETDOINGFUNCTION": {Disposition: "modeled", MinArity: 0, MaxArity: 0},
				"EXISTFUNCTION":    {Disposition: "modeled", MinArity: 1, MaxArity: 2},
			},
		}
	}
	certificate := fact("$CONTEXT:FUNCTION")
	value, ok := replayBuiltinSummaryFact(certificate, ExprNode{Symbol: "GETDOINGFUNCTION", Left: 1}, nil, func(id uint32) (Value, bool) {
		return certificate.Nodes[id].Value, true
	})
	if !ok || value != Constant(1) {
		t.Fatalf("context fact replay = %#v, %v", value, ok)
	}

	certificate = fact("$EXISTFUNCTION_CI:FOO")
	node := ExprNode{Symbol: "EXISTFUNCTION", Left: 1}
	value, ok = replayBuiltinSummaryFact(certificate, node, []Value{String("Foo"), Constant(1)}, func(id uint32) (Value, bool) {
		return certificate.Nodes[id].Value, true
	})
	if !ok || value != Constant(1) {
		t.Fatalf("case-insensitive function fact replay = %#v, %v", value, ok)
	}
	for _, args := range [][]Value{{String("Foo"), Unknown()}, {String("Foo"), Constant(0)}} {
		if _, ok := replayBuiltinSummaryFact(certificate, node, args, func(uint32) (Value, bool) { return Constant(1), true }); ok {
			t.Fatalf("non-derived function fact accepted for args %#v", args)
		}
	}
	certificate.Nodes[1].Symbol = "$UNRELATED"
	if _, ok := replayBuiltinSummaryFact(certificate, node, []Value{String("Foo"), Constant(1)}, func(uint32) (Value, bool) { return Constant(1), true }); ok {
		t.Fatal("unrelated authenticated fact accepted")
	}
}
