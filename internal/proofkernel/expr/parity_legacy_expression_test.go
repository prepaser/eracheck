package expr

import pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"

import (
	"reflect"
	"testing"

	proofcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type legacyLoadReductionBuilder struct {
	nodes []ExprNode
	args  []uint32
}

func newLegacyLoadReductionBuilder() *legacyLoadReductionBuilder {
	return &legacyLoadReductionBuilder{nodes: []ExprNode{{}}}
}

func (b *legacyLoadReductionBuilder) integer(value int) uint32 {
	b.nodes = append(b.nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(value)})
	return uint32(len(b.nodes) - 1)
}

func (b *legacyLoadReductionBuilder) string(value string) uint32 {
	b.nodes = append(b.nodes, ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: value, Value: String(value)})
	return uint32(len(b.nodes) - 1)
}

func (b *legacyLoadReductionBuilder) binary(symbol string, left, right uint32) uint32 {
	b.nodes = append(b.nodes, ExprNode{Kind: ExprBinary, Symbol: symbol, Left: left, Right: right})
	return uint32(len(b.nodes) - 1)
}

func (b *legacyLoadReductionBuilder) array(name string, selectors ...uint32) uint32 {
	first := uint32(len(b.args))
	b.args = append(b.args, selectors...)
	b.nodes = append(b.nodes, ExprNode{Kind: ExprArray, Symbol: name, First: first, Count: uint32(len(selectors))})
	return uint32(len(b.nodes) - 1)
}

func (b *legacyLoadReductionBuilder) call(name string, args ...uint32) uint32 {
	first := uint32(len(b.args))
	b.args = append(b.args, args...)
	b.nodes = append(b.nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: name, First: first, Count: uint32(len(args))})
	return uint32(len(b.nodes) - 1)
}

func (b *legacyLoadReductionBuilder) certificate(root uint32) ExprCertificate {
	return ExprCertificate{Nodes: b.nodes, Args: b.args, Root: root, Contracts: proofcontracts.VerifierContracts, Profile: EngineEmueraEM, UseVerifierContracts: true}
}

func TestBuiltinArgumentOrderMatchesRuntimeEvaluation(t *testing.T) {
	for _, test := range []struct {
		name  string
		count int
		want  []int
	}{
		{"ERDNAME", 2, []int{1, 0}},
		{"ERDNAME", 3, []int{2, 1, 0}},
		{"GETNUM", 3, []int{2, 1, 0}},
		{"FINDELEMENT", 5, []int{2, 3, 4, 0, 1}},
		{"FINDLASTELEMENT", 4, []int{2, 3, 0, 1}},
		{"REPLACE", 3, []int{0, 1, 2}},
		{"REPLACE", 4, []int{0, 3, 1, 2}},
		{"CONVERT", 2, []int{1, 0}},
		{"STRCOUNT", 2, []int{1, 0}},
		{"DT_CELL_SET", 5, []int{0, 4, 1, 2, 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := BuiltinArgumentOrder(test.name, test.count); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("order=%v, want %v", got, test.want)
			}
		})
	}
}

func TestMetadataLoadReductionEvaluatesOptionalSelector(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ITEMPRICE", Value: Unknown(), Auth: "fact", Present: true})
	variable := uint32(len(b.nodes) - 1)
	key := b.string("KEY")
	selector := b.binary("/", b.integer(1), b.integer(0))
	node := ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "GETNUM", First: 0, Count: 3}
	root := uint32(len(b.nodes))
	certificate := ExprCertificate{Nodes: append(b.nodes, node), Args: append(b.args, variable, key, selector), Root: root, Facts: factMap{"ITEMPRICE": {Value: Unknown(), Auth: "fact"}}, Contracts: map[string]Contract{"GETNUM": {MinArity: 2, MaxArity: 3, ArgumentPolicy: "eager", Disposition: "modeled"}}, Profile: EngineEmueraEM}
	args, ok := nodeArgs(certificate, certificate.Nodes[certificate.Root])
	if !ok {
		t.Fatal("metadata call arguments were not bound")
	}
	if got, ok := loadTimeReductionArguments(certificate, certificate.Root, certificate.Nodes[certificate.Root], args); !ok || len(got) != 2 || got[0] != key || got[1] != selector {
		t.Fatalf("reduction arguments=%v, ok=%v, want [%d %d]", got, ok, key, selector)
	}
}

func TestHasLoadTimeZeroDivisionRecursesAuthenticatedOrdinaryCalls(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	zero := b.integer(0)
	one := b.integer(1)
	fault := b.binary("/", one, zero)
	nested := b.call("RAND", fault)
	formatted := b.call("TOSTR", nested)
	key := b.string("k")
	name := b.string("missing")
	root := b.call("MAP_SET", name, key, formatted)
	if !HasLoadTimeZeroDivision(b.certificate(root)) {
		t.Fatal("ordinary nested load reduction was not preflighted")
	}
}

func TestLoadTimeZeroDivisionRecognizesAuthenticatedRANDSelector(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	selector := b.array("RAND", b.binary("/", b.integer(1), b.integer(0)))
	formatted := b.call("TOSTR", selector)
	root := b.call("MAP_SET", b.string("missing"), b.string("key"), formatted)
	certificate := b.certificate(root)
	certificate.Source = `MAP_SET("missing","key",TOSTR(RAND:(1/0)))`
	if !HasLiteralZeroDivision(certificate) {
		t.Fatal("source-bound RAND selector fault was not found")
	}
	for _, test := range []struct {
		name string
		edit func(*ExprCertificate)
	}{
		{"source mismatch", func(c *ExprCertificate) { c.Source = `MAP_SET("missing","key",TOSTR(USER_VALUE:(1/0)))` }},
		{"unknown variable", func(c *ExprCertificate) {
			c.Nodes[selector].Symbol = "USER_VALUE"
			c.Source = `MAP_SET("missing","key",TOSTR(USER_VALUE:(1/0)))`
		}},
		{"string system array", func(c *ExprCertificate) {
			c.Nodes[selector].Symbol = "RESULTS"
			c.Source = `MAP_SET("missing","key",TOSTR(RESULTS:(1/0)))`
		}},
		{"exact lowercase name", func(c *ExprCertificate) {
			c.NamePolicy = NamePolicy{Configured: true, Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact}
			c.Nodes[selector].Symbol = "rand"
			c.Source = `MAP_SET("missing","key",TOSTR(rand:(1/0)))`
		}},
		{"conflicting declaration", func(c *ExprCertificate) {
			c.ArrayDeclarations = rawArrayDeclarations{declaration: source.Declaration{Name: "RAND", StringType: true}}
		}},
		{"unknown profile", func(c *ExprCertificate) { c.Profile = EngineProfile(255) }},
		{"unbound source", func(c *ExprCertificate) { c.Source = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := certificate
			candidate.Nodes = append([]ExprNode(nil), certificate.Nodes...)
			test.edit(&candidate)
			if HasLiteralZeroDivision(candidate) {
				t.Fatal("unsafe RAND selector type was accepted")
			}
		})
	}
}

func TestLoadTimeMetadataRejectsInvalidReference(t *testing.T) {
	for _, name := range []string{"RAND", "CHARANUM"} {
		t.Run(name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: name, Value: Unknown(), Auth: "ref", Present: true})
			variable := uint32(len(b.nodes) - 1)
			selector := b.array("RAND", b.binary("/", b.integer(1), b.integer(0)))
			metadata := b.call("GETNUM", variable, b.string("KEY"), selector)
			formatted := b.call("TOSTR", metadata)
			root := b.call("MAP_SET", b.string("missing"), b.string("key"), formatted)
			certificate := b.certificate(root)
			certificate.Source = `MAP_SET("missing","key",TOSTR(GETNUM(` + name + `,"KEY",RAND:(1/0))))`
			certificate.Facts = factMap{name: {Value: Unknown(), Auth: "ref"}}
			if HasLiteralZeroDivision(certificate) {
				t.Fatalf("invalid %s reference was accepted by GETNUM", name)
			}
		})
	}
}

type metadataDeclarationProofs struct{ matrixDeclarationProofs }

func (r metadataDeclarationProofs) LookupArrayDeclaration(name string) (source.Declaration, bool) {
	return r.declaration, name == r.declaration.Name
}

func (r metadataDeclarationProofs) LookupArrayDeclarationProof(name string) (evidence.ArrayDeclarationProof, bool) {
	return r.proof, name == r.declaration.Name && r.proof.Valid()
}

func TestLoadTimeMetadataRequiresAuthenticatedReference(t *testing.T) {
	declaration := source.Declaration{Kind: source.DeclarationArray, File: "MAIN.ERB", Line: 1, Name: "MYVAR", Source: "#DIM MYVAR, 5", Dimensions: []int{5}}
	declaration.Digest = evidence.DigestText(declaration.Source)
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: 1, Dimension: 1, Size: 5, Dimensions: declaration.Dimensions, PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "test", Authority: func() bool { return true }, Consumer: func(string) bool { return true }})
	if !ok {
		t.Fatal("declaration proof was not issued")
	}
	for _, test := range []struct {
		name         string
		declarations ArrayDeclarationReader
		want         bool
	}{
		{"ITEMPRICE", nil, true},
		{"MYVAR", metadataDeclarationProofs{matrixDeclarationProofs{declaration: declaration, proof: proof}}, true},
		{"MYVAR", metadataDeclarationProofs{matrixDeclarationProofs{declaration: declaration}}, false},
		{"USER_MISSING", nil, false},
		{"RAND", nil, false},
		{"CHARANUM", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: test.name, Value: Unknown(), Auth: "ref", Present: true})
			variable := uint32(len(b.nodes) - 1)
			selector := b.array("RAND", b.binary("/", b.integer(1), b.integer(0)))
			metadata := b.call("GETNUM", variable, b.string("KEY"), selector)
			root := b.call("MAP_SET", b.string("missing"), b.string("key"), b.call("TOSTR", metadata))
			c := b.certificate(root)
			c.Source = `MAP_SET("missing","key",TOSTR(GETNUM(` + test.name + `,"KEY",RAND:(1/0))))`
			c.Facts = factMap{test.name: {Value: Unknown(), Auth: "ref"}}
			c.ArrayDeclarations = test.declarations
			c.ArrayCatalogDigest = "test"
			if got := HasLiteralZeroDivision(c); got != test.want {
				t.Fatalf("fault = %v, want %v", got, test.want)
			}
		})
	}
}

func TestLoadTimeMetadataEvaluatesFoldedNumericKey(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ITEMPRICE", Value: Unknown(), Auth: "item", Present: true})
	item := uint32(len(b.nodes) - 1)
	key := b.binary("-", b.integer(1), b.integer(1))
	selector := b.array("RAND", b.binary("/", b.integer(1), b.integer(0)))
	metadata := b.call("ERDNAME", item, key, selector)
	root := b.call("MAP_SET", b.string("missing"), b.string("key"), metadata)
	certificate := b.certificate(root)
	certificate.Source = `MAP_SET("missing","key",ERDNAME(ITEMPRICE,1-1,RAND:(1/0)))`
	certificate.Facts = factMap{"ITEMPRICE": {Value: Unknown(), Auth: "item"}}
	if !HasLiteralZeroDivision(certificate) {
		t.Fatal("folded ERDNAME key did not reach its RAND selector")
	}
}

func TestLoadTimeMetadataSelectorFollowsRestructurePhase(t *testing.T) {
	for _, test := range []struct {
		name, key, source string
		constant          bool
		want              bool
	}{
		{"literal key", "KEY", `MAP_SET("missing","key",TOSTR(GETNUM(ITEMPRICE,"KEY",RAND:(1/0))))`, true, true},
		{"mutable key", "USER_S", `MAP_SET("missing","key",TOSTR(GETNUM(ITEMPRICE,USER_S,RAND:(1/0))))`, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "ITEMPRICE", Value: Unknown(), Auth: "item", Present: true})
			item := uint32(len(b.nodes) - 1)
			var key uint32
			if test.constant {
				key = b.string(test.key)
			} else {
				b.nodes = append(b.nodes, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: test.key, Value: String("KEY"), Auth: "key", Present: true})
				key = uint32(len(b.nodes) - 1)
			}
			selector := b.array("RAND", b.binary("/", b.integer(1), b.integer(0)))
			metadata := b.call("GETNUM", item, key, selector)
			formatted := b.call("TOSTR", metadata)
			root := b.call("MAP_SET", b.string("missing"), b.string("key"), formatted)
			certificate := b.certificate(root)
			certificate.Source = test.source
			certificate.Facts = factMap{"ITEMPRICE": {Value: Unknown(), Auth: "item"}, "USER_S": {Value: String("KEY"), Auth: "key"}}
			if got := HasLiteralZeroDivision(certificate); got != test.want {
				t.Fatalf("metadata selector fault = %v, want %v", got, test.want)
			}
		})
	}
}

func TestHasLoadTimeZeroDivisionDoesNotFoldNonfoldableCalls(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	one, zero := b.integer(1), b.integer(0)
	divisor := b.binary("/", b.call("RAND", one), zero)
	formatted := b.call("TOSTR", divisor)
	root := b.call("MAP_SET", b.string("missing"), b.string("k"), formatted)
	if HasLoadTimeZeroDivision(b.certificate(root)) {
		t.Fatal("nonfoldable RAND call was treated as a load-time constant")
	}
}

func TestHasLoadTimeZeroDivisionRejectsStringArithmetic(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	one, zero := b.integer(1), b.integer(0)
	for _, operator := range []string{"/", "%"} {
		root := b.binary(operator, b.string("text"), zero)
		if HasLoadTimeZeroDivision(b.certificate(root)) {
			t.Fatalf("string %s zero divisor was treated as valid arithmetic", operator)
		}
		root = b.binary(operator, one, b.string("text"))
		if HasLoadTimeZeroDivision(b.certificate(root)) {
			t.Fatalf("string %s divisor was treated as valid arithmetic", operator)
		}
	}
	inner := b.binary("/", one, zero)
	parent := b.binary("+", b.string("text"), inner)
	if HasLoadTimeZeroDivision(b.certificate(parent)) {
		t.Fatal("division inside an invalid string/integer parent was treated as load-time arithmetic")
	}
	for _, operands := range [][2]uint32{{inner, b.string("text")}, {b.string("text"), inner}} {
		parent := b.binary("*", operands[0], operands[1])
		if !HasLoadTimeZeroDivision(b.certificate(parent)) {
			t.Fatal("valid mixed multiplication hid a nested literal division")
		}
		invalidParent := b.binary("+", parent, b.integer(1))
		if HasLoadTimeZeroDivision(b.certificate(invalidParent)) {
			t.Fatal("invalid mixed multiplication parent exposed a nested literal division")
		}
	}
	b = newLegacyLoadReductionBuilder()
	condition := b.binary("!=", b.string("a"), b.string("b"))
	fault := b.binary("/", b.integer(1), b.integer(0))
	two := b.integer(2)
	b.nodes = append(b.nodes, ExprNode{Kind: ExprConditional, Left: condition, Right: fault, Third: two})
	if !HasLoadTimeZeroDivision(b.certificate(uint32(len(b.nodes) - 1))) {
		t.Fatal("string != comparison did not preserve the selected literal division")
	}
}

func TestHasLoadTimeZeroDivisionEvaluatesConstantCalls(t *testing.T) {
	for _, test := range []struct {
		name string
		make func(*legacyLoadReductionBuilder) uint32
	}{
		{"TOINT", func(b *legacyLoadReductionBuilder) uint32 { return b.call("TOINT", b.string("0")) }},
		{"ABS", func(b *legacyLoadReductionBuilder) uint32 { return b.call("ABS", b.integer(0)) }},
		{"SIGN", func(b *legacyLoadReductionBuilder) uint32 { return b.call("SIGN", b.integer(0)) }},
		{"POWER", func(b *legacyLoadReductionBuilder) uint32 { return b.call("POWER", b.integer(0), b.integer(1)) }},
		{"HTML_STRINGLEN", func(b *legacyLoadReductionBuilder) uint32 { return b.call("HTML_STRINGLEN", b.string("")) }},
		{"ISNUMERIC", func(b *legacyLoadReductionBuilder) uint32 { return b.call("ISNUMERIC", b.string("")) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newLegacyLoadReductionBuilder()
			one := b.integer(1)
			divisor := test.make(b)
			root := b.binary("/", one, divisor)
			if !HasLoadTimeZeroDivision(b.certificate(root)) {
				t.Fatalf("constant %s divisor was not evaluated", test.name)
			}
		})
	}
}

func TestHasLoadTimeZeroDivisionUsesUniqueReductionArguments(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	one, zero := b.integer(1), b.integer(0)
	fault := b.binary("/", one, zero)
	x, y, replacement := b.string("x"), b.string("x"), b.string("y")
	replace := b.call("REPLACE", x, y, replacement, fault)
	if !HasLoadTimeZeroDivision(b.certificate(replace)) {
		t.Fatal("REPLACE selected argument was not preflighted")
	}

	b = newLegacyLoadReductionBuilder()
	one, zero = b.integer(1), b.integer(0)
	fault = b.binary("/", one, zero)
	format := b.call("STRFORM", b.call("TOSTR", fault))
	if !HasLoadTimeZeroDivision(b.certificate(format)) {
		t.Fatal("STRFORM selected argument was not preflighted")
	}
}

func TestHasLoadTimeZeroDivisionPreservesLoadTimeDeadBranches(t *testing.T) {
	b := newLegacyLoadReductionBuilder()
	zero, one := b.integer(0), b.integer(1)
	fault := b.binary("/", one, zero)
	short := b.binary("&&", zero, fault)
	if !HasLoadTimeZeroDivision(b.certificate(short)) {
		t.Fatal("dead logical branch was not preflighted")
	}
}

func TestExpressionCertificateRejectsMaskedArithmeticFailure(t *testing.T) {
	for _, operator := range []string{"/", "%"} {
		c := ExprCertificate{Nodes: []ExprNode{{},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
			{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
			{Kind: ExprBinary, Symbol: operator, Left: 1, Right: 2},
			{Kind: ExprBinary, Symbol: "&&", Left: 3, Right: 2},
		}, Root: 4}
		if value, ok := Verify(c); ok {
			t.Fatalf("masked %s fault certified: %+v", operator, value)
		}
		c.Nodes[4].Left, c.Nodes[4].Right = 2, 3
		if value, ok := Verify(c); !ok || value != Constant(0) {
			t.Fatalf("skipped %s fault invalidated expression: %+v/%v", operator, value, ok)
		}
	}
}

func TestZeroDivisionObservesArrayIndexBeforeElementRead(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2},
		{Kind: ExprArray, Symbol: "ARR", Count: 1},
	}, Root: 4, Args: []uint32{3}, Source: "ARR:(1 / 0)", Facts: factMap{}}
	if !HasZeroDivision(c) {
		t.Fatal("failing index was hidden by the unknown element value")
	}
}

func TestDivisionReplayDoesNotEvaluateNumeratorWhenDivisorIsZero(t *testing.T) {
	for _, operator := range []string{"/", "%"} {
		replay := func(id uint32) (Value, bool) {
			if id != 2 {
				t.Fatal("numerator evaluated before throwing on zero divisor")
			}
			return Constant(0), true
		}
		if _, valid := replayBinary(ExprCertificate{}, ExprNode{Symbol: operator, Left: 1, Right: 2}, replay); valid {
			t.Fatal("zero division produced a value")
		}
	}
}

func TestZeroDivisorDoesNotAuthenticateStringNumerator(t *testing.T) {
	c := ExprCertificate{Nodes: []ExprNode{{},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text", Value: String("text")},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 1, Right: 2},
	}, Root: 3}
	if HasZeroDivision(c) {
		t.Fatal("invalid arithmetic type accepted")
	}
}

func TestZeroDivisionBuiltinChecksEarlierArgumentTypes(t *testing.T) {
	c := ExprCertificate{UseVerifierContracts: true, Nodes: []ExprNode{{},
		{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "text", Value: String("text")},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
		{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)},
		{Kind: ExprBinary, Symbol: "/", Left: 2, Right: 3},
		{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "MAX", Count: 2},
	}, Args: []uint32{1, 4}, Root: 5}
	if HasZeroDivision(c) {
		t.Fatal("invalid builtin argument type hidden by later zero divisor")
	}
	c.Nodes[1] = ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}
	if !HasZeroDivision(c) {
		t.Fatal("valid builtin did not expose evaluated zero divisor")
	}
	c.Nodes = append(c.Nodes,
		ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "a", Value: String("a")},
		ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "b", Value: String("b")},
		ExprNode{Kind: ExprBinary, Symbol: "+", Left: 6, Right: 7})
	c.Args[0] = 8
	if HasZeroDivision(c) {
		t.Fatal("string concatenation accepted as integer builtin actual")
	}
}

func TestIntervalRemainderRejectsSignedMinimumOverflow(t *testing.T) {
	for _, left := range []Value{Constant(minInt()), Interval(minInt(), minInt()+1)} {
		if value := binary("%", left, Constant(-1)); value.Tracked() {
			t.Fatalf("overflowing remainder was proven: %+v", value)
		}
	}
	if value := pksyntax.BinaryResult("%", pksyntax.KnownConstant(Constant(minInt())), pksyntax.KnownConstant(Constant(-1))); value.State != pksyntax.ConstantFault {
		t.Fatalf("exact overflowing remainder was not a fault: %+v", value)
	}
	if value := binary("%", Interval(minInt()+1, -1), Constant(-1)); value != Constant(0) {
		t.Fatalf("valid remainder lost precision: %+v", value)
	}
}

func legacyProfileBuiltinCertificate(name string, profile EngineProfile, args ...ExprNode) ExprCertificate {
	nodes := []ExprNode{{}}
	indexes := make([]uint32, len(args))
	for i, arg := range args {
		indexes[i] = uint32(len(nodes))
		nodes = append(nodes, arg)
	}
	nodes = append(nodes, ExprNode{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: name, First: 0, Count: uint32(len(indexes))})
	return ExprCertificate{Nodes: nodes, Args: indexes, Root: uint32(len(nodes) - 1), Contracts: proofcontracts.VerifierContracts, Profile: profile}
}

func TestProfileSensitiveBuiltinResultsRequireAuthenticatedProfile(t *testing.T) {
	integer := ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(12)}
	textI := ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "i"}
	textUpperI := ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "I"}
	textA := ExprNode{Kind: ExprString, Provenance: LiteralProvenance, Symbol: "a"}
	for _, test := range []struct {
		label   string
		name    string
		profile EngineProfile
		args    []ExprNode
		tracked bool
	}{
		{"TOSTR-common", "TOSTR", EngineCommon, []ExprNode{integer}, true},
		{"TOSTR-1824", "TOSTR", EngineEmuera1824, []ExprNode{integer}, true},
		{"TOSTR-EM", "TOSTR", EngineEmueraEM, []ExprNode{integer}, true},
		{"TOUPPER-common-ambiguous", "TOUPPER", EngineCommon, []ExprNode{textI}, false},
		{"TOUPPER-1824-ambiguous", "TOUPPER", EngineEmuera1824, []ExprNode{textI}, false},
		{"TOUPPER-EM", "TOUPPER", EngineEmueraEM, []ExprNode{textI}, true},
		{"TOUPPER-common-stable", "TOUPPER", EngineCommon, []ExprNode{textA}, true},
		{"TOLOWER-common-ambiguous", "TOLOWER", EngineCommon, []ExprNode{textUpperI}, false},
	} {
		value, valid := Verify(legacyProfileBuiltinCertificate(test.name, test.profile, test.args...))
		if test.tracked && !valid || value.Tracked() != test.tracked {
			t.Errorf("%s Verify = %#v, %t; tracked=%t want %t", test.label, value, valid, value.Tracked(), test.tracked)
		}
	}
}
