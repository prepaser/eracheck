package expr

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type memoArrayReader struct {
	declaration source.Declaration
	proof       evidence.ArrayDeclarationProof
}

func (r *memoArrayReader) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return r.declaration, true
}

func (r *memoArrayReader) LookupArrayDeclarationProof(string) (evidence.ArrayDeclarationProof, bool) {
	return r.proof, true
}

type memoArrayFacts struct{ lookup func() (Fact, bool) }

func (f memoArrayFacts) Lookup(string) (Fact, bool) { return f.lookup() }

func memoArrayCertificate(t *testing.T, index int) (ExprCertificate, *memoArrayReader, *bool) {
	t.Helper()
	declaration := source.Declaration{Kind: source.DeclarationArray, File: "MAIN.ERB", Line: 2, Name: "USER_A", Source: "#DIM USER_A, 1", Dimensions: []int{1}}
	declaration.Digest = evidence.DigestText(declaration.Source)
	alive := true
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{
		Source: declaration.Source, SourceSHA256: declaration.Digest, File: declaration.File, Name: declaration.Name, Line: declaration.Line,
		Dimension: 1, Size: 1, Dimensions: declaration.Dimensions, PolicyRevision: policy.DefaultNamePolicy().Revision(), CatalogDigest: "catalog", Owner: "MAIN",
		Authority: func() bool { return alive }, Consumer: func(owner string) bool { return owner == "MAIN" }, Snapshot: func() bool { return alive },
	})
	if !ok {
		t.Fatal("proof was not issued")
	}
	reader := &memoArrayReader{declaration: declaration, proof: proof}
	c := ExprCertificate{Nodes: []ExprNode{{}}, ArrayDeclarations: reader, ArrayCatalogDigest: "catalog", FunctionOwner: "MAIN", NamePolicy: policy.DefaultNamePolicy(), Profile: EngineEmueraEM, UseVerifierContracts: true}
	var text strings.Builder
	for i := range 24 {
		c.Nodes = append(c.Nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(index)})
		c.Args = append(c.Args, uint32(len(c.Nodes)-1))
		c.Nodes = append(c.Nodes, ExprNode{Kind: ExprArray, Symbol: "USER_A", First: uint32(i), Count: 1})
		array := uint32(len(c.Nodes) - 1)
		if i == 0 {
			c.Root = array
		} else {
			c.Nodes = append(c.Nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: c.Root, Right: array})
			c.Root = uint32(len(c.Nodes) - 1)
			text.WriteString("+")
		}
		if index == 0 {
			text.WriteString("USER_A:0")
		} else {
			text.WriteString("USER_A:1")
		}
	}
	c.Nodes = append(c.Nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)}, ExprNode{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "USER_X", Value: Constant(0), Auth: "x", Present: true})
	c.Nodes = append(c.Nodes, ExprNode{Kind: ExprBinary, Symbol: "/", Left: uint32(len(c.Nodes) - 2), Right: uint32(len(c.Nodes) - 1)})
	c.Nodes = append(c.Nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: c.Root, Right: uint32(len(c.Nodes) - 1)})
	c.Root = uint32(len(c.Nodes) - 1)
	c.Source = text.String() + "+1/USER_X"
	c.Facts = factMap{"USER_X": {Value: Constant(0), Auth: "x"}}
	return c, reader, &alive
}

func TestZeroDivisionArrayMemoBoundaries(t *testing.T) {
	c, _, _ := memoArrayCertificate(t, 0)
	if newZeroDivisionMemo(c) != nil || !HasZeroDivision(c) || !HasZeroDivisionWithArraySnapshot(c) {
		t.Fatal("array proof or generic fallback failed")
	}
	arrays := newZeroDivisionArrays(c)
	c.zeroDivisionArrays = arrays
	if arrays == nil || newZeroDivisionMemo(c) == nil {
		t.Fatal("authenticated array snapshot was not admitted")
	}
	for _, tc := range []struct {
		name   string
		change func(*ExprCertificate, *memoArrayReader, *bool)
	}{
		{"source", func(c *ExprCertificate, _ *memoArrayReader, _ *bool) { c.Source += "+1" }},
		{"owner", func(c *ExprCertificate, _ *memoArrayReader, _ *bool) { c.FunctionOwner = "OTHER" }},
		{"catalog", func(c *ExprCertificate, _ *memoArrayReader, _ *bool) { c.ArrayCatalogDigest = "other" }},
		{"policy", func(c *ExprCertificate, _ *memoArrayReader, _ *bool) {
			c.NamePolicy = NamePolicy{Configured: true, Variables: NameMatchExact, Functions: NameMatchExact, Labels: NameMatchExact}
		}},
		{"declaration", func(_ *ExprCertificate, r *memoArrayReader, _ *bool) { r.declaration.Dimensions = []int{2} }},
		{"proof", func(_ *ExprCertificate, r *memoArrayReader, _ *bool) { r.proof = evidence.ArrayDeclarationProof{} }},
		{"authority", func(_ *ExprCertificate, _ *memoArrayReader, alive *bool) { *alive = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, reader, alive := memoArrayCertificate(t, 0)
			tc.change(&current, reader, alive)
			if HasZeroDivisionWithArraySnapshot(current) {
				t.Fatal("invalid authority was accepted")
			}
		})
	}
	outOfBounds, _, _ := memoArrayCertificate(t, 1)
	if HasZeroDivisionWithArraySnapshot(outOfBounds) {
		t.Fatal("out-of-bounds prefix was accepted")
	}
	safe, _, _ := memoArrayCertificate(t, 0)
	denominator := safe.Nodes[safe.Root].Right
	fact := safe.Nodes[denominator].Right
	safe.Nodes[fact].Value = Constant(1)
	safe.Facts = factMap{"USER_X": {Value: Constant(1), Auth: "x"}}
	if HasZeroDivisionWithArraySnapshot(safe) {
		t.Fatal("safe denominator was reported")
	}
	short, _, _ := memoArrayCertificate(t, 0)
	division := short.Nodes[short.Root].Right
	left := short.Nodes[short.Root].Left
	short.Nodes = append(short.Nodes, ExprNode{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(0)})
	zero := uint32(len(short.Nodes) - 1)
	short.Nodes = append(short.Nodes, ExprNode{Kind: ExprBinary, Symbol: "&&", Left: zero, Right: division})
	short.Nodes = append(short.Nodes, ExprNode{Kind: ExprBinary, Symbol: "+", Left: left, Right: uint32(len(short.Nodes) - 1)})
	short.Root = uint32(len(short.Nodes) - 1)
	short.Source = strings.TrimSuffix(short.Source, "+1/USER_X") + "+(0&&1/USER_X)"
	if HasZeroDivisionWithArraySnapshot(short) {
		t.Fatal("short-circuited division was reported")
	}
}

func TestZeroDivisionArrayMemoDoesNotAdmitLiveProof(t *testing.T) {
	c, reader, _ := memoArrayCertificate(t, 0)
	d := reader.declaration
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{
		Source: d.Source, SourceSHA256: d.Digest, File: d.File, Name: d.Name, Line: d.Line, Dimension: 1, Size: 1,
		Dimensions: d.Dimensions, PolicyRevision: c.NamePolicy.Revision(), CatalogDigest: c.ArrayCatalogDigest, Owner: c.FunctionOwner,
		Authority: func() bool { return true }, Consumer: func(owner string) bool { return owner == "MAIN" },
	})
	if !ok {
		t.Fatal("live proof was not issued")
	}
	reader.proof = proof
	if newZeroDivisionArrays(c) != nil || !HasZeroDivision(c) || !HasZeroDivisionWithArraySnapshot(c) {
		t.Fatal("live provider did not retain ordinary verification")
	}
}

func TestZeroDivisionArrayMemoBindsLookupName(t *testing.T) {
	c, reader, _ := memoArrayCertificate(t, 0)
	reader.declaration.Name = "USER_B"
	reader.declaration.Source = "#DIM USER_B, 1"
	reader.declaration.Digest = evidence.DigestText(reader.declaration.Source)
	d := reader.declaration
	proof, ok := evidence.IssueArrayDeclarationProof(evidence.ArrayDeclarationProofInput{
		Source: d.Source, SourceSHA256: d.Digest, File: d.File, Name: d.Name, Line: d.Line, Dimension: 1, Size: 1,
		Dimensions: d.Dimensions, PolicyRevision: c.NamePolicy.Revision(), CatalogDigest: c.ArrayCatalogDigest, Owner: c.FunctionOwner,
		Authority: func() bool { return true }, Consumer: func(owner string) bool { return owner == "MAIN" }, Snapshot: func() bool { return true },
	})
	if !ok {
		t.Fatal("proof was not issued")
	}
	reader.proof = proof
	if newZeroDivisionArrays(c) != nil || HasZeroDivisionWithArraySnapshot(c) {
		t.Fatal("a different declaration was accepted for the array")
	}
}

func TestZeroDivisionArrayMemoRechecksBorrowedInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*memoArrayReader, *bool)
	}{
		{"declaration", func(r *memoArrayReader, _ *bool) { r.declaration.Dimensions[0] = 2 }},
		{"proof", func(r *memoArrayReader, _ *bool) { r.proof = evidence.ArrayDeclarationProof{} }},
		{"authority", func(_ *memoArrayReader, alive *bool) { *alive = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, reader, alive := memoArrayCertificate(t, 0)
			c.Facts = memoArrayFacts{lookup: func() (Fact, bool) {
				tc.change(reader, alive)
				return Fact{Value: Constant(0), Auth: "x"}, true
			}}
			if HasZeroDivisionWithArraySnapshot(c) {
				t.Fatal("changed input was accepted")
			}
		})
	}
	c, _, _ := memoArrayCertificate(t, 0)
	c.Facts = &changingZeroDivisionFacts{}
	if HasZeroDivisionWithArraySnapshot(c) {
		t.Fatal("changed fact was accepted")
	}
}
