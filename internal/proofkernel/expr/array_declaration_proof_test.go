package expr

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type rawArrayDeclarations struct{ declaration source.Declaration }

func (r rawArrayDeclarations) LookupArrayDeclaration(string) (source.Declaration, bool) {
	return r.declaration, true
}

func TestArrayReadBoundsRequireDeclarationEvidence(t *testing.T) {
	const text = "#DIM A,1"
	declaration := source.Declaration{
		Kind: source.DeclarationArray, File: "main.erb", Line: 1, Name: "A",
		Source: text, Digest: evidence.DigestText(text), Dimensions: []int{100},
	}
	c := ExprCertificate{ArrayDeclarations: rawArrayDeclarations{declaration}}
	if certificateArrayReadBound(c, "A", []Value{Constant(50)}) {
		t.Fatal("unverified dimensions established an array bound")
	}
}
