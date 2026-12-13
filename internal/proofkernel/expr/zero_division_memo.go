package expr

import (
	"reflect"
	"slices"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

type zeroDivisionArrayDeclaration struct {
	declaration source.Declaration
	proof       evidence.ArrayDeclarationProof
}

type zeroDivisionArrays struct {
	source ArrayDeclarationReader
	values map[string]zeroDivisionArrayDeclaration
}

func (arrays *zeroDivisionArrays) LookupArrayDeclaration(name string) (source.Declaration, bool) {
	if value, ok := arrays.values[name]; ok {
		return value.declaration, true
	}
	return arrays.source.LookupArrayDeclaration(name)
}

func (arrays *zeroDivisionArrays) LookupArrayDeclarationProof(name string) (evidence.ArrayDeclarationProof, bool) {
	if value, ok := arrays.values[name]; ok {
		return value.proof, true
	}
	reader, ok := arrays.source.(ArrayDeclarationProofReader)
	if !ok {
		return evidence.ArrayDeclarationProof{}, false
	}
	return reader.LookupArrayDeclarationProof(name)
}

func sameArrayDeclaration(a, b source.Declaration) bool {
	return reflect.DeepEqual(a, b)
}

func newZeroDivisionArrays(c ExprCertificate) *zeroDivisionArrays {
	if len(c.Nodes) <= 64 || c.Source == "" || c.ArrayDeclarations == nil {
		return nil
	}
	reader, ok := c.ArrayDeclarations.(ArrayDeclarationProofReader)
	if !ok {
		return nil
	}
	arrays := &zeroDivisionArrays{source: c.ArrayDeclarations, values: make(map[string]zeroDivisionArrayDeclaration)}
	for _, node := range c.Nodes {
		if node.Kind != ExprArray {
			continue
		}
		canonical, ok := c.NamePolicy.Normalize(NameVariables, node.Symbol)
		if !ok || canonical == "" {
			return nil
		}
		for _, name := range []string{node.Symbol, canonical} {
			if _, ok := arrays.values[name]; ok {
				continue
			}
			declaration, found := arrays.source.LookupArrayDeclaration(name)
			if !found || !c.NamePolicy.Equal(NameVariables, declaration.Name, name) {
				return nil
			}
			proof, found := reader.LookupArrayDeclarationProof(name)
			if !found || !proof.PrivateSnapshot() || !arrayDeclarationProofMatchesWithProof(c, declaration, proof) {
				return nil
			}
			declaration.Dimensions = slices.Clone(declaration.Dimensions)
			arrays.values[name] = zeroDivisionArrayDeclaration{declaration: declaration, proof: proof}
		}
	}
	if len(arrays.values) == 0 {
		return nil
	}
	return arrays
}

func (arrays *zeroDivisionArrays) unchanged(c ExprCertificate) bool {
	c.ArrayDeclarations = arrays.source
	c.zeroDivisionArrays = nil
	reader := arrays.source.(ArrayDeclarationProofReader)
	for name, value := range arrays.values {
		declaration, found := arrays.source.LookupArrayDeclaration(name)
		if !found || !sameArrayDeclaration(declaration, value.declaration) || !value.proof.PrivateSnapshot() || !arrayDeclarationProofMatchesWithProof(c, declaration, value.proof) {
			return false
		}
		proof, found := reader.LookupArrayDeclarationProof(name)
		if !found || !proof.PrivateSnapshot() || !arrayDeclarationProofMatchesWithProof(c, declaration, proof) {
			return false
		}
	}
	return true
}

type zeroDivisionMemo struct {
	values    []Value
	valid     []bool
	visiting  []bool
	prefix    []bool
	active    []bool
	kinds     []ValueKind
	kindKnown []bool
	kindDone  []bool
	facts     *zeroDivisionFacts
}

type zeroDivisionFact struct {
	value Fact
	found bool
}

type zeroDivisionFacts struct {
	source FactReader
	values map[string]zeroDivisionFact
}

func (facts *zeroDivisionFacts) Lookup(name string) (Fact, bool) {
	if cached, ok := facts.values[name]; ok {
		return cached.value, cached.found
	}
	value, found := facts.source.Lookup(name)
	facts.values[name] = zeroDivisionFact{value: value, found: found}
	return value, found
}

func (facts *zeroDivisionFacts) unchanged() bool {
	for name, previous := range facts.values {
		value, found := facts.source.Lookup(name)
		if found != previous.found || found && value != previous.value {
			return false
		}
	}
	return true
}

// Reuse is limited to effect-free postorder expressions, and borrowed facts are rechecked before accepting a proof.
func newZeroDivisionMemo(c ExprCertificate) *zeroDivisionMemo {
	if len(c.Nodes) <= 64 || len(c.SummaryActuals) != 0 || len(c.SummaryApplications) != 0 || len(c.AggregateProofs) != 0 || c.Alignment != nil {
		return nil
	}
	for index := 1; index < len(c.Nodes); index++ {
		node := c.Nodes[index]
		child := func(id uint32) bool { return id != 0 && int(id) < index }
		switch node.Kind {
		case ExprInteger:
		case ExprFact:
			if node.Value.Kind == StringValue {
				return nil
			}
		case ExprUnary:
			if (node.Symbol != "+" && node.Symbol != "-" && node.Symbol != "!" && node.Symbol != "~") || !child(node.Left) {
				return nil
			}
		case ExprSubstitution:
			if !child(node.Left) {
				return nil
			}
		case ExprBinary:
			if !validZeroDivisionBinaryOperator(node.Symbol) || !child(node.Left) || !child(node.Right) {
				return nil
			}
		case ExprConditional:
			if !child(node.Left) || !child(node.Right) || !child(node.Third) {
				return nil
			}
		case ExprArray:
			if c.zeroDivisionArrays == nil || node.Left != 0 && !child(node.Left) {
				return nil
			}
			args, ok := nodeArgs(c, node)
			if !ok {
				return nil
			}
			for _, id := range args {
				if !child(id) {
					return nil
				}
			}
		default:
			return nil
		}
	}
	return &zeroDivisionMemo{
		values: make([]Value, len(c.Nodes)), valid: make([]bool, len(c.Nodes)), visiting: make([]bool, len(c.Nodes)),
		prefix: make([]bool, len(c.Nodes)), active: make([]bool, len(c.Nodes)),
		kinds: make([]ValueKind, len(c.Nodes)), kindKnown: make([]bool, len(c.Nodes)), kindDone: make([]bool, len(c.Nodes)),
	}
}
