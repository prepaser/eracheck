package graph

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// OrdinaryZeroAlias binds the two spellings of an ordinary one-dimensional
// variable to its source declaration and function.
func (a *CFGAuthority) OrdinaryZeroAlias(identity, left, right string) bool {
	if a == nil || !a.Valid() {
		return false
	}
	x, y := storage.ParseFact(left), storage.ParseFact(right)
	if x.Array == y.Array || x.Base == "" || x.Base != y.Base ||
		x.Array && !x.IsZeroElement() || y.Array && !y.IsZeroElement() {
		return false
	}
	shapes, ok := a.VariableShapes()
	if !ok {
		return false
	}
	for offset := 0; offset < len(identity); {
		separator := strings.Index(identity[offset:], ":@")
		if separator < 0 {
			return false
		}
		offset += separator + 1
		owner, _, ok := syntax.SignatureHeader(identity[offset:])
		if ok {
			if base, qualifier, qualified := storage.SplitQualifiedLocal(x.Base); qualified {
				names := a.Context().NamePolicy()
				base, baseOK := names.Normalize(policy.NameVariables, base)
				qualifier, ownerOK := names.Normalize(policy.NameFunctions, qualifier)
				if !baseOK || !ownerOK || base == "" || qualifier == "" || !shapes.NoVisibleDeclarationAt(owner, base, identity) {
					return false
				}
				snapshot, found := a.Catalog().InspectFunctionSnapshot(qualifier)
				if !found || !snapshot.Valid() {
					return false
				}
				header := snapshot.Header()
				storageIdentity := fmt.Sprintf("%s:%d:%s", header.File, header.Line, header.Text)
				if !shapes.NoVisibleDeclarationAt(qualifier, base, storageIdentity) {
					return false
				}
				spec, known := contracts.SystemVariable(base)
				return known && spec.Storage == contracts.VariableLocal && spec.Writable && !spec.Constant && spec.Rank == 1 &&
					(spec.EmueraEM && spec.Emuera1824 || a.Profile() == value.EngineEmueraEM && spec.EmueraEM || a.Profile() == value.EngineEmuera1824 && spec.Emuera1824)
			}
			shape, found := shapes.LookupAt(owner, x.Base, identity)
			if found {
				return shape.IsOrdinaryRankOne()
			}
			if spec, system := contracts.SystemVariable(x.Base); system && spec.Writable && !spec.Constant && spec.Rank == 1 &&
				(spec.Storage == contracts.VariableGlobal || spec.Storage == contracts.VariableLocal) && shapes.NoVisibleDeclarationAt(owner, x.Base, identity) {
				return spec.EmueraEM && spec.Emuera1824 || a.Profile() == value.EngineEmueraEM && spec.EmueraEM || a.Profile() == value.EngineEmuera1824 && spec.Emuera1824
			}
		}
	}
	return false
}
