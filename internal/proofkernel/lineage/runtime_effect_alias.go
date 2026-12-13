package lineage

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type effectScope struct {
	authority *CFGAuthority
	identity  string
	names     NamePolicy
}

type effectShapeKey struct {
	source                *proofsource.Catalog
	digest, names, syntax string
	profile               EngineProfile
}

func statementEffectScope(w RuntimeStatementPreservationWitness) effectScope {
	return effectScope{w.Authority, w.functionIdentity, w.NamePolicy}
}

func runtimeEffectOverlap(effects uint64, fact string, scope effectScope) bool {
	if engine.SummaryPreservationEffectOverlap(effects, fact) {
		return true
	}
	location := storage.ParseFact(fact)
	if effects&summaryEffectCharacter == 0 || !location.Array || !location.Indexed {
		return false
	}
	if contract, ok := contracts.SystemVariable(location.Base); ok && contract.Modeled && contract.EmueraEM && contract.Emuera1824 && scope.names.Equal(NameVariables, location.Base, contract.Name) {
		return contract.Storage == contracts.VariableCharacter
	}
	authority := scope.authority
	if authority == nil || !authority.Valid() || authority.PolicyRevision() != scope.names.Revision() {
		return true
	}
	owner, ok := callSiteFunctionOwner(scope.identity, scope.names)
	if !ok {
		return true
	}
	catalog := authority.Catalog()
	if catalog == nil || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return true
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(owner)
	if !ok || !snapshot.Valid() {
		return true
	}
	header := snapshot.Header()
	if scope.identity != fmt.Sprintf("%s:%d:%s", snapshot.Identity(), header.Line, strings.TrimSpace(header.Text)) {
		return true
	}
	base := location.Base
	if local, qualifiedOwner, qualified := storage.SplitQualifiedLocal(base); qualified {
		normalized, valid := scope.names.Normalize(NameFunctions, qualifiedOwner)
		if !valid || !scope.names.Equal(NameFunctions, normalized, owner) {
			return true
		}
		base = local
	}
	declarations := catalog.SourceDeclarations(proofsource.DeclarationArray, owner, base)
	if len(declarations) == 0 {
		declarations = catalog.SourceDeclarations(proofsource.DeclarationArray, "", base)
	}
	if len(declarations) != 1 || declarations[0].Ambiguous {
		return true
	}
	if declarations[0].CharacterData {
		return true
	}
	shapes, ok := effectShapeIndex(authority, scope.names)
	if !ok {
		return true
	}
	shape, known := shapes.LookupAt(owner, base, scope.identity)
	return !known || !shape.ValidFor(owner, base, scope.names.Revision(), authority.SyntaxPolicy().Revision(), authority.Profile())
}

func effectShapeIndex(authority *CFGAuthority, names NamePolicy) (*proofsource.VariableShapeIndex, bool) {
	catalog := authority.Catalog()
	if catalog == nil {
		return nil, false
	}
	source := catalog.SourceIndex()
	if source == nil {
		return nil, false
	}
	key := effectShapeKey{source, source.SourceDigest(), names.Revision(), authority.SyntaxPolicy().Revision(), authority.Profile()}
	context := authority.Context()
	cacheable := context != nil && catalog.HasPrivateSnapshot()
	if cacheable {
		if entry, ok := context.LoadPrivateCache(key); ok {
			shapes, found := entry.(*proofsource.VariableShapeIndex)
			return shapes, found && authority.Valid()
		}
	}
	shapes, ok := proofsource.CompileVariableShapes(source, names, authority.SyntaxPolicy(), authority.Profile())
	if !ok || !authority.Valid() {
		return nil, false
	}
	if cacheable {
		entry, stored := context.StorePrivateCache(key, shapes)
		if !stored {
			return nil, false
		}
		shapes, ok = entry.(*proofsource.VariableShapeIndex)
	}
	return shapes, ok && authority.Valid()
}
