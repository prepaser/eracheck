package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func IssueSystemSlotProof(sizes VariableSizeCatalog, shapes *source.VariableShapeIndex, authority *graph.CFGAuthority, owner, name, identity string, statement uint32) (expr.SystemSlotProof, bool) {
	if authority == nil || !authority.Valid() || authority.Catalog() == nil || shapes == nil ||
		shapes.SourceCatalog() != authority.Catalog().SourceIndex() ||
		!shapes.MatchesPolicy(authority.Context().NamePolicy(), authority.SyntaxPolicy(), authority.Profile()) {
		return expr.SystemSlotProof{}, false
	}
	names := authority.Context().NamePolicy()
	statementSource, found := engine.CurrentStatementSource(authority, owner, identity, uint64(statement))
	if !found || statementSource == "" {
		return expr.SystemSlotProof{}, false
	}
	base, qualifier, qualified := storage.SplitQualifiedName(name)
	if !qualified {
		base = name
	}
	base, known := names.Normalize(policy.NameVariables, base)
	storageOwner, storageIdentity := owner, identity
	if qualified {
		var ownerKnown bool
		storageOwner, ownerKnown = names.Normalize(policy.NameFunctions, qualifier)
		if !ownerKnown || storageOwner == "" || !storage.IsLocalBase(base) {
			return expr.SystemSlotProof{}, false
		}
		storage, exists := engine.CurrentSourceFunction(authority, storageOwner)
		if !exists || storage.CFG.FunctionIdentity == "" {
			return expr.SystemSlotProof{}, false
		}
		storageIdentity = storage.CFG.FunctionIdentity
		name = base + "@" + storageOwner
	} else {
		name = base
	}
	spec, system := contracts.SystemVariable(base)
	profile := authority.Profile()
	supported := profile == value.EngineCommon && spec.EmueraEM && spec.Emuera1824 ||
		profile == value.EngineEmueraEM && spec.EmueraEM || profile == value.EngineEmuera1824 && spec.Emuera1824
	size := 1
	if dimensions, exists := sizes.Dimensions(base, names); exists && len(dimensions) == 1 {
		size = dimensions[0]
	} else if base == "LOCAL" || base == "ARG" {
		size = 1000
	}
	available := func() bool {
		return known && system && supported && spec.Writable && !spec.Constant && spec.Rank == 1 &&
			(spec.Storage == contracts.VariableLocal || spec.Storage == contracts.VariableGlobal) &&
			authority.Valid() && authority.Catalog() != nil && shapes.SourceCatalog() == authority.Catalog().SourceIndex() &&
			shapes.MatchesPolicy(names, authority.SyntaxPolicy(), authority.Profile()) &&
			shapes.NoVisibleDeclarationAt(owner, base, identity) && shapes.NoVisibleDeclarationAt(storageOwner, base, storageIdentity) &&
			sizes.SystemSlotAvailable(base, names)
	}
	return evidence.IssueSystemSlotProof(evidence.SystemSlotProofInput{
		Name: name, Owner: owner, Identity: identity, StorageIdentity: storageIdentity, SourceDigest: authority.SourceDigest(), StatementDigest: evidence.DigestText(statementSource), NameRevision: names.Revision(),
		SyntaxRevision: authority.SyntaxPolicy().Revision(), Statement: statement, Profile: uint8(authority.Profile()), Size: size, Authority: available,
	})
}
