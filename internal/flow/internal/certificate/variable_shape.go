package certificate

import (
	"sync"

	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

type lazyVariableShapes struct {
	once    sync.Once
	catalog *proofsource.DeclarationCatalog
	names   pkpolicy.NamePolicy
	syntax  pkpolicy.SyntaxPolicy
	profile pkvalue.EngineProfile
	index   *proofsource.VariableShapeIndex
}

func (s *lazyVariableShapes) lookup(owner, name, identity string) (proofsource.VariableShapeCapability, bool) {
	s.once.Do(func() {
		s.index, _ = proofsource.CompileVariableShapes(s.catalog.SourceIndex(), s.names, s.syntax, s.profile)
	})
	if s.index == nil {
		return proofsource.VariableShapeCapability{}, false
	}
	return s.index.LookupAt(owner, name, identity)
}

func (c *SourceAuthorities) BindVariableShapeCatalog(catalog *proofsource.DeclarationCatalog, complete bool) {
	if c == nil {
		return
	}
	c.variableShapes = nil
	if !complete || catalog == nil {
		return
	}
	c.variableShapes = &lazyVariableShapes{catalog: catalog, names: c.NamePolicy, syntax: c.SyntaxPolicy, profile: c.Profile}
}

func (c *SourceAuthorities) CertificateVariableShape(owner, name string) (proofsource.VariableShapeCapability, bool) {
	if c == nil || c.variableShapes == nil || c.CfgAuthority == nil || c.Reader == (model.IRReader{}) {
		return proofsource.VariableShapeCapability{}, false
	}
	return c.variableShapes.lookup(owner, name, "")
}

func (c *SourceAuthorities) CertificateVariableShapeAt(owner, name, identity string) (proofsource.VariableShapeCapability, bool) {
	if c == nil || c.variableShapes == nil || c.CfgAuthority == nil || c.Reader == (model.IRReader{}) || identity == "" {
		return proofsource.VariableShapeCapability{}, false
	}
	return c.variableShapes.lookup(owner, name, identity)
}

func (c *SourceAuthorities) CertificateUserVariableNameAbsent(name string) bool {
	if c == nil || c.variableShapes == nil || c.CfgAuthority == nil || !c.CfgAuthority.Valid() {
		return false
	}
	shapes := c.variableShapes
	shapes.once.Do(func() {
		shapes.index, _ = proofsource.CompileVariableShapes(shapes.catalog.SourceIndex(), shapes.names, shapes.syntax, shapes.profile)
	})
	if shapes.index == nil || !shapes.catalog.HasPrivateSnapshot() && !shapes.catalog.SnapshotCurrent() {
		return false
	}
	return shapes.index.NoSourceDeclaration(name) && c.CfgAuthority.Valid() && (shapes.catalog.HasPrivateSnapshot() || shapes.catalog.SnapshotCurrent())
}

func (c *SourceAuthorities) CertificateVisibleVariableNameAbsent(owner, name, identity string) bool {
	if c == nil || c.variableShapes == nil || c.CfgAuthority == nil || !c.CfgAuthority.Valid() {
		return false
	}
	shapes := c.variableShapes
	shapes.once.Do(func() {
		shapes.index, _ = proofsource.CompileVariableShapes(shapes.catalog.SourceIndex(), shapes.names, shapes.syntax, shapes.profile)
	})
	if shapes.index == nil || !shapes.catalog.HasPrivateSnapshot() && !shapes.catalog.SnapshotCurrent() {
		return false
	}
	return shapes.index.NoVisibleDeclarationAt(owner, name, identity) && c.CfgAuthority.Valid() &&
		(shapes.catalog.HasPrivateSnapshot() || shapes.catalog.SnapshotCurrent())
}

func (c *SourceAuthorities) CertificatePrivateVariableNameAbsent(owner, name, identity string) bool {
	if c == nil || c.variableShapes == nil || c.CfgAuthority == nil || !c.CfgAuthority.Valid() {
		return false
	}
	shapes := c.variableShapes
	shapes.once.Do(func() {
		shapes.index, _ = proofsource.CompileVariableShapes(shapes.catalog.SourceIndex(), shapes.names, shapes.syntax, shapes.profile)
	})
	if shapes.index == nil || !shapes.catalog.HasPrivateSnapshot() && !shapes.catalog.SnapshotCurrent() {
		return false
	}
	return shapes.index.NoPrivateDeclarationAt(owner, name, identity) && c.CfgAuthority.Valid() &&
		(shapes.catalog.HasPrivateSnapshot() || shapes.catalog.SnapshotCurrent())
}

func (s exprArrayDeclarationSource) LookupVariableShape(name string) (proofsource.VariableShapeCapability, uint32, bool) {
	if s.source.Statement == 0 {
		return proofsource.VariableShapeCapability{}, 0, false
	}
	if authority, ok := s.source.Authority.(interface {
		CertificateVariableShape(string, string) (proofsource.VariableShapeCapability, bool)
	}); ok {
		if capability, found := authority.CertificateVariableShape(s.source.Owner, name); found {
			return capability, uint32(s.source.Statement), true
		}
	}
	if authority, ok := s.source.Authority.(interface {
		CertificateVariableShapeAt(string, string, string) (proofsource.VariableShapeCapability, bool)
	}); ok {
		_, identity, known := s.source.LookupEvaluationContext(uint32(s.source.Statement))
		if known {
			capability, found := authority.CertificateVariableShapeAt(s.source.Owner, name, identity)
			return capability, uint32(s.source.Statement), found
		}
	}
	return proofsource.VariableShapeCapability{}, 0, false
}

func (s exprArrayDeclarationSource) SystemSlotProof(name string) (pkexpr.SystemSlotProof, bool) {
	authority, ok := s.source.Authority.(*SourceAuthorities)
	if !ok || authority.CfgAuthority == nil || !authority.CfgAuthority.Valid() || s.source.Statement == 0 || authority.variableShapes == nil {
		return pkexpr.SystemSlotProof{}, false
	}
	statement := uint32(s.source.Statement)
	_, identity, known := s.source.LookupEvaluationContext(statement)
	if !known || identity == "" {
		return pkexpr.SystemSlotProof{}, false
	}
	shapes := authority.variableShapes
	shapes.once.Do(func() {
		shapes.index, _ = proofsource.CompileVariableShapes(shapes.catalog.SourceIndex(), shapes.names, shapes.syntax, shapes.profile)
	})
	return pkclaims.IssueSystemSlotProof(authority.VariableSizeCatalog, shapes.index, authority.CfgAuthority, s.source.Owner, name, identity, statement)
}

func (c *SourceAuthorities) CertificateSystemSlotProof(owner, name string, statement model.StatementID) (pkexpr.SystemSlotProof, bool) {
	return (exprArrayDeclarationSource{source: SummaryDeclarationSource{Authority: c, Owner: owner, Statement: statement}}).SystemSlotProof(name)
}
