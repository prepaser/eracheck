package source

import (
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func (c *VariableShapeIndex) SourceCatalog() *Catalog {
	if c == nil {
		return nil
	}
	return c.source
}

func (c *VariableShapeIndex) MatchesPolicy(names policy.NamePolicy, syntax policy.SyntaxPolicy, profile value.EngineProfile) bool {
	return c != nil && c.names.Revision() == names.Revision() && c.syntax.Revision() == syntax.Revision() && c.profile == profile
}
