package certificate

import (
	application "github.com/prepaser/eracheck/internal/proofkernel/summary/application"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// formContext owns the mutable verification state used while admitting FORM calls.
// Expression arenas remain limited to expression and actual storage.
type FormCache struct {
	FormProofs   map[FormVerificationKey]bool   `json:"-"`
	FormFacts    []application.FormFact         `json:"-"`
	FormVerifier application.FormTargetVerifier `json:"-"`
	NamePolicy   pkpolicy.NamePolicy            `json:"-"`
}

func NewFormContext() *FormCache {
	return &FormCache{}
}

func (c *FormCache) Reset() {
	if c == nil {
		return
	}
	c.FormProofs = nil
	clear(c.FormFacts)
	c.FormFacts = c.FormFacts[:0]
	c.FormVerifier.Reset()
	c.NamePolicy = pkpolicy.NamePolicy{}
}

func (c *FormCache) Policy(fallback pkpolicy.NamePolicy) pkpolicy.NamePolicy {
	if c == nil {
		return fallback
	}
	if c.NamePolicy.Revision() == "" {
		c.NamePolicy = fallback
	}
	return c.NamePolicy
}
