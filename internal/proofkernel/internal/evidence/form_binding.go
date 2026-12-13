package evidence

type FormTargetBinding struct {
	verify      func(uint8, uint8, string, string, string) bool
	hasFacts    func() bool
	matches     func([32]byte, string, int) bool
	fingerprint func() [32]byte
	projection  func([32]byte, int, string, string) FormTargetProof
}

func BindFormTarget(verify func(uint8, uint8, string, string, string) bool, hasFacts func() bool, matches func([32]byte, string, int) bool, fingerprint func() [32]byte, projection func([32]byte, int, string, string) FormTargetProof) *FormTargetBinding {
	return &FormTargetBinding{verify: verify, hasFacts: hasFacts, matches: matches, fingerprint: fingerprint, projection: projection}
}

func (b *FormTargetBinding) Verify(namespace, profile uint8, source, target, policyRevision string) bool {
	return b != nil && b.verify != nil && b.verify(namespace, profile, source, target, policyRevision)
}

func (b *FormTargetBinding) HasFacts() bool {
	return b != nil && b.hasFacts != nil && b.hasFacts()
}

func (b *FormTargetBinding) MatchesNode(identity [32]byte, source string, node int) bool {
	return b != nil && b.matches != nil && b.matches(identity, source, node)
}

func (b *FormTargetBinding) Fingerprint() [32]byte {
	if b == nil || b.fingerprint == nil {
		return [32]byte{}
	}
	return b.fingerprint()
}

func (b *FormTargetBinding) ProjectionFor(identity [32]byte, node int, functionID, boundSource string) FormTargetProof {
	if b == nil || b.projection == nil {
		return FormTargetProof{}
	}
	return b.projection(identity, node, functionID, boundSource)
}
