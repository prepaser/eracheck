package state

import (
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func ReaderIdentifierPolicy(reader Reader) pkpolicy.NamePolicy {
	if value, ok := reader.(interface{ IdentifierPolicy() pkpolicy.NamePolicy }); ok {
		return value.IdentifierPolicy()
	}
	return pkpolicy.NamePolicy{Configured: true}
}

func FormTargetReaderSupported(reader Reader) bool {
	return reader != nil && ReaderIdentifierPolicy(reader).ForSourceNamesKnown()
}

func CombinedReaderIdentifierPolicy(readers []Reader) pkpolicy.NamePolicy {
	var policy pkpolicy.NamePolicy
	found := false
	for _, reader := range readers {
		if reader == nil {
			continue
		}
		if neutral, ok := reader.(interface{ NamePolicyNeutral() bool }); ok && neutral.NamePolicyNeutral() {
			continue
		}
		value, known := reader.(interface{ IdentifierPolicy() pkpolicy.NamePolicy })
		if !known {
			return pkpolicy.NamePolicy{Configured: true}
		}
		current := value.IdentifierPolicy()
		if !found {
			policy, found = current, true
			continue
		}
		if current == policy {
			continue
		}
		for _, namespace := range []pkpolicy.NameNamespace{pkpolicy.NameVariables, pkpolicy.NameFunctions, pkpolicy.NameLabels} {
			left, leftKnown := policy.Normalize(namespace, "Mixed")
			right, rightKnown := current.Normalize(namespace, "Mixed")
			if leftKnown != rightKnown || left != right {
				return pkpolicy.NamePolicy{Configured: true}
			}
		}
		if current.Configured {
			policy = current
		}
	}
	if !found {
		return pkpolicy.NamePolicy{Configured: true}
	}
	return policy
}
