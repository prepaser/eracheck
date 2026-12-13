// Package authorization restricts proof-input issuance to the summary subsystem.
package authorization

import "crypto/sha256"

type CFGTopologyProof struct {
	digest [sha256.Size]byte
	seal   [sha256.Size]byte
}

func IssueCFGTopologyProof(digest [sha256.Size]byte) CFGTopologyProof {
	const domain = "CFG topology proof v1"
	var input [len(domain) + sha256.Size]byte
	copy(input[:], domain)
	copy(input[len(domain):], digest[:])
	seal := sha256.Sum256(input[:])
	return CFGTopologyProof{digest: digest, seal: seal}
}

func (proof CFGTopologyProof) Matches(digest [sha256.Size]byte) bool {
	return proof == IssueCFGTopologyProof(digest)
}
