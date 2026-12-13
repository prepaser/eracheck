package authorization

import "crypto/sha256"

type CFGBindingsAuthorization struct {
	digest [sha256.Size]byte
	seal   [sha256.Size]byte
}

func IssueCFGBindingsAuthorization(digest [sha256.Size]byte) CFGBindingsAuthorization {
	const domain = "CFG bindings authorization v1"
	var input [len(domain) + sha256.Size]byte
	copy(input[:], domain)
	copy(input[len(domain):], digest[:])
	seal := sha256.Sum256(input[:])
	return CFGBindingsAuthorization{digest: digest, seal: seal}
}

func (a CFGBindingsAuthorization) Matches(digest [sha256.Size]byte) bool {
	return a == IssueCFGBindingsAuthorization(digest)
}
