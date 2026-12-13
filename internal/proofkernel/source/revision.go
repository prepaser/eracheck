package source

import (
	"crypto/sha256"
	"encoding/hex"
)

type Revision struct {
	Identity string
	SHA256   string
}

func (r Revision) Valid() bool {
	if r.Identity == "" || len(r.SHA256) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(r.SHA256)
	return err == nil
}

func (r Revision) Matches(other Revision) bool {
	return r.Valid() && other.Valid() && r.Identity == other.Identity && r.SHA256 == other.SHA256
}
