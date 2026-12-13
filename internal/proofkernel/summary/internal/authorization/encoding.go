package authorization

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func writeString(h interface{ Write([]byte) (int, error) }, value string) {
	writeUint(h, uint64(len(value)))
	_, _ = h.Write([]byte(value))
}

func writeUint(h interface{ Write([]byte) (int, error) }, value uint64) {
	var encoded [8]byte
	binary.LittleEndian.PutUint64(encoded[:], value)
	_, _ = h.Write(encoded[:])
}
