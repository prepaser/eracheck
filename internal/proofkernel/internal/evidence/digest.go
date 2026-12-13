package evidence

import (
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"hash"
)

type Digest struct {
	hash.Hash
	scratch [128]byte
}

func NewDigest() *Digest {
	return &Digest{Hash: sha256.New()}
}

func (h *Digest) WriteString(value string) {
	encodingbinary.LittleEndian.PutUint64(h.scratch[:8], uint64(len(value)))
	_, _ = h.Hash.Write(h.scratch[:8])
	for len(value) > 0 {
		n := copy(h.scratch[:], value)
		_, _ = h.Hash.Write(h.scratch[:n])
		value = value[n:]
	}
}

func (h *Digest) WriteUint64(value uint64) {
	encodingbinary.LittleEndian.PutUint64(h.scratch[:8], 8)
	encodingbinary.LittleEndian.PutUint64(h.scratch[8:16], value)
	_, _ = h.Hash.Write(h.scratch[:16])
}

func (h *Digest) WriteRawUint64(value uint64) {
	encodingbinary.LittleEndian.PutUint64(h.scratch[:8], value)
	_, _ = h.Hash.Write(h.scratch[:8])
}

func (h *Digest) WriteByte(value byte) error {
	h.scratch[0] = value
	_, err := h.Hash.Write(h.scratch[:1])
	return err
}

func (h *Digest) Sum256() [sha256.Size]byte {
	var digest [sha256.Size]byte
	copy(digest[:], h.Hash.Sum(h.scratch[:0]))
	return digest
}
