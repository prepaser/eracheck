package source

import (
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"hash"
)

type summaryHash struct {
	hash.Hash
	scratch [128]byte
}

func newSummaryHash() *summaryHash {
	return &summaryHash{Hash: sha256.New()}
}

func (h *summaryHash) writeString(value string) {
	encodingbinary.LittleEndian.PutUint64(h.scratch[:8], uint64(len(value)))
	_, _ = h.Hash.Write(h.scratch[:8])
	for len(value) > 0 {
		n := copy(h.scratch[:], value)
		_, _ = h.Hash.Write(h.scratch[:n])
		value = value[n:]
	}
}

func (h *summaryHash) writeUint64(value uint64) {
	encodingbinary.LittleEndian.PutUint64(h.scratch[:8], 8)
	encodingbinary.LittleEndian.PutUint64(h.scratch[8:16], value)
	_, _ = h.Hash.Write(h.scratch[:16])
}

func writeSummaryHashString(h *summaryHash, value string) { h.writeString(value) }
func writeSummaryHashUint64(h *summaryHash, value uint64) { h.writeUint64(value) }
