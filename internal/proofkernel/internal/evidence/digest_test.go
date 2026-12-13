package evidence

import (
	"bytes"
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"hash"
	"strconv"
	"strings"
	"testing"
)

type summaryHashCapture struct{ bytes.Buffer }

func (h *summaryHashCapture) Sum(b []byte) []byte { return append(b, h.Bytes()...) }
func (h *summaryHashCapture) Size() int           { return sha256.Size }
func (h *summaryHashCapture) BlockSize() int      { return sha256.BlockSize }

func writeReferenceSummaryHashString(h hash.Hash, value string) {
	var size [8]byte
	encodingbinary.LittleEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = h.Write(size[:])
	_, _ = h.Write([]byte(value))
}

func writeReferenceSummaryHashUint64(h hash.Hash, value uint64) {
	var encoded [8]byte
	encodingbinary.LittleEndian.PutUint64(encoded[:], value)
	writeReferenceSummaryHashString(h, string(encoded[:]))
}

func TestSummaryHashPreservesFramingAndRawWriteOrder(t *testing.T) {
	reference, current := &summaryHashCapture{}, &summaryHashCapture{}
	buffered := &Digest{Hash: current}
	fields := []string{"", "\x00", "한글_日本語", strings.Repeat("x", 128), strings.Repeat("long", 1025)}
	numbers := []uint64{0, 1, 1 << 63, ^uint64(0)}
	raw := []byte{0, 1, 0xff, '\n'}
	for index, field := range fields {
		writeReferenceSummaryHashString(reference, field)
		buffered.WriteString(field)
		if index < len(numbers) {
			_, _ = reference.Write(raw)
			_, _ = buffered.Write(raw)
			writeReferenceSummaryHashUint64(reference, numbers[index])
			buffered.WriteUint64(numbers[index])
		}
	}
	if !bytes.Equal(reference.Bytes(), current.Bytes()) {
		t.Fatalf("hash input changed: reference length %d, current length %d", reference.Len(), current.Len())
	}
}

var summaryHashBenchmarkSink [sha256.Size]byte

func BenchmarkSummaryHashFraming(b *testing.B) {
	raw := [32]byte{1, 2, 3, 255}
	for _, count := range []int{4, 64, 512} {
		fields := make([]string, count)
		for index := range fields {
			fields[index] = "ERB/fixture/関数.ERB:" + strconv.Itoa(index) + strings.Repeat("x", index%200)
		}
		b.Run("reference/"+strconv.Itoa(count), func(b *testing.B) {
			b.ReportAllocs()
			for iteration := 0; iteration < b.N; iteration++ {
				h := sha256.New()
				for index, field := range fields {
					writeReferenceSummaryHashString(h, field)
					_, _ = h.Write(raw[:])
					writeReferenceSummaryHashUint64(h, uint64(index))
				}
				copy(summaryHashBenchmarkSink[:], h.Sum(summaryHashBenchmarkSink[:0]))
			}
		})
		b.Run("buffered/"+strconv.Itoa(count), func(b *testing.B) {
			b.ReportAllocs()
			for iteration := 0; iteration < b.N; iteration++ {
				h := NewDigest()
				for index, field := range fields {
					h.WriteString(field)
					_, _ = h.Write(raw[:])
					h.WriteUint64(uint64(index))
				}
				copy(summaryHashBenchmarkSink[:], h.Sum(summaryHashBenchmarkSink[:0]))
			}
		})
	}
}
