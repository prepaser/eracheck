package frontend

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
)

func TestLegacyDecoding(t *testing.T) {
	// Hash success, UTF-8 length and bytes for every one- and two-byte input
	// in order, using the independent Python codecs as the reference.
	for enc, want := range map[Encoding]string{
		CP932: "2e8d9a03beeb0c302c5a63c4aaf2c25f5fe90e8881271cd520c3eaec7dc3a17a",
		CP949: "d0cd9113a73e059546277ca57320af0eafd9bb0a5117471de64f3969a73ad629",
	} {
		h := sha256.New()
		for n := 1; n <= 2; n++ {
			for i := range 1 << (8 * n) {
				raw := [2]byte{byte(i >> 8), byte(i)}
				text, err := decodeLegacy(raw[2-n:], enc)
				if err != nil {
					h.Write([]byte{0})
					continue
				}
				h.Write([]byte{1, 0, byte(len(text))})
				h.Write([]byte(text))
			}
		}
		if got := fmt.Sprintf("%x", h.Sum(nil)); got != want {
			t.Errorf("%s mapping mismatch: %s", enc, got)
		}
	}
}

func TestEncodingSelection(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, mode := range []string{"auto", "utf-8", "cp932", "cp949"} {
			got, err := decodeRuntimeSourceDetailed([]byte{0xef, 0xbb, 0xbf, 'A'}, engine, mode)
			if err != nil || got.text != "A" || got.encoding != UTF8 || got.ambiguous {
				t.Fatalf("%s %s: %#v, %v", engine, mode, got, err)
			}
		}
		got, err := decodeRuntimeSourceDetailed([]byte{0xb0, 0xa1}, engine, "cp949")
		if err != nil || got.text != "가" || got.encoding != CP949 || got.ambiguous {
			t.Fatalf("%s cp949: %#v, %v", engine, got, err)
		}
		got, err = decodeRuntimeSourceDetailed([]byte{0xb0, 0xa1}, engine, "auto")
		if err != nil || !got.ambiguous || len(got.alternates) == 0 {
			t.Fatalf("%s auto: %#v, %v", engine, got, err)
		}
	}
	if _, err := decodeRuntimeSourceDetailed([]byte{0xff}, "common", "utf-8"); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
}

func TestEncodingAmbiguitiesCountReadFiles(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@MAIN\nPRINTL α\n")
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "; α\n")
	writeFrontendFile(t, filepath.Join(root, "lazyloading.cfg"), ".\n; α\n")
	writeFrontendFile(t, filepath.Join(root, "lazyloading.dat"), "MAIN\tmain.erb\n")
	result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
	if err != nil || result.EncodingAmbiguities != 3 {
		t.Fatalf("auto ambiguity count=%d err=%v", result.EncodingAmbiguities, err)
	}
	result, err = Analyze(Request{Root: root, Engine: "emuera-em", Encoding: "utf-8"})
	if err != nil || result.EncodingAmbiguities != 0 {
		t.Fatalf("explicit ambiguity count=%d err=%v", result.EncodingAmbiguities, err)
	}
}
