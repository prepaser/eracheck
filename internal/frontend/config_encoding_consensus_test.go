package frontend

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRuntimeConfigEncodingConsensus(t *testing.T) {
	// This CP932 spelling of the Japanese IgnoreCase key is also valid CP949,
	// where it names no runtime setting.
	key, err := hex.DecodeString("91e595b68e9a8fac95b68e9a82cc88e182a282f096b38e8b82b782e9")
	if err != nil {
		t.Fatal(err)
	}
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "emuera.config")
			data := append(append([]byte{}, key...), []byte(":NO\nSearchSubdirectory:YES\nFontSize:22\nReplaceContinuationBR: xyz\n")...)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			reader := newRuntimeConfigReaderForMatch(root, engine, "compat", "auto")
			seen := make(map[string]bool)
			reader.ambiguousSources = seen
			search, found, err := reader.triState("SearchSubdirectory")
			if err != nil || !found || search != model.TriEnabled {
				t.Fatalf("search = %v %t %v", search, found, err)
			}
			ignore, found, err := reader.triState("IgnoreCase", "大文字小文字の違いを無視する")
			if err != nil || !found || ignore != model.TriUnknown {
				t.Fatalf("ignore = %v %t %v", ignore, found, err)
			}
			font, found, err := reader.intValue("FontSize")
			if err != nil || !found || font != 22 || reader.stringAmbiguous("FontSize") {
				t.Fatalf("font = %d %t %v", font, found, err)
			}
			continuation, found, err := reader.stringValueWith("ReplaceContinuationBR")
			if err != nil || !found || continuation != " xyz" || reader.stringAmbiguous("ReplaceContinuationBR") {
				t.Fatalf("continuation = %q %t %v", continuation, found, err)
			}
			if len(seen) != 1 || !seen[filepath.Clean(path)] {
				t.Fatalf("ambiguous sources = %v", seen)
			}
		})
	}
}

func TestRuntimeConfigEncodingAbortAndPriority(t *testing.T) {
	key, err := hex.DecodeString("91e595b68e9a8fac95b68e9a82cc88e182a282f096b38e8b82b782e9")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("abort differs", func(t *testing.T) {
		root := t.TempDir()
		data := append(append([]byte{}, key...), []byte(":INVALID\nFontSize:22\nSearchSubdirectory:YES\n")...)
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), data, 0600); err != nil {
			t.Fatal(err)
		}
		r := newRuntimeConfigReaderForMatch(root, "emuera-em", "compat", "auto")
		if value, found, err := r.triState("SearchSubdirectory"); err != nil || !found || value != model.TriUnknown {
			t.Fatalf("search = %v %t %v", value, found, err)
		}
		if _, found, err := r.intValue("FontSize"); err != nil || !found || !r.stringAmbiguous("FontSize") {
			t.Fatalf("font ambiguity = %t %v", found, err)
		}
	})
	for _, tc := range []struct {
		name, path string
		want       model.TriState
	}{
		{"ordinary later alias wins", "emuera.config", model.TriEnabled},
		{"default later alias wins", "CSV/_default.config", model.TriEnabled},
		{"fixed first alias wins", "CSV/_fixed.config", model.TriUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, tc.path)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			data := append(append([]byte{}, key...), []byte(":NO\nIgnoreCase:YES\n")...)
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			r := newRuntimeConfigReaderForMatch(root, "emuera-em", "compat", "auto")
			got, found, err := r.triState("IgnoreCase", "大文字小文字の違いを無視する")
			if err != nil || !found || got != tc.want {
				t.Fatalf("value = %v %t %v, want %v", got, found, err, tc.want)
			}
		})
	}

	t.Run("fixed takes precedence", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "CSV"), 0700); err != nil {
			t.Fatal(err)
		}
		fixed := append(append([]byte{}, key...), []byte(":NO\nSearchSubdirectory:YES\n")...)
		if err := os.WriteFile(filepath.Join(root, "CSV", "_fixed.config"), fixed, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("IgnoreCase:YES\nSearchSubdirectory:NO\n"), 0600); err != nil {
			t.Fatal(err)
		}
		r := newRuntimeConfigReaderForMatch(root, "emuera-em", "compat", "auto")
		if value, found, err := r.triState("IgnoreCase", "大文字小文字の違いを無視する"); err != nil || !found || value != model.TriUnknown {
			t.Fatalf("fixed ignore = %v %t %v", value, found, err)
		}
		if value, found, err := r.triState("SearchSubdirectory"); err != nil || !found || value != model.TriEnabled {
			t.Fatalf("fixed search = %v %t %v", value, found, err)
		}
	})
}
