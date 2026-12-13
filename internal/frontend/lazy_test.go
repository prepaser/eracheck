package frontend

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

const lazyMainERB = "main.erb"

func TestAnalyzeLoadsLazyManifestFacts(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("TARGET\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", lazyMainERB), []byte("@TARGET\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	manifest := result.Project.LoaderFacts().Lazy
	provider, ok := manifest.Resolve("target", filepath.Join(root, "ERB", lazyMainERB), filepath.Join(root, "ERB", lazyMainERB))
	if !ok || provider != model.NormalizeLazyPath("", filepath.Join(root, "ERB", lazyMainERB)) {
		t.Fatalf("provider = %q, %v; manifest = %#v", provider, ok, manifest)
	}
}

func TestAnalyzeLoadsLazyManifestFromSymlinkRoot(t *testing.T) {
	root := t.TempDir()
	linked := filepath.Join(t.TempDir(), "game")
	if err := os.Symlink(root, linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("TARGET\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	providerPath := filepath.Join(root, "ERB", lazyMainERB)
	if err := os.WriteFile(providerPath, []byte("@TARGET\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: linked})
	if err != nil {
		t.Fatal(err)
	}
	manifest := result.Project.LoaderFacts().Lazy
	provider, ok := manifest.Resolve("target", providerPath, providerPath)
	if !ok || provider != model.NormalizeLazyPath("", providerPath) {
		t.Fatalf("symlink-root provider = %q, %v; manifest = %#v", provider, ok, manifest)
	}
}

func TestLazyManifestResolvesRelativeSourcePaths(t *testing.T) {
	absRoot := t.TempDir()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Rel(cwd, absRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(absRoot, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(absRoot, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(absRoot, "lazyloading.dat"), []byte("TARGET\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(root)
	relativeSource := filepath.Join(root, "ERB", lazyMainERB)
	if provider, ok := manifest.Resolve("target", relativeSource, relativeSource); !ok || provider != model.NormalizeLazyPath("", relativeSource) {
		t.Fatalf("relative source provider = %q, %v; manifest = %#v", provider, ok, manifest)
	}
}

func TestReadDecodedFileUsesRuntimeEngine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lazyloading.cfg")
	if err := os.WriteFile(path, []byte("α"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readDecodedFile(path); err != nil || got != "α" {
		t.Fatalf("common lazy decode = %q, %v", got, err)
	}
	if _, ambiguous, err := readDecodedFileDetailed(path, "emuera-1824"); err != nil || !ambiguous {
		t.Fatalf("expected ambiguous decode: ambiguous=%t err=%v", ambiguous, err)
	}
}

func TestLoadLazyManifestFromExplicitSource(t *testing.T) {
	root := t.TempDir()
	erbRoot := filepath.Join(root, "ERB")
	if err := os.Mkdir(erbRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("TARGET\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(root, lazyMainERB)
	if err := os.WriteFile(main, []byte("@TARGET\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	providerPath := filepath.Join(erbRoot, lazyMainERB)
	if err := os.WriteFile(providerPath, []byte("@TARGET\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(main)
	if provider, ok := manifest.Resolve("target", providerPath, providerPath); !ok || provider != model.NormalizeLazyPath("", filepath.Join(root, "ERB", lazyMainERB)) {
		t.Fatalf("explicit-source provider = %q, %v; manifest = %#v", provider, ok, manifest)
	}
}

func TestLazyManifestHonorsExactFunctionNames(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("foo\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(root, "ERB", "main.erb")
	if err := os.WriteFile(provider, []byte("@foo\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(root, model.NameMatchExact)
	if _, ok := manifest.Resolve("FOO", provider, provider); ok {
		t.Fatal("case-mismatched lazy function resolved under exact policy")
	}
	if got, ok := manifest.Resolve("foo", provider, provider); !ok || got != model.NormalizeLazyPath("", provider) {
		t.Fatalf("exact lazy function = %q, %v", got, ok)
	}
}

func TestLazyManifestUsesOrdinalFunctionNames(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("Xſ\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(root, "ERB", "main.erb")
	if err := os.WriteFile(provider, []byte("@Xſ\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := model.NamePolicy{Variables: model.NameMatchFold, Functions: model.NameMatchFold, Labels: model.NameMatchFold, OrdinalIgnoreCase: true, Configured: true}
	manifest := loadLazyManifestWithPolicy(root, "emuera-em", policy, model.NameMatchFold, true, "utf-8")
	if _, ok := manifest.Resolve("Xſ", provider, provider); !ok {
		t.Fatalf("ordinal lazy function did not resolve: %#v", manifest)
	}
	if _, ok := manifest.Resolve("XS", provider, provider); ok {
		t.Fatal("ordinal-distinct lazy function resolved as XS")
	}
}

func TestLazyManifestKeepsAmbiguousCommonNamesUnproven(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lazyloading.dat"), []byte("Xſ\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(root, "ERB", "main.erb")
	if err := os.WriteFile(provider, []byte("@Xſ\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := model.NamePolicy{Variables: model.NameMatchFold, Functions: model.NameMatchFold, Labels: model.NameMatchFold, CommonFold: true, Configured: true}
	manifest := loadLazyManifestWithPolicy(root, "emuera-em", policy, model.NameMatchFold, true, "utf-8")
	if len(manifest.Problems) != 0 || len(manifest.Providers) != 1 {
		t.Fatalf("ambiguous common lazy manifest = %#v", manifest)
	}
	if _, ok := manifest.Resolve("Xſ", provider, provider); ok {
		t.Fatal("ambiguous common lazy function was resolved as proven")
	}
}

func TestLazyManifestReportsMalformedExistingConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(root)
	if len(manifest.Problems) != 1 || manifest.Problems[0].At.File != filepath.Join(root, "lazyloading.cfg") {
		t.Fatalf("malformed lazy manifest problems = %#v", manifest.Problems)
	}
}

func TestLazyManifestUsesCaseInsensitiveFilePaths(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "LazyLoading.CFG"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "LazyLoading.DAT"), []byte("TARGET\tmain.erb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(root, "ERB", "main.erb")
	if err := os.WriteFile(provider, []byte("@TARGET\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(root)
	if _, ok := manifest.Resolve("target", provider, provider); !ok || len(manifest.Problems) != 0 {
		t.Fatalf("mixed-case lazy manifest = %#v", manifest)
	}
}

func TestLazyManifestRejectsCaseCollidingConfigFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "lazyloading.cfg"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "LAZYLOADING.CFG"), []byte(".\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := loadLazyManifest(root)
	if len(manifest.Providers) != 0 || len(manifest.Problems) != 1 {
		t.Fatalf("case-colliding lazy config = %#v", manifest)
	}
}

func TestLazyManifestRetainsSharedRowsAcrossEncodings(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "lazyloading.cfg"), ".\n")
	writeFrontendFile(t, filepath.Join(root, "lazyloading.dat"), "TARGET\tmain.erb\nα\tother.erb\n")
	writeFrontendFile(t, filepath.Join(root, "ERB", "main.erb"), "@TARGET\n")
	manifest := loadLazyManifestWithEngine(root, "emuera-em", model.NameMatchFold)
	path := filepath.Join(root, "ERB", "main.erb")
	if _, ok := manifest.Resolve("TARGET", path, path); !ok {
		t.Fatalf("common row lost: %#v", manifest)
	}
}
