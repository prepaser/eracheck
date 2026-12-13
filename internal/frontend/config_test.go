package frontend

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

const (
	testMainSourceName = "main.erb"
	testMainSource     = "@MAIN\n"
)

func TestDebugOverridePresence(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("debug=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		options model.Config
		want    bool
	}{
		{model.Config{}, true}, {model.Config{Debug: true}, true},
		{model.Config{DebugSet: true}, false}, {model.Config{Debug: true, DebugSet: true}, true},
	} {
		got, err := ResolveConfig(root, test.options)
		if err != nil || got.Debug != test.want {
			t.Fatalf("%+v: debug=%v err=%v", test.options, got.Debug, err)
		}
	}
}

func TestResolveConfigMergesProjectAndExplicitOptions(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, testMainSourceName)
	if err := os.WriteFile(source, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	contents := "engine=emuera-em\nworld=closed\ndebug=false\nexclude=patch/**\ndefine=feature\nbuiltin=hook\n"
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveConfig(source, model.Config{
		Engine: "common", Debug: true, Proofs: true, Exclude: []string{"local/**"},
		Defines: map[string]bool{"cli": true}, Builtins: map[string]bool{"extra": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := model.Config{
		Engine: "common", World: "closed", Encoding: "auto", Debug: true, Proofs: true,
		Exclude:  []string{"patch/**", "local/**"},
		Defines:  map[string]bool{"FEATURE": true, "CLI": true},
		Builtins: map[string]bool{"hook": true, "extra": true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("config = %#v, want %#v", got, want)
	}
}

func TestResolveConfigReportsDanglingProjectConfigSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("missing", filepath.Join(root, ".eracheckrc")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveConfig(root, model.Config{}); err == nil {
		t.Fatal("dangling .eracheckrc symlink was treated as missing")
	}
}

func TestRuntimeConfigReportsDanglingConfigSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("missing", filepath.Join(root, "emuera.config")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntimeConfig(root); err == nil {
		t.Fatal("dangling runtime config symlink was treated as missing")
	}
}

func TestResolveConfigAnalysisLevelPriorityAndNormalization(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("analysis-level=medium\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveConfig(root, model.Config{AnalysisLevel: " HEAVY "})
	if err != nil {
		t.Fatal(err)
	}
	if got.AnalysisLevel != model.AnalysisLevelHeavy {
		t.Fatalf("analysis level = %q, want %q", got.AnalysisLevel, model.AnalysisLevelHeavy)
	}
	got, err = ResolveConfig(root, model.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got.AnalysisLevel != model.AnalysisLevelMedium {
		t.Fatalf("project analysis level = %q, want %q", got.AnalysisLevel, model.AnalysisLevelMedium)
	}
}

func TestResolveConfigRejectsInvalidAnalysisLevel(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("analysis-level=deep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveConfig(root, model.Config{}); err == nil {
		t.Fatal("invalid project analysis level was accepted")
	}
	cleanRoot := t.TempDir()
	if _, err := ResolveConfig(cleanRoot, model.Config{AnalysisLevel: "full"}); err != nil {
		t.Fatalf("valid explicit analysis level: %v", err)
	}
	if _, err := ResolveConfig(cleanRoot, model.Config{AnalysisLevel: "deep"}); err == nil {
		t.Fatal("invalid explicit analysis level was accepted")
	}
}

func TestResolveConfigCanonicalizesEngine(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveConfig(root, model.Config{Engine: " EMUERA-EM "})
	if err != nil || got.Engine != "emuera-em" {
		t.Fatalf("engine = %q, err = %v", got.Engine, err)
	}
	if _, err := ResolveConfig(root, model.Config{Engine: "unknown"}); err == nil {
		t.Fatal("unknown engine was accepted")
	}
}

func TestResolveConfigAcceptsUTF8BOM(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("\ufeffengine=emuera-em\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ResolveConfig(root, model.Config{})
	if err != nil || got.Engine != "emuera-em" {
		t.Fatalf("BOM config = %#v, err=%v", got, err)
	}
}

func TestResolveConfigRejectsMalformedProjectConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), []byte("debug=maybe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveConfig(root, model.Config{}); err == nil {
		t.Fatal("malformed debug option was accepted")
	}
}

func TestAnalyzeLoadsFunctionArgumentConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), []byte(testMainSource), 0o600); err != nil {
		t.Fatal(err)
	}
	config := "Auto TOSTR conversion for user function arguments:YES\nAllow arguments omission for user functions:YES\n"
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Analyze(Request{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	facts := result.Project.LoaderFacts()
	if !facts.AutoConvertArguments || !facts.AllowOmittedArguments {
		t.Fatalf("loader facts = %#v", facts)
	}
}

func TestRuntimeConfigUsesReplaceAndUnsortedDefaults(t *testing.T) {
	settings, err := LoadRuntimeConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if settings.UseReplaceFile != model.TriEnabled || settings.SortWithFilename != model.TriDisabled {
		t.Fatalf("defaults = %#v", settings)
	}
}

func TestRuntimeConfigUsesNativeSemanticDefaults(t *testing.T) {
	settings, err := LoadRuntimeConfig(t.TempDir(), "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if settings.AllowFunctionOverloading != model.TriEnabled || settings.WarnFunctionOverloading != model.TriEnabled ||
		settings.SystemNoTarget != model.TriDisabled || settings.SystemIgnoreStringSet != model.TriDisabled ||
		settings.CompatiRAND != model.TriDisabled ||
		settings.CompatiCallEvent != model.TriDisabled || settings.SystemIgnoreTripleSymbol != model.TriDisabled ||
		settings.VarsizeDimConfig != model.TriDisabled ||
		settings.TextDrawingMode != "TEXTRENDERER" {
		t.Fatalf("defaults = %#v", settings)
	}
}

func TestRuntimeConfigLoadsEventTripleAndVarsizeSettings(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), strings.Join([]string{
		"Allow CALL on event functions:YES",
		"CompatiCallEvent:YES",
		"Do not process triple symbols inside FORM:YES",
		"SystemIgnoreTripleSymbol:YES",
		"Imitate ERD to VARSIZE dimension specification:YES",
		"VarsizeDimConfig:YES",
	}, "\n")+"\n")
	modern, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if modern.CompatiCallEvent != model.TriEnabled || modern.SystemIgnoreTripleSymbol != model.TriEnabled || modern.VarsizeDimConfig != model.TriEnabled {
		t.Fatalf("modern settings = %#v", modern)
	}
	legacy, err := LoadRuntimeConfig(root, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.CompatiCallEvent != model.TriEnabled || legacy.SystemIgnoreTripleSymbol != model.TriEnabled || legacy.VarsizeDimConfig != model.TriDisabled {
		t.Fatalf("legacy settings = %#v", legacy)
	}
}

func TestRuntimeConfigAcceptsAllNativeKeyAliases(t *testing.T) {
	tests := []struct {
		name, enumName, english, japanese, japaneseCP932 string
		modernOnly                                       bool
	}{
		{
			"event", "CompatiCallEvent", "Allow CALL on event functions",
			"イベント関数のCALLを許可する", "\x83\x43\x83\x78\x83\x93\x83\x67\x8a\xd6\x90\x94\x82\xccCALL\x82\xf0\x8b\x96\x89\xc2\x82\xb7\x82\xe9", false,
		},
		{
			"triple", "SystemIgnoreTripleSymbol", "Do not process triple symbols inside FORM",
			"FORM中の三連記号を展開しない", "FORM\x92\x86\x82\xcc\x8e\x4f\x98\x41\x8b\x4c\x8d\x86\x82\xf0\x93\x57\x8a\x4a\x82\xb5\x82\xc8\x82\xa2", false,
		},
		{
			"varsize", "VarsizeDimConfig", "Imitate ERD to VARSIZE dimension specification",
			"VARSIZEの次元指定をERD機能に合わせる", "VARSIZE\x82\xcc\x8e\x9f\x8c\xb3\x8e\x77\x92\xe8\x82\xf0ERD\x8b\x40\x94\x5c\x82\xc9\x8d\x87\x82\xed\x82\xb9\x82\xe9", true,
		},
	}
	for _, test := range tests {
		for _, alias := range []string{test.enumName, test.english, test.japanese} {
			t.Run(test.name+"/"+alias, func(t *testing.T) {
				for _, engine := range []string{"emuera-em", "emuera-1824"} {
					root := t.TempDir()
					key := alias
					encoding := "utf-8"
					if engine == "emuera-1824" && alias == test.japanese {
						key = test.japaneseCP932
						encoding = "cp932"
					}
					writeFrontendFile(t, filepath.Join(root, "emuera.config"), key+":YES\n")
					settings, err := LoadRuntimeConfig(root, engine, encoding)
					if err != nil {
						t.Fatal(err)
					}
					got := settings.VarsizeDimConfig
					if test.name == "event" {
						got = settings.CompatiCallEvent
					} else if test.name == "triple" {
						got = settings.SystemIgnoreTripleSymbol
					}
					modernAccepts := alias == test.english || alias == test.japanese
					legacyAccepts := alias == test.enumName || alias == test.japanese
					if test.modernOnly {
						legacyAccepts = false
					}
					accepted := modernAccepts
					if engine == "emuera-1824" {
						accepted = legacyAccepts
					}
					want := model.TriDisabled
					if accepted {
						want = model.TriEnabled
					}
					if got != want {
						t.Fatalf("%s alias %q accepted=%t settings=%#v", engine, alias, accepted, settings)
					}
				}
			})
		}
	}
}

func TestRuntimeConfigLoadsSemanticSettingsPerEngine(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), strings.Join([]string{
		"Allow overriding system functions:NO",
		"AllowFunctionOverloading:NO",
		"System function override warning:NO",
		"WarnFunctionOverloading:NO",
		"Do not auto-complete arguments for character variables:YES",
		"SystemNoTarget:YES",
		"String variable assignment on valid with string expression:YES",
		"SystemIgnoreStringSet:YES",
		"Imitate behavior for RAND:YES",
		"CompatiRAND:YES",
		"Drawing interface:WINAPI",
		"TextDrawingMode:WINAPI",
	}, "\n")+"\n")
	modern, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if modern.AllowFunctionOverloading != model.TriDisabled || modern.WarnFunctionOverloading != model.TriEnabled ||
		modern.SystemNoTarget != model.TriEnabled || modern.SystemIgnoreStringSet != model.TriEnabled ||
		modern.CompatiRAND != model.TriEnabled ||
		modern.TextDrawingMode != "TEXTRENDERER" {
		t.Fatalf("modern settings = %#v", modern)
	}
	legacy, err := LoadRuntimeConfig(root, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.AllowFunctionOverloading != model.TriDisabled || legacy.WarnFunctionOverloading != model.TriEnabled ||
		legacy.SystemNoTarget != model.TriEnabled || legacy.SystemIgnoreStringSet != model.TriEnabled ||
		legacy.CompatiRAND != model.TriEnabled ||
		legacy.TextDrawingMode != "WINAPI" {
		t.Fatalf("legacy settings = %#v", legacy)
	}
}

func TestCommonRuntimeConfigKeepsDivergentDrawingModeUnknown(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Drawing interface:WINAPI\nTextDrawingMode:WINAPI\n")
	settings, err := LoadRuntimeConfig(root, "common")
	if err != nil {
		t.Fatal(err)
	}
	if settings.TextDrawingMode != "" {
		t.Fatalf("common drawing mode = %q, want unknown", settings.TextDrawingMode)
	}
}

func TestRuntimeConfigMapsModernDrawingModeValues(t *testing.T) {
	for _, test := range []struct {
		raw, want string
	}{
		{raw: "0", want: "GRAPHICS"},
		{raw: "1", want: "TEXTRENDERER"},
		{raw: "2", want: "TEXTRENDERER"},
		{raw: "3", want: ""},
	} {
		t.Run(test.raw, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Drawing interface:"+test.raw+"\n")
			settings, err := LoadRuntimeConfig(root, "emuera-em")
			if err != nil {
				t.Fatal(err)
			}
			if settings.TextDrawingMode != test.want {
				t.Fatalf("drawing mode = %q, want %q", settings.TextDrawingMode, test.want)
			}
		})
	}

	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Drawing interface:1\nDrawing interface:TEXTRENDERER\n")
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.TextDrawingMode != "TEXTRENDERER" {
		t.Fatalf("semantic duplicate drawing mode = %#v, err=%v", settings, err)
	}
}

func TestRuntimeConfigLoadsReplaceAndSortSettings(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("UseReplaceFile:NO\nSortWithFilename:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if settings.UseReplaceFile != model.TriDisabled || settings.SortWithFilename != model.TriEnabled {
		t.Fatalf("settings = %#v", settings)
	}
}

func TestRuntimeConfigUsesSelectedEngineKeyNamespace(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("SystemAllowFullSpace:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modern, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if modern.SystemAllowFullSpace != model.TriEnabled {
		t.Fatalf("modern enum alias was accepted: %#v", modern)
	}
	legacy, err := LoadRuntimeConfig(root, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.SystemAllowFullSpace != model.TriDisabled {
		t.Fatalf("legacy enum alias was not applied: %#v", legacy)
	}

	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Whitespace includes full-width space:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	modern, err = LoadRuntimeConfig(root, "emuera-em")
	if err != nil || modern.SystemAllowFullSpace != model.TriDisabled {
		t.Fatalf("modern English alias = %#v, err=%v", modern, err)
	}
	legacy, err = LoadRuntimeConfig(root, "emuera-1824")
	if err != nil || legacy.SystemAllowFullSpace != model.TriEnabled {
		t.Fatalf("legacy English alias was accepted = %#v, err=%v", legacy, err)
	}
}

func TestRuntimeConfigFactsDefaultToStrictCommonNamespace(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("SystemAllowFullSpace:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	facts, err := loadRuntimeConfigFacts(root)
	if err != nil {
		t.Fatal(err)
	}
	if facts.SystemAllowFullSpace != model.TriUnknown {
		t.Fatalf("default analysis facts did not preserve the divergent key: %#v", facts)
	}
	settings, err := LoadRuntimeConfig(root)
	if err != nil || settings.SystemAllowFullSpace != model.TriDisabled {
		t.Fatalf("compatibility API changed: %#v, err=%v", settings, err)
	}
}

func TestCommonRuntimeConfigKeepsDivergentContinuationUnknown(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("String of replacing new line code inside continuation:\"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	facts, err := loadRuntimeConfigFacts(root, "common")
	if err != nil {
		t.Fatal(err)
	}
	if facts.ReplaceContinuationBR != " " || !facts.continuationReplacementAmbiguous {
		t.Fatalf("common continuation = %#v", facts)
	}
}

func TestRuntimeConfigLoadsAndClampsFontSize(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Font size:4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.FontSize != 8 || !settings.FontSizeKnown {
		t.Fatalf("modern font size = %#v, err=%v", settings, err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("FontSize:24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err = LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.FontSize != 18 {
		t.Fatalf("modern enum font size was accepted = %#v, err=%v", settings, err)
	}
	for _, value := range []string{"2147483648", "-2147483649"} {
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Font size:"+value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		settings, err = LoadRuntimeConfig(root, "emuera-em")
		if err != nil || settings.FontSize != 18 {
			t.Fatalf("out-of-range font size %s = %#v, err=%v", value, settings, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), append([]byte{0xef, 0xbb, 0xbf}, []byte("フォントサイズ:24\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, _, err = loadRuntimeConfigWithCertainty(root, "common")
	if err != nil || settings.FontSize != 24 || !settings.FontSizeKnown {
		t.Fatalf("common font size = %#v, err=%v", settings, err)
	}

}

func TestRuntimeConfigKeepsEarlierValuesAfterInvalidFixedEntries(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "CSV", "_fixed.config"), []byte("SortWithFilename:MAYBE\nReduceArgumentOnLoad:MAYBE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("SortWithFilename:YES\nReduceArgumentOnLoad:YES\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	if settings.SortWithFilename != model.TriEnabled || settings.ReduceArgumentOnLoad != ReduceArgumentsYes {
		t.Fatalf("selected unknown values = %#v", settings)
	}
}

func TestRuntimeConfigUsesLastContinuationReplacement(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("String of replacing new line code inside continuation:\"|\"\nString of replacing new line code inside continuation:\"-\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.ReplaceContinuationBR != "-" {
		t.Fatalf("replacement=%q err=%v, want last value", settings.ReplaceContinuationBR, err)
	}
}

func TestRuntimeConfigMatchesContinuationStringParsing(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  string
	}{
		{name: "bare uses default", value: "String of replacing new line code inside continuation:\n", want: " "},
		{name: "whitespace is empty", value: "String of replacing new line code inside continuation:   \n", want: ""},
		{name: "quoted empty is empty", value: "String of replacing new line code inside continuation:\"\"\n", want: ""},
		{name: "quoted value removes quotes", value: "String of replacing new line code inside continuation: \"|\" \n", want: "|"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(test.value), 0o600); err != nil {
				t.Fatal(err)
			}
			settings, err := LoadRuntimeConfig(root, "emuera-em")
			if err != nil || settings.ReplaceContinuationBR != test.want {
				t.Fatalf("replacement=%q err=%v, want %q", settings.ReplaceContinuationBR, err, test.want)
			}
		})
	}
}

func TestRuntimeConfigNormalizesReduceArgumentEnumDuplicates(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:YES\nReduceArgumentOnLoad:yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root)
	if err != nil || settings.ReduceArgumentOnLoad != ReduceArgumentsYes {
		t.Fatalf("settings=%#v err=%v", settings, err)
	}
}

func TestRuntimeConfigUsesLastReduceArgumentEnum(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("ReduceArgumentOnLoad:YES\nReduceArgumentOnLoad:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root)
	if err != nil || settings.ReduceArgumentOnLoad != ReduceArgumentsNo {
		t.Fatalf("settings=%#v err=%v", settings, err)
	}
}

func TestRuntimeConfigUsesLastSearchSubdirectoryValue(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "ERB"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ERB", "main.erb"), []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Search subfolders:YES\nSearch subfolders:NO\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.SearchSubdirectories != model.TriDisabled {
		t.Fatalf("settings=%#v err=%v", settings, err)
	}
}

func TestRuntimeConfigReadsCRSeparatedSettings(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("Search subfolders:YES\rIgnore case:NO\r"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.SearchSubdirectories != model.TriEnabled || settings.IgnoreCase != model.TriDisabled {
		t.Fatalf("settings=%#v err=%v", settings, err)
	}
}

func TestRuntimeConfigStopsOrdinaryValuesAtColon(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("String of replacing new line code inside continuation:\" : \"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.ReplaceContinuationBR != "" {
		t.Fatalf("replacement=%q err=%v", settings.ReplaceContinuationBR, err)
	}
}

func TestRuntimeConfigStopsAFileAfterInvalidTypedValue(t *testing.T) {
	tests := []struct {
		name   string
		engine string
		bad    string
		good   string
	}{
		{name: "modern", engine: "emuera-em", bad: "Font size:MAYBE", good: "Search subfolders:YES"},
		{name: "legacy", engine: "emuera-1824", bad: "FontSize:MAYBE", good: "SearchSubdirectory:YES"},
		{name: "unmodeled modern", engine: "emuera-em", bad: "Window width:MAYBE", good: "Search subfolders:YES"},
		{name: "unmodeled legacy", engine: "emuera-1824", bad: "WindowX:MAYBE", good: "SearchSubdirectory:YES"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), test.bad+"\n"+test.good+"\n")
			settings, err := LoadRuntimeConfig(root, test.engine)
			if err != nil {
				t.Fatal(err)
			}
			if settings.SearchSubdirectories != model.TriDisabled {
				t.Fatalf("settings=%#v, invalid line did not stop the file", settings)
			}
		})
	}
}

func TestRuntimeConfigBooleanWhitespaceAndCase(t *testing.T) {
	for _, test := range []struct {
		name, engine, first, search string
		want                        model.TriState
	}{
		{"modern whitespace", "emuera-em", "Use keyboard macros: ", "Search subfolders:YES", model.TriDisabled},
		{"modern empty", "emuera-em", "Use keyboard macros:", "Search subfolders:YES", model.TriEnabled},
		{"legacy whitespace", "emuera-1824", "UseKeyMacro: ", "SearchSubdirectory:YES", model.TriDisabled},
		{"legacy empty", "emuera-1824", "UseKeyMacro:", "SearchSubdirectory:YES", model.TriEnabled},
		{"modern long s value", "emuera-em", "Use keyboard macros:YEſ", "Search subfolders:YES", model.TriDisabled},
		{"modern ordinary value", "emuera-em", "Use keyboard macros:yes", "Search subfolders:YES", model.TriEnabled},
		{"modern kelvin key", "emuera-em", "Use Keyboard macros:BAD", "Search subfolders:YES", model.TriEnabled},
		{"modern dotless key", "emuera-em", "ıgnore case:BAD", "Search subfolders:YES", model.TriEnabled},
		{"modern invariant long s key", "emuera-em", "Uſe keyboard macros:BAD", "Search subfolders:YES", model.TriDisabled},
		{"modern known bad key", "emuera-em", "Use keyboard macros:BAD", "Search subfolders:YES", model.TriDisabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), test.first+"\n"+test.search+"\n")
			settings, err := LoadRuntimeConfig(root, test.engine, "utf-8")
			if err != nil || settings.SearchSubdirectories != test.want {
				t.Fatalf("settings=%#v err=%v, want search=%v", settings, err, test.want)
			}
		})
	}
}

func TestRuntimeConfigModernEnumListsAndFixedDuplicates(t *testing.T) {
	for _, test := range []struct {
		name, path, input, engine, drawing string
		reduce                             RuntimeReduceArgumentMode
		search                             model.TriState
	}{
		{"drawing list", "emuera.config", "Drawing interface:TEXTRENDERER,TEXTRENDERER\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsNo, model.TriEnabled},
		{"drawing list invalid", "emuera.config", "Drawing interface:TEXTRENDERER,INVALID\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsNo, model.TriDisabled},
		{"reduce list", "emuera.config", "Reduce argument on load:YES,ONCE\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsOnce, model.TriEnabled},
		{"reduce invalid numeric list", "emuera.config", "Reduce argument on load:0,YES\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsNo, model.TriDisabled},
		{"enum duplicate error", "CSV/_fixed.config", "Drawing interface:TEXTRENDERER\nDrawing interface:INVALID\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsNo, model.TriDisabled},
		{"enum duplicate value", "CSV/_fixed.config", "Drawing interface:TEXTRENDERER\nDrawing interface:GRAPHICS\nSearch subfolders:YES\n", "emuera-em", "GRAPHICS", ReduceArgumentsNo, model.TriEnabled},
		{"boolean still fixed", "CSV/_fixed.config", "Use keyboard macros:YES\nUse keyboard macros:BAD\nSearch subfolders:YES\n", "emuera-em", "TEXTRENDERER", ReduceArgumentsNo, model.TriEnabled},
		{"legacy enum fixed", "CSV/_fixed.config", "TextDrawingMode:TEXTRENDERER\nTextDrawingMode:INVALID\nSearchSubdirectory:YES\n", "emuera-1824", "TEXTRENDERER", ReduceArgumentsNo, model.TriEnabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, filepath.FromSlash(test.path)), test.input)
			settings, err := LoadRuntimeConfig(root, test.engine)
			if err != nil || settings.SearchSubdirectories != test.search || settings.TextDrawingMode != test.drawing || settings.ReduceArgumentOnLoad != test.reduce {
				t.Fatalf("settings=%#v err=%v", settings, err)
			}
		})
	}
}

func TestRuntimeConfigUsesProfileSpecificEnumParsing(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "ReduceArgumentOnLoad:0\nSearchSubdirectory:YES\n")
	legacy, err := LoadRuntimeConfig(root, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if legacy.SearchSubdirectories != model.TriDisabled {
		t.Fatalf("legacy settings=%#v, numeric enum did not stop the file", legacy)
	}

	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Reduce argument on load:0\nSearch subfolders:YES\n")
	modern, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if modern.SearchSubdirectories != model.TriEnabled {
		t.Fatalf("modern settings=%#v, numeric enum incorrectly stopped the file", modern)
	}
}

func TestRuntimeConfigMapsModernNumericReduceArgumentEnum(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want RuntimeReduceArgumentMode
	}{
		{raw: "0", want: ReduceArgumentsYes},
		{raw: "1", want: ReduceArgumentsOnce},
		{raw: "2", want: ReduceArgumentsNo},
	} {
		t.Run(test.raw, func(t *testing.T) {
			root := t.TempDir()
			writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Reduce argument on load:"+test.raw+"\n")
			settings, err := LoadRuntimeConfig(root, "emuera-em")
			if err != nil || settings.ReduceArgumentOnLoad != test.want {
				t.Fatalf("settings=%#v err=%v, want %q", settings, err, test.want)
			}
		})
	}
}

func TestRuntimeConfigTreatsModernNumericReduceAliasesAsEqual(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Reduce argument on load:0\nReduce argument on load:YES\n")
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil || settings.ReduceArgumentOnLoad != ReduceArgumentsYes {
		t.Fatalf("settings=%#v err=%v", settings, err)
	}
}

func TestRuntimeConfigFixedAliasesAndUnappliedValues(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "_fixed.config"), "CompatiDRAWLINE:YES\nCompatiLinefeedAs1739:MAYBE\nSearchSubdirectory:\nSearchSubdirectory:YES\n")
	settings, err := LoadRuntimeConfig(root, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if settings.SearchSubdirectories != model.TriEnabled {
		t.Fatalf("settings=%#v, fixed alias or empty value stopped the file", settings)
	}
}

func TestRuntimeConfigFixedEditorArgumentDoesNotBecomeFixed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "CSV", "_fixed.config")
	writeFrontendFile(t, path, "EditorArgument:first\nEditorArgument:second\nSearchSubdirectory:YES\n")
	reader := newRuntimeConfigReaderForMatch(root, "emuera-1824", "emuera-1824")
	if _, _, err := reader.source(path); err != nil {
		t.Fatal(err)
	}
	lines := reader.sourceLines(path)
	if len(lines) != 3 {
		t.Fatalf("fixed lines=%q, EditorArgument was incorrectly fixed", lines)
	}
}

func TestRuntimeConfigKeepsEarlierValuesAndContinuesWithNextFile(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "CSV", "default.config"), "Search subfolders:YES\n")
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "Font size:MAYBE\nSearch subfolders:NO\n")
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if settings.SearchSubdirectories != model.TriEnabled {
		t.Fatalf("settings=%#v, invalid file changed earlier value", settings)
	}

	writeFrontendFile(t, filepath.Join(root, "CSV", "_fixed.config"), "Search subfolders:NO\nFont size:MAYBE\nSearch subfolders:YES\n")
	settings, err = LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if settings.SearchSubdirectories != model.TriDisabled {
		t.Fatalf("settings=%#v, fixed file did not retain its earlier value", settings)
	}
}

func TestRuntimeConfigIgnoresUnknownTypedLookingValues(t *testing.T) {
	root := t.TempDir()
	writeFrontendFile(t, filepath.Join(root, "emuera.config"), "ThirdPartySetting:MAYBE\nSearch subfolders:YES\n")
	settings, err := LoadRuntimeConfig(root, "emuera-em")
	if err != nil {
		t.Fatal(err)
	}
	if settings.SearchSubdirectories != model.TriEnabled {
		t.Fatalf("settings=%#v, unknown key stopped the file", settings)
	}
}

func TestAnalyzeReportsMissingRenameOnlyForEnabledGameRoot(t *testing.T) {
	for _, test := range []struct {
		name, setting string
		gameRoot      bool
		want          bool
	}{
		{"enabled game", "YES", true, true},
		{"disabled game", "NO", true, false},
		{"enabled plain directory", "YES", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			sourceDir := root
			if test.gameRoot {
				sourceDir = filepath.Join(root, "ERB")
				if err := os.Mkdir(sourceDir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(sourceDir, "main.erb"), []byte("@MAIN\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte("\ufeff_Rename.csvを利用する:"+test.setting+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := Analyze(Request{Root: root, Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, candidate := range result.Candidates {
				if candidate.Code == "ERA142" {
					if candidate.At.File != filepath.Join(root, "CSV", "_Rename.csv") || candidate.Message != "_Rename.csv is enabled but missing" {
						t.Fatalf("unexpected rename diagnostic: %+v", candidate)
					}
					found = true
				}
			}
			if found != test.want {
				t.Fatalf("missing rename diagnostic=%v, want %v: %+v", found, test.want, result.Candidates)
			}
		})
	}
}

func TestAnalyzeSkipsReplaceValidationWhenDisabled(t *testing.T) {
	for _, test := range []struct {
		setting string
		want    bool
	}{
		{"\ufeff_Replace.csvを利用する:NO", false},
		{"\ufeff_Replace.csvを利用する:YES", true},
	} {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "CSV"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "CSV", "_Replace.csv"), []byte{0xff, 0xfe, 0x61}, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "emuera.config"), []byte(test.setting+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := Analyze(Request{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, candidate := range result.Candidates {
			found = found || candidate.Code == "ERA150"
		}
		if found != test.want {
			t.Fatalf("%s candidates=%+v", test.setting, result.Candidates)
		}
	}
}

func TestAnalyzeAllowsMissingFunctionArgumentConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), []byte(testMainSource), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Analyze(Request{Root: root}); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeRejectsUnreadableFunctionArgumentConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), []byte(testMainSource), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "emuera.config")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := Analyze(Request{Root: root})
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("Analyze() error = %v, want error containing %q", err, path)
	}
}

func TestAnalyzeRejectsInvalidFunctionArgumentConfigEncoding(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, testMainSourceName), []byte(testMainSource), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "CSV")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(path, "_default.config")
	if err := os.WriteFile(path, []byte{0xff, 0xfe, 0x61}, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Analyze(Request{Root: root})
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("Analyze() error = %v, want error containing %q", err, path)
	}
}

func TestResolveConfigNormalizesExplicitDefinesWithoutProjectFile(t *testing.T) {
	root := t.TempDir()
	options := model.Config{Defines: map[string]bool{" feature ": true, "disabled": false}}
	without, err := ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".eracheckrc"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	with, err := ResolveConfig(root, options)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(with.Defines, without.Defines) || !without.Defines["FEATURE"] || len(without.Defines) != 1 {
		t.Fatalf("with config = %#v, without config = %#v", with.Defines, without.Defines)
	}
	if !options.Defines[" feature "] {
		t.Fatal("explicit options were mutated")
	}
}
