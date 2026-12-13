package frontend

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/model"
)

// ResolveConfig merges the project configuration with explicit options.
func ResolveConfig(root string, options model.Config) (model.Config, error) {
	if options.AnalysisLevel != "" {
		level, err := model.NormalizeAnalysisLevel(options.AnalysisLevel)
		if err != nil {
			return options, err
		}
		options.AnalysisLevel = level
	}
	directory, file := projectLocation(root)
	configPath := filepath.Join(directory, ".eracheckrc")
	config := model.Config{Builtins: map[string]bool{}, Proofs: options.Proofs}
	contents, err := readRegularFile(configPath)
	if err != nil && !pathMissing(configPath, err) {
		return options, err
	}
	for n, raw := range strings.Split(string(contents), "\n") {
		if err := applyConfigLine(&config, raw, n+1); err != nil {
			return options, err
		}
	}
	mergeConfigOptions(&config, options)
	config.World, err = model.NormalizeWorld(config.World)
	if err != nil {
		return config, err
	}
	if config.World == "" {
		config.World = "closed"
		if file {
			config.World = "open"
		}
	}
	config.Encoding, err = model.NormalizeEncoding(config.Encoding)
	if err != nil {
		return config, err
	}
	if config.Encoding == "" {
		config.Encoding = "auto"
	}
	return normalizeConfigEngine(config)
}

// ProjectConfigPath returns the project options file for a directory or source target.
func ProjectConfigPath(root string) string {
	return filepath.Join(projectDir(root), ".eracheckrc")
}

func normalizeConfigEngine(config model.Config) (model.Config, error) {
	engine := strings.ToLower(strings.TrimSpace(config.Engine))
	if engine == "" {
		engine = "common"
	}
	switch engine {
	case "common", "emuera-em", "emuera-1824":
		config.Engine = engine
		return config, nil
	default:
		return config, fmt.Errorf("unknown engine %q", config.Engine)
	}
}

func applyConfigLine(config *model.Config, raw string, line int) error {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if raw == "" || strings.HasPrefix(raw, "#") {
		return nil
	}
	name, value, ok := strings.Cut(raw, "=")
	if !ok || strings.TrimSpace(value) == "" {
		return fmt.Errorf(".eracheckrc:%d: expected key=value", line)
	}
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	switch strings.ToLower(name) {
	case "engine":
		config.Engine = value
	case "world":
		config.World = value
	case "encoding":
		config.Encoding = value
	case "analysis-level":
		level, err := model.NormalizeAnalysisLevel(value)
		if err != nil {
			return fmt.Errorf(".eracheckrc:%d: %w", line, err)
		}
		config.AnalysisLevel = level
	case "debug":
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf(".eracheckrc:%d: debug must be true or false", line)
		}
		config.Debug = enabled
	case "exclude":
		config.Exclude = append(config.Exclude, value)
	case "define":
		if config.Defines == nil {
			config.Defines = map[string]bool{}
		}
		config.Defines[configKey(value)] = true
	case "builtin":
		config.Builtins[value] = true
	default:
		return fmt.Errorf(".eracheckrc:%d: unknown key %q", line, name)
	}
	return nil
}

func mergeConfigOptions(config *model.Config, options model.Config) {
	config.Exclude = append(config.Exclude, options.Exclude...)
	if options.Defines != nil && config.Defines == nil {
		config.Defines = map[string]bool{}
	}
	mergeEnabled(config.Defines, options.Defines, true)
	mergeEnabled(config.Builtins, options.Builtins, false)
	if options.Engine != "" {
		config.Engine = options.Engine
	}
	if options.World != "" {
		config.World = options.World
	}
	if options.Encoding != "" {
		config.Encoding = options.Encoding
	}
	if options.AnalysisLevel != "" {
		config.AnalysisLevel = options.AnalysisLevel
	}
	if options.DebugSet || options.Debug {
		config.Debug = options.Debug
		config.DebugSet = options.DebugSet
	}
}

func mergeEnabled(target, source map[string]bool, fold bool) {
	for name, enabled := range source {
		if enabled {
			name = strings.TrimSpace(name)
			if fold {
				name = configKey(name)
			}
			target[name] = true
		}
	}
}

func configKey(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }

// RuntimeReduceArgumentMode is the runtime's argument reduction policy.
type RuntimeReduceArgumentMode = model.ArgumentReduction

const (
	ReduceArgumentsNo    RuntimeReduceArgumentMode = "NO"
	ReduceArgumentsOnce  RuntimeReduceArgumentMode = "ONCE"
	ReduceArgumentsYes   RuntimeReduceArgumentMode = "YES"
	ReduceArgumentsUnset RuntimeReduceArgumentMode = ""
)

// RuntimeConfig contains runtime settings which are deliberately kept out of
// model.Config. RuntimeConfig is evidence about the game, not an eracheck CLI
// option.
type RuntimeConfig = model.RuntimeSettings

type runtimeConfigFacts struct {
	spCharacters                     model.TriState
	searchSubdirectories             model.TriState
	sortWithFilename                 model.TriState
	continuationReplacementAmbiguous bool
	syntaxPolicyAmbiguous            bool
	fontSizeAmbiguous                bool
	RuntimeConfig
}

type runtimeConfigCertainty struct {
	continuationReplacementAmbiguous bool
	syntaxPolicyAmbiguous            bool
	fontSizeAmbiguous                bool
}

func loadRuntimeConfigFacts(root string, engines ...string) (runtimeConfigFacts, error) {
	return loadRuntimeConfigFactsTracked(root, runtimeEngine(engines), encodingOption(engines), nil)
}

func loadRuntimeConfigFactsTracked(root, engine, encoding string, tracker map[string]bool) (runtimeConfigFacts, error) {
	config, certainty, err := loadRuntimeConfigWithTracker(root, engine, encoding, tracker)
	if err != nil {
		return runtimeConfigFacts{}, err
	}
	return runtimeConfigFacts{
		spCharacters: config.SPCharacters, searchSubdirectories: config.SearchSubdirectories,
		sortWithFilename:                 config.SortWithFilename,
		continuationReplacementAmbiguous: certainty.continuationReplacementAmbiguous,
		syntaxPolicyAmbiguous:            certainty.syntaxPolicyAmbiguous,
		fontSizeAmbiguous:                certainty.fontSizeAmbiguous,
		RuntimeConfig:                    config,
	}, nil
}

func projectDir(root string) string {
	path, _ := projectLocation(root)
	return path
}

func projectLocation(root string) (directory string, file bool) {
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		return filepath.Dir(root), true
	}
	return root, false
}

func loadRuntimeConfig(root string, engines ...string) (RuntimeConfig, error) {
	if len(engines) == 0 {
		config, _, err := loadRuntimeConfigProfile(root, "common", "compat")
		config.Engine = "common"
		return config, err
	}
	config, _, err := loadRuntimeConfigWithCertainty(root, engines...)
	return config, err
}

func loadRuntimeConfigWithCertainty(root string, engines ...string) (RuntimeConfig, runtimeConfigCertainty, error) {
	return loadRuntimeConfigWithTracker(root, runtimeEngine(engines), encodingOption(engines), nil)
}

func loadRuntimeConfigWithTracker(root, engine, encoding string, tracker map[string]bool) (RuntimeConfig, runtimeConfigCertainty, error) {
	if engine == "common" {
		modern, modernCertainty, err := loadRuntimeConfigProfileTracked(root, "common", "emuera-em", encoding, tracker)
		if err != nil {
			return RuntimeConfig{}, runtimeConfigCertainty{}, err
		}
		legacy, legacyCertainty, err := loadRuntimeConfigProfileTracked(root, "common", "emuera-1824", encoding, tracker)
		if err != nil {
			return RuntimeConfig{}, runtimeConfigCertainty{}, err
		}
		return mergeCommonRuntimeConfig(modern, modernCertainty, legacy, legacyCertainty)
	}
	return loadRuntimeConfigProfileTracked(root, engine, engine, encoding, tracker)
}

func loadRuntimeConfigProfile(root, decodeEngine, matchEngine string, encodings ...string) (RuntimeConfig, runtimeConfigCertainty, error) {
	return loadRuntimeConfigProfileTracked(root, decodeEngine, matchEngine, firstEncoding(encodings), nil)
}

func loadRuntimeConfigProfileTracked(root, decodeEngine, matchEngine, encoding string, tracker map[string]bool) (RuntimeConfig, runtimeConfigCertainty, error) {
	dir := projectDir(root)
	reader := newRuntimeConfigReaderForMatch(dir, decodeEngine, matchEngine, encoding)
	reader.ambiguousSources = tracker
	config := RuntimeConfig{
		Engine:       matchEngine,
		Loaded:       true,
		SPCharacters: model.TriDisabled, SearchSubdirectories: model.TriDisabled,
		UseRenameFile: model.TriDisabled, UseReplaceFile: model.TriEnabled,
		SortWithFilename: model.TriDisabled, UseERD: model.TriEnabled,
		IgnoreCase: model.TriEnabled, CompatiFunctionNoignoreCase: model.TriDisabled, CompatiRAND: model.TriDisabled,
		CompatiCallEvent: model.TriDisabled, SystemIgnoreTripleSymbol: model.TriDisabled,
		SystemAllowFullSpace: model.TriEnabled, AutoConvertArguments: model.TriDisabled,
		AllowOmittedArguments:    model.TriDisabled,
		AllowFunctionOverloading: model.TriEnabled, WarnFunctionOverloading: model.TriEnabled,
		SystemNoTarget: model.TriDisabled, SystemIgnoreStringSet: model.TriDisabled, SystemSaveInBinary: model.TriDisabled,
		VarsizeDimConfig: model.TriDisabled,
		TextDrawingMode:  "TEXTRENDERER", FontSize: 18, FontSizeKnown: true, DefaultPBAND: 4, DefaultPBANDKnown: true,
		ReplaceContinuationBR: " ",
		ReduceArgumentOnLoad:  ReduceArgumentsNo,
	}
	settings := []struct {
		name, english, japanese string
		set                     func(*RuntimeConfig, model.TriState)
	}{
		{"CompatiSPChara", "Allow SP characters", "SPキャラを使用する", func(c *RuntimeConfig, v model.TriState) { c.SPCharacters = v }},
		{"SearchSubdirectory", "Search subfolders", "サブディレクトリを検索する", func(c *RuntimeConfig, v model.TriState) { c.SearchSubdirectories = v }},
		{"UseRenameFile", "Use _Rename.csv file", "_Rename.csvを利用する", func(c *RuntimeConfig, v model.TriState) { c.UseRenameFile = v }},
		{"UseReplaceFile", "Use _Replace.csv file", "_Replace.csvを利用する", func(c *RuntimeConfig, v model.TriState) { c.UseReplaceFile = v }},
		{"SortWithFilename", "Sort filenames", "読み込み順をファイル名順にソートする", func(c *RuntimeConfig, v model.TriState) { c.SortWithFilename = v }},
		{"UseERD", "Use ERD", "ERD機能を利用する", func(c *RuntimeConfig, v model.TriState) { c.UseERD = v }},
		{"IgnoreCase", "Ignore case", "大文字小文字の違いを無視する", func(c *RuntimeConfig, v model.TriState) { c.IgnoreCase = v }},
		{"CompatiFunctionNoignoreCase", "Do not ignore case for functions and attributes", "関数・属性については大文字小文字を無視しない", func(c *RuntimeConfig, v model.TriState) { c.CompatiFunctionNoignoreCase = v }},
		{"CompatiRAND", "Imitate behavior for RAND", "擬似変数RANDの仕様をeramakerに合わせる", func(c *RuntimeConfig, v model.TriState) { c.CompatiRAND = v }},
		{"CompatiCallEvent", "Allow CALL on event functions", "イベント関数のCALLを許可する", func(c *RuntimeConfig, v model.TriState) { c.CompatiCallEvent = v }},
		{"SystemAllowFullSpace", "Whitespace includes full-width space", "全角スペースをホワイトスペースに含める", func(c *RuntimeConfig, v model.TriState) { c.SystemAllowFullSpace = v }},
		{"SystemIgnoreTripleSymbol", "Do not process triple symbols inside FORM", "FORM中の三連記号を展開しない", func(c *RuntimeConfig, v model.TriState) { c.SystemIgnoreTripleSymbol = v }},
		{"CompatiFuncArgAutoConvert", "Auto TOSTR conversion for user function arguments", "ユーザー関数の引数に自動的にTOSTRを補完する", func(c *RuntimeConfig, v model.TriState) { c.AutoConvertArguments = v }},
		{"CompatiFuncArgOptional", "Allow arguments omission for user functions", "ユーザー関数の全ての引数の省略を許可する", func(c *RuntimeConfig, v model.TriState) { c.AllowOmittedArguments = v }},
		{"AllowFunctionOverloading", "Allow overriding system functions", "システム関数の上書きを許可する", func(c *RuntimeConfig, v model.TriState) { c.AllowFunctionOverloading = v }},
		{"WarnFunctionOverloading", "System function override warning", "システム関数が上書きされたとき警告を表示する", func(c *RuntimeConfig, v model.TriState) { c.WarnFunctionOverloading = v }},
		{"SystemNoTarget", "Do not auto-complete arguments for character variables", "キャラクタ変数の引数を補完しない", func(c *RuntimeConfig, v model.TriState) { c.SystemNoTarget = v }},
		{"SystemIgnoreStringSet", "String variable assignment on valid with string expression", "文字列変数の代入に文字列式を強制する", func(c *RuntimeConfig, v model.TriState) { c.SystemIgnoreStringSet = v }},
		{"SystemSaveInBinary", "Use the binary format for saving data", "セーブデータをバイナリ形式で保存する", func(c *RuntimeConfig, v model.TriState) { c.SystemSaveInBinary = v }},
		{"VarsizeDimConfig", "Imitate ERD to VARSIZE dimension specification", "VARSIZEの次元指定をERD機能に合わせる", func(c *RuntimeConfig, v model.TriState) { c.VarsizeDimConfig = v }},
	}
	for _, setting := range settings {
		if (setting.name == "UseERD" || setting.name == "VarsizeDimConfig") && matchEngine == "emuera-1824" {
			continue
		}
		names := runtimeConfigNames(matchEngine, setting.name, setting.english, setting.japanese)
		value, found, err := reader.triState(names...)
		if err != nil {
			return RuntimeConfig{}, runtimeConfigCertainty{}, err
		}
		if found {
			setting.set(&config, value)
		}
	}
	if config.AllowFunctionOverloading == model.TriDisabled {
		config.WarnFunctionOverloading = model.TriEnabled
	}
	drawingNames := runtimeConfigNames(matchEngine, "TextDrawingMode", "Drawing interface", "描画インターフェース")
	if value, found, err := reader.stringValueWith(drawingNames...); err != nil {
		return RuntimeConfig{}, runtimeConfigCertainty{}, err
	} else if found {
		if reader.stringAmbiguous(drawingNames...) {
			config.TextDrawingMode = ""
		} else {
			config.TextDrawingMode = runtimeDrawingModeValue(value, matchEngine == "emuera-1824")
		}
	}
	if matchEngine == "emuera-em" && config.TextDrawingMode == "WINAPI" {
		config.TextDrawingMode = "TEXTRENDERER"
	}
	continuationNames := runtimeConfigNames(matchEngine, "ReplaceContinuationBR", "String of replacing new line code inside continuation", "行連結の改行コードの置換文字列")
	continuationAmbiguous := false
	if matchEngine != "emuera-1824" {
		if value, found, err := reader.stringValueWith(continuationNames...); err != nil {
			return RuntimeConfig{}, runtimeConfigCertainty{}, err
		} else if found {
			config.ReplaceContinuationBR = runtimeStringValue(value)
		}
		continuationAmbiguous = reader.stringAmbiguous(continuationNames...)
	}
	fontNames := runtimeConfigNames(matchEngine, "FontSize", "Font size", "フォントサイズ")
	if value, found, err := reader.intValue(fontNames...); err != nil {
		return RuntimeConfig{}, runtimeConfigCertainty{}, err
	} else if found && !reader.stringAmbiguous(fontNames...) {
		config.FontSize = maxInt(value, 8)
	}
	config.DefaultPBAND, config.DefaultPBANDKnown = loadReplacePBANDTracked(dir, decodeEngine, matchEngine, config.UseReplaceFile, encoding, tracker)
	if value, found, err := reader.reduceArgument(); err != nil {
		return RuntimeConfig{}, runtimeConfigCertainty{}, err
	} else if found {
		config.ReduceArgumentOnLoad = value
	}
	fontSizeAmbiguous := reader.stringAmbiguous(fontNames...)
	config.FontSizeKnown = !fontSizeAmbiguous
	return config, runtimeConfigCertainty{
		continuationReplacementAmbiguous: continuationAmbiguous,
		syntaxPolicyAmbiguous:            config.SystemAllowFullSpace == model.TriUnknown,
		fontSizeAmbiguous:                fontSizeAmbiguous,
	}, nil
}

func loadReplacePBAND(root, decodeEngine, matchEngine string, enabled model.TriState, encodings ...string) (int, bool) {
	return loadReplacePBANDTracked(root, decodeEngine, matchEngine, enabled, firstEncoding(encodings), nil)
}

func loadReplacePBANDTracked(root, decodeEngine, matchEngine string, enabled model.TriState, encoding string, tracker map[string]bool) (int, bool) {
	const defaultValue = 4
	if enabled == model.TriDisabled {
		return defaultValue, true
	}
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, "CSV/_Replace.csv")
	if err != nil || ambiguous {
		return defaultValue, false
	}
	if len(paths) == 0 {
		return defaultValue, true
	}
	data, err := readRegularFile(paths[0])
	if err != nil {
		return defaultValue, false
	}
	decoded, err := decodeRuntimeSourceDetailed(data, decodeEngine, encoding)
	if err != nil {
		return defaultValue, false
	}
	if decoded.ambiguous && tracker != nil {
		tracker[filepath.Clean(paths[0])] = true
	}
	value, known := parseReplacePBAND(decoded.text, matchEngine, enabled)
	for _, alt := range decoded.alternates {
		other, otherKnown := parseReplacePBAND(alt, matchEngine, enabled)
		if !known || !otherKnown || other != value {
			return defaultValue, false
		}
	}
	return value, known
}

func parseReplacePBAND(text, matchEngine string, enabled model.TriState) (int, bool) {
	const defaultValue = 4
	value, known := defaultValue, true
	var alternatives map[int]bool
	unknownAlternative := false
	addAlternative := func() {
		if !known {
			unknownAlternative = true
			return
		}
		if alternatives == nil {
			alternatives = make(map[int]bool)
		}
		alternatives[value] = true
	}
	for raw := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		at := strings.IndexAny(line, ",:")
		if at < 0 {
			continue
		}
		name, source := strings.TrimSpace(line[:at]), strings.TrimSpace(line[at+1:])
		if source == "" {
			continue
		}
		if matchEngine == "emuera-em" {
			upper := strings.ToUpper(name)
			if strings.ContainsRune(name, '\u0131') {
				if valid, uncertain := validOtherReplaceNumber(upper, source, matchEngine); !valid || uncertain {
					addAlternative()
				}
				name = strings.Map(func(r rune) rune {
					if r == '\u0131' {
						return r
					}
					return unicode.ToUpper(r)
				}, name)
			} else {
				name = upper
			}
		}
		valid, uncertain := validOtherReplaceNumber(name, source, matchEngine)
		if uncertain {
			addAlternative()
		}
		if !valid {
			break
		}
		match := name == "PBANDの初期値" || matchEngine == "emuera-1824" && name == "pbandDef"
		if matchEngine == "compat" && name == "pbandDef" {
			known = false
			continue
		}
		if !match {
			continue
		}
		parsed, err := strconv.ParseInt(source, 10, 64)
		if err != nil {
			if matchEngine != "emuera-em" && containsNonASCII(source) {
				return defaultValue, false
			}
			break
		}
		if matchEngine != "emuera-em" && (source[0] == '+' || source[0] == '-') {
			addAlternative()
		}
		value, known = int(parsed), true
	}
	if unknownAlternative {
		known = false
	}
	for alternative := range alternatives {
		if alternative != value {
			known = false
		}
	}
	if enabled == model.TriUnknown && (!known || value != defaultValue) {
		return defaultValue, false
	}
	return value, known
}

func validOtherReplaceNumber(name, value, engine string) (bool, bool) {
	kind := 0
	switch name {
	case "販売アイテム数", "COM_ABLE初期値":
		kind = 32
	case "汚れの初期値", "EXPLVの初期値", "PALAMLVの初期値":
		kind = 64
	case "RELATIONの初期値":
		kind = 64
	}
	if engine == "emuera-1824" {
		switch name {
		case "MaxShopItem", "ComAbleDefault":
			kind = 32
		case "StainDefault", "ExpLvDef", "PalamLvDef", "RelationDef":
			kind = 64
		}
	}
	if kind == 0 {
		return true, false
	}
	parts := []string{value}
	if name == "汚れの初期値" || name == "EXPLVの初期値" || name == "PALAMLVの初期値" || name == "StainDefault" || name == "ExpLvDef" || name == "PalamLvDef" {
		parts = strings.Split(value, "/")
	}
	uncertain := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if _, err := strconv.ParseInt(part, 10, kind); err != nil {
			if engine != "emuera-em" && containsNonASCII(part) {
				return true, true
			}
			return false, false
		}
		if engine != "emuera-em" && (part[0] == '+' || part[0] == '-') {
			uncertain = true
		}
	}
	return true, uncertain
}

func containsNonASCII(value string) bool {
	for _, r := range value {
		if r > 127 {
			return true
		}
	}
	return false
}

func mergeCommonRuntimeConfig(modern RuntimeConfig, modernCert runtimeConfigCertainty, legacy RuntimeConfig, legacyCert runtimeConfigCertainty) (RuntimeConfig, runtimeConfigCertainty, error) {
	merge := func(left, right model.TriState) model.TriState {
		if left == right {
			return left
		}
		return model.TriUnknown
	}
	common := modern
	common.Engine = "common"
	common.SPCharacters = merge(modern.SPCharacters, legacy.SPCharacters)
	common.SearchSubdirectories = merge(modern.SearchSubdirectories, legacy.SearchSubdirectories)
	common.UseRenameFile = merge(modern.UseRenameFile, legacy.UseRenameFile)
	common.UseReplaceFile = merge(modern.UseReplaceFile, legacy.UseReplaceFile)
	common.SortWithFilename = merge(modern.SortWithFilename, legacy.SortWithFilename)
	common.UseERD = merge(modern.UseERD, legacy.UseERD)
	common.IgnoreCase = merge(modern.IgnoreCase, legacy.IgnoreCase)
	common.CompatiFunctionNoignoreCase = merge(modern.CompatiFunctionNoignoreCase, legacy.CompatiFunctionNoignoreCase)
	common.CompatiRAND = merge(modern.CompatiRAND, legacy.CompatiRAND)
	common.CompatiCallEvent = merge(modern.CompatiCallEvent, legacy.CompatiCallEvent)
	common.SystemAllowFullSpace = merge(modern.SystemAllowFullSpace, legacy.SystemAllowFullSpace)
	common.SystemIgnoreTripleSymbol = merge(modern.SystemIgnoreTripleSymbol, legacy.SystemIgnoreTripleSymbol)
	common.AutoConvertArguments = merge(modern.AutoConvertArguments, legacy.AutoConvertArguments)
	common.AllowOmittedArguments = merge(modern.AllowOmittedArguments, legacy.AllowOmittedArguments)
	common.AllowFunctionOverloading = merge(modern.AllowFunctionOverloading, legacy.AllowFunctionOverloading)
	common.WarnFunctionOverloading = merge(modern.WarnFunctionOverloading, legacy.WarnFunctionOverloading)
	common.SystemNoTarget = merge(modern.SystemNoTarget, legacy.SystemNoTarget)
	common.SystemIgnoreStringSet = merge(modern.SystemIgnoreStringSet, legacy.SystemIgnoreStringSet)
	common.SystemSaveInBinary = merge(modern.SystemSaveInBinary, legacy.SystemSaveInBinary)
	common.VarsizeDimConfig = merge(modern.VarsizeDimConfig, legacy.VarsizeDimConfig)
	if modern.TextDrawingMode != legacy.TextDrawingMode {
		common.TextDrawingMode = ""
	}
	common.ReduceArgumentOnLoad = modern.ReduceArgumentOnLoad
	if modern.ReduceArgumentOnLoad != legacy.ReduceArgumentOnLoad {
		common.ReduceArgumentOnLoad = ReduceArgumentsUnset
	}
	fontSizeAmbiguous := modernCert.fontSizeAmbiguous || legacyCert.fontSizeAmbiguous || modern.FontSize != legacy.FontSize
	common.FontSizeKnown = !fontSizeAmbiguous
	common.DefaultPBANDKnown = modern.DefaultPBANDKnown && legacy.DefaultPBANDKnown && modern.DefaultPBAND == legacy.DefaultPBAND
	common.ReplaceContinuationBR = " "
	continuationAmbiguous := modernCert.continuationReplacementAmbiguous || modern.ReplaceContinuationBR != " "
	return common, runtimeConfigCertainty{
		continuationReplacementAmbiguous: continuationAmbiguous,
		syntaxPolicyAmbiguous:            modernCert.syntaxPolicyAmbiguous || legacyCert.syntaxPolicyAmbiguous || common.SystemAllowFullSpace == model.TriUnknown,
		fontSizeAmbiguous:                fontSizeAmbiguous,
	}, nil
}

// LoadRuntimeConfig exposes the effective runtime settings without loading
// source files. Analyze uses the same loader before source discovery.
func LoadRuntimeConfig(root string, engines ...string) (RuntimeConfig, error) {
	return loadRuntimeConfig(root, engines...)
}

func runtimeEngine(engines []string) string {
	if len(engines) == 0 {
		return "common"
	}
	engine := strings.ToLower(strings.TrimSpace(engines[0]))
	if engine == "" {
		return "common"
	}
	return engine
}

type runtimeConfigReader struct {
	encoding         string
	root             string
	engine           string
	matchEngine      string
	specs            []runtimeConfigKeySpec
	paths            map[string]configPathResult
	sources          map[string]configSourceResult
	ambiguous        map[string]bool
	ambiguousSources map[string]bool
}

type configPathResult struct {
	paths     []string
	ambiguous bool
	err       error
}

type configSourceResult struct {
	source string
	lines  [][]string
	found  bool
	err    error
}

type runtimeConfigValueKind uint8

const (
	runtimeConfigBool runtimeConfigValueKind = iota
	runtimeConfigInt
	runtimeConfigLong
	runtimeConfigString
	runtimeConfigChar
	runtimeConfigColor
	runtimeConfigListLong
	runtimeConfigListString
	runtimeConfigEnum
)

type runtimeConfigEnumKind uint8

const (
	runtimeConfigEnumDrawing runtimeConfigEnumKind = iota
	runtimeConfigEnumReduce
	runtimeConfigEnumWarning
	runtimeConfigEnumLanguage
	runtimeConfigEnumEditor
)

type runtimeConfigKeySpec struct {
	enumName, english, japanese string
	kind                        runtimeConfigValueKind
	enum                        runtimeConfigEnumKind
	modernOnly, legacyOnly      bool
}

func newRuntimeConfigReaderForMatch(root, engine, matchEngine string, encodings ...string) *runtimeConfigReader {
	return &runtimeConfigReader{
		root: root, engine: engine, matchEngine: matchEngine, encoding: firstEncoding(encodings),
		specs: runtimeConfigKeySpecs(),
		paths: make(map[string]configPathResult), sources: make(map[string]configSourceResult), ambiguous: make(map[string]bool),
	}
}

func (r *runtimeConfigReader) triState(names ...string) (model.TriState, bool, error) {
	fixed := []string{filepath.Join("CSV", "_fixed.config"), filepath.Join("CSV", "fixed.config")}
	value, found, err := r.triStateAtAny(fixed, names)
	if err != nil || found {
		return value, found, err
	}
	for _, candidates := range [][]string{{"emuera.config"}, {filepath.Join("CSV", "_default.config"), filepath.Join("CSV", "default.config")}} {
		value, found, err = r.triStateAtAny(candidates, names)
		if err != nil || found {
			return value, found, err
		}
	}
	return model.TriUnknown, false, nil
}

func (r *runtimeConfigReader) triStateAtAny(relatives, names []string) (model.TriState, bool, error) {
	paths, ambiguous, err := r.pathsFor(relatives)
	if err != nil {
		return model.TriUnknown, false, err
	}
	if ambiguous {
		return model.TriUnknown, true, nil
	}
	if len(paths) == 0 {
		return model.TriUnknown, false, nil
	}
	value := model.TriUnknown
	for _, path := range paths {
		_, ok, err := r.source(path)
		if err != nil {
			return model.TriUnknown, false, err
		}
		if !ok {
			continue
		}
		var current model.TriState
		var found bool
		for i, lines := range r.sourceVariants(path) {
			candidate, present := r.parseConfigTriState(lines, names)
			if i > 0 && (candidate != current || present != found) {
				return model.TriUnknown, true, nil
			}
			current, found = candidate, present
		}
		if !found {
			continue
		}
		if !current.Known() || value.Known() && current != value {
			return model.TriUnknown, true, nil
		}
		value = current
	}
	if !value.Known() {
		return model.TriUnknown, false, nil
	}
	return value, true, nil
}

func (r *runtimeConfigReader) parseConfigTriState(lines []string, names []string) (model.TriState, bool) {
	value := model.TriUnknown
	found := false
	for _, line := range lines {
		name, raw, ok := runtimeConfigFields(line)
		if !ok || !r.matchesConfigName(strings.TrimSpace(name), names) {
			continue
		}
		if raw == "" {
			continue
		}
		current := parseRuntimeBool(raw, r.matchEngine == "emuera-1824")
		if !current.Known() {
			continue
		}
		value, found = current, true
	}
	return value, found
}

func parseRuntimeBool(raw string, legacy bool) model.TriState {
	switch runtimeConfigBoolKey(strings.TrimSpace(raw), legacy) {
	case "YES", "TRUE", "前":
		return model.TriEnabled
	case "NO", "FALSE", "後":
		return model.TriDisabled
	}
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 32)
	if err != nil {
		return model.TriUnknown
	}
	if value == 0 {
		return model.TriDisabled
	}
	return model.TriEnabled
}

func (r *runtimeConfigReader) stringValueWith(names ...string) (string, bool, error) {
	for _, candidates := range [][]string{{filepath.Join("CSV", "_fixed.config"), filepath.Join("CSV", "fixed.config")}, {"emuera.config"}, {filepath.Join("CSV", "_default.config"), filepath.Join("CSV", "default.config")}} {
		value, found, err := r.stringAtAnyWith(candidates, names)
		if err != nil || found {
			return value, found, err
		}
	}
	return "", false, nil
}

func (r *runtimeConfigReader) stringAtAnyWith(relatives, names []string) (string, bool, error) {
	paths, ambiguous, err := r.pathsFor(relatives)
	if err != nil {
		return "", false, err
	}
	if ambiguous {
		for _, name := range names {
			r.ambiguous[configKey(name)] = true
		}
		return "", true, nil
	}
	if len(paths) == 0 {
		return "", false, nil
	}
	var value string
	found := false
	for _, path := range paths {
		_, ok, err := r.source(path)
		if err != nil {
			return "", false, err
		}
		if !ok {
			continue
		}
		var current string
		var present bool
		for i, lines := range r.sourceVariants(path) {
			var candidate string
			var candidatePresent bool
			for _, line := range lines {
				key, raw, ok := runtimeConfigFields(line)
				if ok && raw != "" && r.matchesConfigName(strings.TrimSpace(key), names) {
					candidate, candidatePresent = raw, true
				}
			}
			if i > 0 && (candidate != current || candidatePresent != present) {
				r.markAmbiguous(names)
				return "", true, nil
			}
			current, present = candidate, candidatePresent
		}
		if present {
			value, found = current, true
		}
	}
	return value, found, nil
}

func (r *runtimeConfigReader) intValue(names ...string) (int, bool, error) {
	return r.intValueBits(32, names...)
}

func (r *runtimeConfigReader) intValueBits(bits int, names ...string) (int, bool, error) {
	for _, candidates := range [][]string{{filepath.Join("CSV", "_fixed.config"), filepath.Join("CSV", "fixed.config")}, {"emuera.config"}, {filepath.Join("CSV", "_default.config"), filepath.Join("CSV", "default.config")}} {
		value, found, err := r.intAtAny(candidates, bits, names)
		if err != nil || found {
			return value, found, err
		}
	}
	return 0, false, nil
}

func (r *runtimeConfigReader) intAtAny(relatives []string, bits int, names []string) (int, bool, error) {
	paths, ambiguous, err := r.pathsFor(relatives)
	if err != nil {
		return 0, false, err
	}
	if ambiguous {
		for _, name := range names {
			r.ambiguous[configKey(name)] = true
		}
		return 0, true, nil
	}
	if len(paths) == 0 {
		return 0, false, nil
	}
	var value int
	found := false
	for _, path := range paths {
		_, ok, err := r.source(path)
		if err != nil {
			return 0, false, err
		}
		if !ok {
			continue
		}
		var current int
		var present bool
		for i, lines := range r.sourceVariants(path) {
			var candidate int
			var candidatePresent bool
			for _, line := range lines {
				key, raw, ok := runtimeConfigFields(line)
				if !ok || !r.matchesConfigName(strings.TrimSpace(key), names) {
					continue
				}
				parsed, err := strconv.ParseInt(strings.TrimSpace(raw), 10, bits)
				if err == nil {
					candidate, candidatePresent = int(parsed), true
				}
			}
			if i > 0 && (candidate != current || candidatePresent != present) {
				r.markAmbiguous(names)
				return 0, true, nil
			}
			current, present = candidate, candidatePresent
		}
		if present {
			value, found = current, true
		}
	}
	return value, found, nil
}

func runtimeConfigFields(line string) (key, value string, ok bool) {
	before, after, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", false
	}
	value = after
	if extra := strings.IndexByte(value, ':'); extra >= 0 {
		value = value[:extra]
	}
	return before, value, true
}

func runtimeStringValue(value string) string {
	return strings.ReplaceAll(strings.TrimSpace(value), `"`, "")
}

func runtimeDrawingModeValue(value string, legacy bool) string {
	mode, ok := runtimeConfigEnumValue(runtimeConfigEnumDrawing, strings.TrimSpace(runtimeStringValue(value)), legacy)
	if !ok {
		return ""
	}
	switch mode {
	case 0:
		return "GRAPHICS"
	case 1:
		return "TEXTRENDERER"
	case 2:
		return "WINAPI"
	default:
		return ""
	}
}

func (r *runtimeConfigReader) stringAmbiguous(names ...string) bool {
	for _, name := range names {
		if r.ambiguous[configKey(name)] {
			return true
		}
	}
	return false
}

func (r *runtimeConfigReader) reduceArgument() (RuntimeReduceArgumentMode, bool, error) {
	names := runtimeConfigNames(r.matchEngine, "ReduceArgumentOnLoad", "Reduce argument on load", "ロード時に引数を解析する")
	value, found, err := r.stringValueWith(names...)
	if err != nil || !found {
		return ReduceArgumentsUnset, found, err
	}
	mode, ok := runtimeConfigEnumValue(runtimeConfigEnumReduce, strings.TrimSpace(value), r.matchEngine == "emuera-1824")
	if !ok {
		return ReduceArgumentsUnset, true, nil
	}
	switch mode {
	case 0:
		return ReduceArgumentsYes, true, nil
	case 1:
		return ReduceArgumentsOnce, true, nil
	case 2:
		return ReduceArgumentsNo, true, nil
	default:
		return ReduceArgumentsUnset, true, nil
	}
}

func (r *runtimeConfigReader) pathsFor(relatives []string) ([]string, bool, error) {
	key := strings.Join(relatives, "\x00")
	if result, ok := r.paths[key]; ok {
		if result.ambiguous {
			return nil, true, nil
		}
		return result.paths, false, result.err
	}
	result := configPathResult{}
	for _, relative := range relatives {
		candidate, ambiguous, err := caseInsensitivePathsWithAmbiguity(r.root, relative)
		if err != nil {
			result.err = err
			break
		}
		if ambiguous {
			result.ambiguous = true
			break
		}
		if len(candidate) != 0 {
			result.paths = candidate
			break
		}
	}
	r.paths[key] = result
	if result.ambiguous {
		return nil, true, nil
	}
	return result.paths, false, result.err
}

func (r *runtimeConfigReader) markAmbiguous(names []string) {
	for _, name := range names {
		r.ambiguous[configKey(name)] = true
	}
}

func (r *runtimeConfigReader) source(path string) (string, bool, error) {
	if result, ok := r.sources[path]; ok {
		return result.source, result.found, result.err
	}
	result := configSourceResult{}
	contents, err := readRegularFile(path)
	switch {
	case pathMissing(path, err):
	case err != nil:
		result.err = fmt.Errorf("read %s: %w", path, err)
	default:
		decoded, decodeErr := decodeRuntimeSourceDetailed(contents, r.engine, r.encoding)
		if decodeErr != nil {
			result.err = fmt.Errorf("decode %s: %w", path, decodeErr)
		} else {
			result.source, result.found = decoded.text, true
			if decoded.ambiguous && r.ambiguousSources != nil {
				r.ambiguousSources[filepath.Clean(path)] = true
			}
			texts := append([]string{decoded.text}, decoded.alternates...)
			for _, text := range texts {
				result.lines = append(result.lines, runtimeConfigLinesUntilAbort(text, r, runtimeConfigFileFixed(path)))
			}
		}
	}
	r.sources[path] = result
	return result.source, result.found, result.err
}

func (r *runtimeConfigReader) sourceLines(path string) []string {
	variants := r.sourceVariants(path)
	if len(variants) == 0 {
		return nil
	}
	return variants[0]
}

func (r *runtimeConfigReader) sourceVariants(path string) [][]string {
	result, ok := r.sources[path]
	if !ok {
		_, _, _ = r.source(path)
		result = r.sources[path]
	}
	return result.lines
}

func runtimeConfigKeySpecs() []runtimeConfigKeySpec {
	b := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigBool}
	}
	i := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigInt}
	}
	l := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigLong}
	}
	s := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigString}
	}
	e := func(enumName, japanese, english string, enum runtimeConfigEnumKind) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigEnum, enum: enum}
	}
	color := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigColor}
	}
	listString := func(enumName, japanese, english string) runtimeConfigKeySpec {
		return runtimeConfigKeySpec{enumName: enumName, japanese: japanese, english: english, kind: runtimeConfigListString}
	}
	modern := func(spec runtimeConfigKeySpec) runtimeConfigKeySpec { spec.modernOnly = true; return spec }
	legacy := func(spec runtimeConfigKeySpec) runtimeConfigKeySpec { spec.legacyOnly = true; return spec }

	return []runtimeConfigKeySpec{
		b("IgnoreCase", "大文字小文字の違いを無視する", "Ignore case"),
		b("UseRenameFile", "_Rename.csvを利用する", "Use _Rename.csv file"),
		b("UseReplaceFile", "_Replace.csvを利用する", "Use _Replace.csv file"),
		b("UseMouse", "マウスを使用する", "Use mouse"),
		b("UseMenu", "メニューを使用する", "Show menu"),
		b("UseDebugCommand", "デバッグコマンドを使用する", "Allow debug commands"),
		b("AllowMultipleInstances", "多重起動を許可する", "Allow multiple instances"),
		b("AutoSave", "オートセーブを行なう", "Make autosaves"),
		b("UseKeyMacro", "キーボードマクロを使用する", "Use keyboard macros"),
		b("SizableWindow", "ウィンドウの高さを可変にする", "Changeable window height"),
		e("TextDrawingMode", "描画インターフェース", "Drawing interface", runtimeConfigEnumDrawing),
		i("WindowX", "ウィンドウ幅", "Window width"),
		i("WindowY", "ウィンドウ高さ", "Window height"),
		i("WindowPosX", "ウィンドウ位置X", "Window X position"),
		i("WindowPosY", "ウィンドウ位置Y", "Window Y position"),
		b("SetWindowPos", "起動時のウィンドウ位置を指定する", "Fixed window starting position"),
		b("WindowMaximixed", "起動時にウィンドウを最大化する", "Maximize window on startup"),
		i("MaxLog", "履歴ログの行数", "Max history log lines"),
		i("PrintCPerLine", "PRINTCを並べる数", "Items per line for PRINTC"),
		i("PrintCLength", "PRINTCの文字数", "Number of Item characters for PRINTC"),
		s("FontName", "フォント名", "Font name"),
		i("FontSize", "フォントサイズ", "Font size"),
		i("LineHeight", "一行の高さ", "Line height"),
		color("ForeColor", "文字色", "Text color"),
		color("BackColor", "背景色", "Background color"),
		color("FocusColor", "選択中文字色", "Highlight color"),
		color("LogColor", "履歴文字色", "History log color"),
		i("FPS", "フレーム毎秒", "FPS"),
		i("SkipFrame", "最大スキップフレーム数", "Skip frames"),
		i("ScrollHeight", "スクロール行数", "Lines per scroll"),
		i("InfiniteLoopAlertTime", "無限ループ警告までのミリ秒数", "Milliseconds for infinite loop warning"),
		i("DisplayWarningLevel", "表示する最低警告レベル", "Minimum warning level"),
		b("DisplayReport", "ロード時にレポートを表示する", "Display loading report"),
		e("ReduceArgumentOnLoad", "ロード時に引数を解析する", "Reduce argument on load", runtimeConfigEnumReduce),
		b("IgnoreUncalledFunction", "呼び出されなかった関数を無視する", "Ignore uncalled functions"),
		e("FunctionNotFoundWarning", "関数が見つからない警告の扱い", "Function is not found warning", runtimeConfigEnumWarning),
		e("FunctionNotCalledWarning", "関数が呼び出されなかった警告の扱い", "Function not called warning", runtimeConfigEnumWarning),
		b("ChangeMasterNameIfDebug", "デバッグコマンドを使用した時にMASTERの名前を変更する", "Change MASTER mame in debug"),
		b("ButtonWrap", "ボタンの途中で行を折りかえさない", "Button wrapping"),
		b("SearchSubdirectory", "サブディレクトリを検索する", "Search subfolders"),
		b("SortWithFilename", "読み込み順をファイル名順にソートする", "Sort filenames"),
		l("LastKey", "最終更新コード", "Latest identify code"),
		i("SaveDataNos", "表示するセーブデータ数", "Save data count per page"),
		b("WarnBackCompatibility", "eramaker互換性に関する警告を表示する", "Eramaker compatibility warning"),
		b("AllowFunctionOverloading", "システム関数の上書きを許可する", "Allow overriding system functions"),
		b("WarnFunctionOverloading", "システム関数が上書きされたとき警告を表示する", "System function override warning"),
		s("TextEditor", "関連づけるテキストエディタ", "Text editor"),
		e("EditorType", "テキストエディタコマンドライン指定", "Text editor command line setting", runtimeConfigEnumEditor),
		s("EditorArgument", "エディタに渡す行指定引数", "Text editor command line arguments"),
		b("WarnNormalFunctionOverloading", "同名の非イベント関数が複数定義されたとき警告する", "Duplicated functions warning"),
		b("CompatiErrorLine", "解釈不可能な行があっても実行する", "Execute error lines"),
		b("CompatiCALLNAME", "CALLNAMEが空文字列の時にNAMEを代入する", "Use NAME if CALLNAME is empty"),
		b("UseSaveFolder", "セーブデータをsavフォルダ内に作成する", "Use sav folder"),
		b("CompatiRAND", "擬似変数RANDの仕様をeramakerに合わせる", "Imitate behavior for RAND"),
		b("CompatiDRAWLINE", "DRAWLINEを常に新しい行で行う", "Always start DRAWLINE in a new line"),
		b("CompatiFunctionNoignoreCase", "関数・属性については大文字小文字を無視しない", "Do not ignore case for functions and attributes"),
		b("SystemAllowFullSpace", "全角スペースをホワイトスペースに含める", "Whitespace includes full-width space"),
		b("CompatiLinefeedAs1739", "ver1739以前の非ボタン折り返しを再現する", "Reproduce wrapping behavior like in pre ver1739"),
		e("useLanguage", "内部で使用する東アジア言語", "Default ANSI encoding", runtimeConfigEnumLanguage),
		b("AllowLongInputByMouse", "ONEINPUT系命令でマウスによる2文字以上の入力を許可する", "Allow long input by mouse for ONEINPUT"),
		b("CompatiCallEvent", "イベント関数のCALLを許可する", "Allow CALL on event functions"),
		b("CompatiSPChara", "SPキャラを使用する", "Allow SP characters"),
		b("SystemSaveInBinary", "セーブデータをバイナリ形式で保存する", "Use the binary format for saving data"),
		b("CompatiFuncArgOptional", "ユーザー関数の全ての引数の省略を許可する", "Allow arguments omission for user functions"),
		b("CompatiFuncArgAutoConvert", "ユーザー関数の引数に自動的にTOSTRを補完する", "Auto TOSTR conversion for user function arguments"),
		b("SystemIgnoreTripleSymbol", "FORM中の三連記号を展開しない", "Do not process triple symbols inside FORM"),
		b("TimesNotRigorousCalculation", "TIMESの計算をeramakerにあわせる", "Imitate behavior for TIMES"),
		b("SystemNoTarget", "キャラクタ変数の引数を補完しない", "Do not auto-complete arguments for character variables"),
		b("SystemIgnoreStringSet", "文字列変数の代入に文字列式を強制する", "String variable assignment on valid with string expression"),
		legacy(b("SystemSaveInUTF8", "セーブデータをUTF-8で保存する", "")),
		modern(b("ForbidUpdateCheck", "UPDATECHECKを許可しない", "Disallow UPDATECHECK")),
		modern(b("UseERD", "ERD機能を利用する", "Use ERD")),
		modern(b("VarsizeDimConfig", "VARSIZEの次元指定をERD機能に合わせる", "Imitate ERD to VARSIZE dimension specification")),
		modern(b("CheckDuplicateIdentifier", "ERDで定義した識別子とローカル変数の重複を確認する", "Check duplicate ERD identifier and private variablea")),
		modern(s("ReplaceContinuationBR", "行連結の改行コードの置換文字列", "String of replacing new line code inside continuation")),
		modern(b("PluginAvailableWarn", "外部プラグインが有効時に警告を表示する", "If available pllugins, Show warning")),
		modern(listString("ValidExtension", "LOADTEXTとSAVETEXTで使える拡張子", "Valid extensions for LOADTEXT and SAVETEXT")),
		modern(b("ZipSaveData", "セーブデータを圧縮して保存する", "Compress save data")),
		modern(b("EnglishConfigOutput", "CONFIGファイルの内容を英語で保存する", "Output English items in the config file")),
		modern(s("EmueraLang", "Emueraの表示言語", "Emuera interface language")),
		modern(s("EmueraIcon", "Emueraのアイコンのパス", "Path to a custom window icon")),
		modern(b("CBUseClipboard", "表示したテキストをクリップボードにコピーする", "Clipboard- Copy text to Clipboard during Game")),
		modern(b("CBIgnoreTags", "テキスト中の<>タグを無視する", "Clipboard- ignore <> tags in text")),
		modern(s("CBReplaceTags", "<>を次の文で置き換える", "Clipboard- Replace <> with this")),
		modern(b("CBNewLinesOnly", "新しい行のみコピーする", "Clipboard- Show new lines only")),
		modern(b("CBClearBuffer", "画面のリフレッシュ時にクリップボードとバッファを消去する", "Clipboard- Clear Buffer when game clears screen")),
		modern(b("CBTriggerLeftClick", "左クリックをトリガーにする", "Clipboard- LeftClick Trigger")),
		modern(b("CBTriggerMiddleClick", "ホイールクリックをトリガーにする", "Clipboard- MiddleClick Trigger")),
		modern(b("CBTriggerDoubleLeftClick", "ダブルクリックをトリガーにする", "Clipboard- Double Left Click Trigger")),
		modern(b("CBTriggerAnyKeyWait", "WAITをトリガーにする", "Clipboard- AnyKey Wait Trigger ")),
		modern(b("CBTriggerInputWait", "INPUTをトリガーにする", "Clipboard- Wait for Input Trigger")),
		modern(i("CBMaxCB", "クリップボードに貼り付ける行数", "Clipboard- Length of Clipboard")),
		modern(i("CBBufferSize", "総バッファサイズ", "Clipboard- Buffer Size")),
		modern(i("CBScrollCount", "スクロールの行数", "Clipboard- Scrolled Lines per Key")),
		modern(i("CBMinTimer", "クリップボードの更新間隔(ミリ秒)", "Clipboard- min time between pastes")),
		modern(b("RikaiEnabled", "Rikaichanを使用する", "Rikai- Enabled")),
		modern(s("RikaiFilename", "Rikaichanのファイルパス", "Rikai- Dictionary Filename")),
		modern(color("RikaiColorBack", "ポップアップの背景色", "Rikai- Back Color")),
		modern(color("RikaiColorText", "ポップアップの文字色", "Rikai- Text Color")),
		modern(b("RikaiUseSeparateBoxes", "翻訳中の語句を強調表示する", "Rikai- Use Separate Boxes")),
		modern(b("Ctrl_Z_Enabled", "Ctrl-Zで元に戻す機能を有効にする", "Enable undo with ctrl-z")),
	}
}

func (r *runtimeConfigReader) configSpec(name string) (runtimeConfigKeySpec, int, bool) {
	for index, spec := range r.specs {
		if spec.modernOnly && r.matchEngine == "emuera-1824" || spec.legacyOnly && r.matchEngine == "emuera-em" {
			continue
		}
		if r.matchesConfigName(name, runtimeConfigNames(r.matchEngine, spec.enumName, spec.english, spec.japanese)) {
			if spec.enumName == "CompatiDRAWLINE" {
				for targetIndex, target := range r.specs {
					if target.enumName == "CompatiLinefeedAs1739" {
						return target, targetIndex, true
					}
				}
			}
			return spec, index, true
		}
	}
	return runtimeConfigKeySpec{}, -1, false
}

func runtimeConfigFileFixed(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return base == "_fixed.config" || base == "fixed.config"
}

func runtimeConfigLinesUntilAbort(source string, reader *runtimeConfigReader, fixed bool) []string {
	lines := runtimeSourceLines(source)
	valid := make([]string, 0, len(lines))
	fixedKeys := make(map[int]bool)
	for _, line := range lines {
		name, raw, ok := runtimeConfigFields(line)
		if ok {
			if spec, index, recognized := reader.configSpec(strings.TrimSpace(name)); recognized {
				if fixed && fixedKeys[index] {
					continue
				}
				if !runtimeConfigValueValid(spec, raw, reader.matchEngine == "emuera-1824") {
					break
				}
				if fixed && runtimeConfigValueMarksFixed(spec, raw, reader.matchEngine == "emuera-1824") {
					fixedKeys[index] = true
				}
			}
		}
		valid = append(valid, line)
	}
	return valid
}

func runtimeConfigValueValid(spec runtimeConfigKeySpec, raw string, legacyEnums bool) bool {
	if raw == "" {
		return true
	}
	trimmed := strings.TrimSpace(raw)
	switch spec.kind {
	case runtimeConfigBool:
		return runtimeConfigBoolValueValid(trimmed, legacyEnums)
	case runtimeConfigInt:
		_, err := strconv.ParseInt(trimmed, 10, 32)
		return err == nil
	case runtimeConfigLong:
		_, err := strconv.ParseInt(trimmed, 10, 64)
		return err == nil
	case runtimeConfigString:
		return true
	case runtimeConfigChar:
		return trimmed == "" || len([]rune(trimmed)) == 1
	case runtimeConfigColor:
		if trimmed == "" {
			return false
		}
		parts := strings.Split(trimmed, ",")
		if len(parts) < 3 {
			return false
		}
		for _, part := range parts[:3] {
			value, err := strconv.ParseInt(strings.TrimSpace(part), 10, 32)
			if err != nil || value < 0 || value > 255 {
				return false
			}
		}
		return true
	case runtimeConfigListLong:
		if trimmed == "" {
			return false
		}
		for part := range strings.SplitSeq(trimmed, "/") {
			if _, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err != nil {
				return false
			}
		}
		return true
	case runtimeConfigListString:
		return true
	case runtimeConfigEnum:
		return runtimeConfigEnumValueValid(spec.enum, trimmed, legacyEnums)
	default:
		return false
	}
}

func runtimeConfigBoolKey(value string, legacy bool) string {
	if legacy {
		return strings.ToUpper(value)
	}
	return model.OrdinalIgnoreCaseFold(value)
}

func runtimeConfigBoolValueValid(value string, legacy bool) bool {
	switch runtimeConfigBoolKey(value, legacy) {
	case "YES", "TRUE", "NO", "FALSE", "前", "後":
		return true
	}
	_, err := strconv.ParseInt(value, 10, 32)
	return err == nil
}

func runtimeConfigEnumValueValid(kind runtimeConfigEnumKind, value string, legacyEnums bool) bool {
	_, ok := runtimeConfigEnumValue(kind, value, legacyEnums)
	return ok
}

func runtimeConfigEnumValue(kind runtimeConfigEnumKind, value string, legacy bool) (int, bool) {
	if value == "" {
		return 0, false
	}
	if numeric, err := strconv.ParseInt(value, 10, 32); err == nil {
		return int(numeric), !legacy
	}
	values := map[runtimeConfigEnumKind][]string{
		runtimeConfigEnumDrawing:  {"GRAPHICS", "TEXTRENDERER", "WINAPI"},
		runtimeConfigEnumReduce:   {"YES", "ONCE", "NO"},
		runtimeConfigEnumWarning:  {"IGNORE", "LATER", "ONCE", "DISPLAY"},
		runtimeConfigEnumLanguage: {"JAPANESE", "KOREAN", "CHINESE_HANS", "CHINESE_HANT"},
		runtimeConfigEnumEditor:   {"SAKURA", "TERAPAD", "EMEDITOR", "USER_SETTING"},
	}
	parts := strings.Split(value, ",")
	if legacy && len(parts) != 1 {
		return 0, false
	}
	result := 0
	for _, part := range parts {
		part = strings.TrimSpace(part)
		found := false
		for number, candidate := range values[kind] {
			if legacy && strings.EqualFold(part, candidate) || !legacy && model.OrdinalIgnoreCaseFold(part) == candidate {
				result |= number
				found = true
				break
			}
		}
		if !found {
			return 0, false
		}
	}
	return result, true
}

func runtimeConfigValueMarksFixed(spec runtimeConfigKeySpec, raw string, legacy bool) bool {
	if raw == "" || spec.enumName == "EditorArgument" || !legacy && spec.kind == runtimeConfigEnum {
		return false
	}
	if spec.kind == runtimeConfigChar && strings.TrimSpace(raw) == "" {
		return false
	}
	return true
}

func (r *runtimeConfigReader) matchesConfigName(name string, names []string) bool {
	for _, candidate := range names {
		if r.matchEngine == "emuera-em" || r.matchEngine == "compat" {
			if runtimeConfigInvariantUpper(name) == runtimeConfigInvariantUpper(candidate) {
				return true
			}
		} else if name == candidate {
			return true
		}
	}
	return false
}

func runtimeConfigInvariantUpper(value string) string {
	return model.InvariantUpper(value)
}

func runtimeConfigNames(engine, enumName, english, japanese string) []string {
	switch engine {
	case "emuera-em":
		return []string{english, japanese}
	case "emuera-1824":
		return []string{enumName, japanese}
	default:
		return []string{enumName, english, japanese}
	}
}

func maxInt(value, minimum int) int {
	if value < minimum {
		return minimum
	}
	return value
}

func caseInsensitivePaths(root, relative string) ([]string, error) {
	paths, ambiguous, err := caseInsensitivePathsWithAmbiguity(root, relative)
	if err != nil || ambiguous {
		return nil, err
	}
	return paths, nil
}

func caseInsensitivePathsWithAmbiguity(root, relative string) ([]string, bool, error) {
	paths, ambiguous, _, err := caseInsensitivePathsWithAbsence(root, relative)
	return paths, ambiguous, err
}

func caseInsensitivePathsWithAbsence(root, relative string) ([]string, bool, bool, error) {
	return caseInsensitivePathsCached(root, relative, nil)
}

func caseInsensitivePathsCached(root, relative string, directories map[string]map[string][]string) ([]string, bool, bool, error) {
	relative = strings.ReplaceAll(relative, "\\", string(filepath.Separator))
	parts := strings.FieldsFunc(filepath.Clean(relative), func(r rune) bool { return r == filepath.Separator || r == '/' })
	paths := []string{root}
	ambiguous := false
	missing := false
	for _, part := range parts {
		var next []string
		for _, path := range paths {
			if info, err := os.Stat(path); err == nil && !info.IsDir() {
				missing = true
				continue
			}
			matches, _, err := caseInsensitivePathPartCached([]string{path}, part, directories)
			if err != nil {
				return nil, false, false, err
			}
			missing = missing || len(matches) == 0
			next = append(next, matches...)
		}
		ambiguous = ambiguous || len(next) > 1
		paths = next
	}
	return paths, len(paths) > 0 && ambiguous, missing, nil
}

func caseInsensitivePathPartCached(paths []string, part string, directories map[string]map[string][]string) ([]string, bool, error) {
	next := make([]string, 0, len(paths))
	part = model.OrdinalIgnoreCaseFold(part)
	for _, dir := range paths {
		index, found := directories[dir]
		var err error
		if !found {
			var entries []os.DirEntry
			entries, err = os.ReadDir(dir)
			if err == nil && directories == nil {
				for _, entry := range entries {
					if model.OrdinalIgnoreCaseFold(entry.Name()) == part {
						next = append(next, filepath.Join(dir, entry.Name()))
					}
				}
				continue
			}
			if err == nil {
				index = make(map[string][]string, len(entries))
				for _, entry := range entries {
					key := model.OrdinalIgnoreCaseFold(entry.Name())
					index[key] = append(index[key], entry.Name())
				}
				directories[dir] = index
			}
		}
		if os.IsNotExist(err) {
			if _, statErr := os.Lstat(dir); statErr == nil {
				return nil, false, fmt.Errorf("read %s: %w", dir, err)
			}
			continue
		}
		if err != nil {
			return nil, false, fmt.Errorf("read %s: %w", dir, err)
		}
		for _, name := range index[part] {
			next = append(next, filepath.Join(dir, name))
		}
	}
	return next, len(next) > 1, nil
}

func pathMissing(path string, err error) bool {
	if err == nil || !os.IsNotExist(err) {
		return false
	}
	_, statErr := os.Lstat(path)
	return os.IsNotExist(statErr)
}

func firstEncoding(encodings []string) string {
	if len(encodings) > 0 {
		return encodings[0]
	}
	return "auto"
}
func encodingOption(engines []string) string {
	if len(engines) > 1 {
		return engines[1]
	}
	return "auto"
}
