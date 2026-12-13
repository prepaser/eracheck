package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/pathencoding"
)

const writeOutputError = "eracheck: write output:"

type cliOptions struct {
	format, failLevel, printLevel string
	analysisLevel                 string
	engine, world, encoding       string
	debug, proofs                 bool
	debugSet                      bool
	listRules                     bool
	version                       bool
	explainSet                    bool
	explain, target               string
	excludes                      excludeValues
	defines, builtins             values
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	options, code := parseOptions(args, stderr)
	if code >= 0 {
		return code
	}
	if options.version {
		if _, err := fmt.Fprintln(stdout, "eracheck", version()); err != nil {
			_, _ = fmt.Fprintln(stderr, writeOutputError, err)
			return 2
		}
		return 0
	}
	if options.listRules || strings.TrimSpace(options.explain) != "" {
		return writeRuleOutput(stdout, stderr, options.format, options.listRules, options.explain)
	}
	r, err := analyzer.AnalyzeWithOptions(options.target, analyzer.Options{
		Exclude: []string(options.excludes),
		Defines: options.defines.mapValues(true), Builtins: options.builtins.mapValues(false),
		Engine: options.engine, World: options.world, Debug: options.debug, DebugSet: options.debugSet, Proofs: options.proofs,
		AnalysisLevel: options.analysisLevel, Encoding: options.encoding,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "eracheck:", err)
		return 2
	}
	if writeResult(stdout, stderr, options.format, filterResult(r, options.printLevel)) != 0 {
		return 2
	}
	if fails(r, options.failLevel) {
		return 1
	}
	return 0
}

func parseOptions(args []string, stderr io.Writer) (cliOptions, int) {
	var options cliOptions
	flags := flag.NewFlagSet("eracheck", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.BoolVar(&options.version, "version", false, "print version without analyzing a target")
	flags.StringVar(&options.format, "format", "text", "output format: text, json, or sarif")
	flags.StringVar(&options.failLevel, "fail-level", "error", "lowest failing severity: error, warn, info, or none")
	flags.StringVar(&options.printLevel, "print-level", "info", "lowest printed severity: error, warn, info, or none")
	flags.StringVar(&options.analysisLevel, "analysis-level", "", "analysis depth: minimal, light, medium, heavy, or full (default full; project config may override)")
	flags.StringVar(&options.engine, "engine", "", "runtime contract: common, emuera-em, or emuera-1824")
	flags.StringVar(&options.world, "world", "", "project symbol world: closed (directory default) or open (single file default)")
	flags.StringVar(&options.encoding, "encoding", "", "BOM-less input encoding: auto (default), utf-8, cp932, or cp949")
	flags.BoolVar(&options.debug, "debug", false, "analyze debug-only command arguments")
	flags.BoolVar(&options.proofs, "proofs", false, "include diagnostic proof metadata in structured output")
	flags.BoolVar(&options.listRules, "list-rules", false, "list diagnostic rules without analyzing a target")
	flags.StringVar(&options.explain, "explain", "", "explain one diagnostic rule without analyzing a target")
	flags.Var(&options.excludes, "exclude", "exclude a relative path glob (repeatable)")
	flags.Var(&options.defines, "define", "enable a conditional-compile symbol (repeatable)")
	flags.Var(&options.builtins, "builtin", "register an external function or command name (repeatable)")
	flags.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "usage: eracheck [options] <project-or-source-path>")
		_, _ = fmt.Fprintln(stderr, "       eracheck [-format text|json] -list-rules|-explain CODE")
		_, _ = fmt.Fprintln(stderr, "       eracheck -version")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return options, 0
		}
		return options, 2
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "debug" {
			options.debugSet = true
		}
		if f.Name == "explain" {
			options.explainSet = true
		}
	})
	rawFormat := options.format
	options.format = strings.ToLower(strings.TrimSpace(rawFormat))
	if !validOutputFormat(options.format) {
		_, _ = fmt.Fprintf(stderr, "eracheck: unknown output format %q\n", rawFormat)
		return options, 2
	}
	rawFailLevel := options.failLevel
	options.failLevel = strings.ToLower(strings.TrimSpace(rawFailLevel))
	if !validLevel(options.failLevel) {
		_, _ = fmt.Fprintf(stderr, "eracheck: unknown fail level %q\n", rawFailLevel)
		return options, 2
	}
	rawPrintLevel := options.printLevel
	options.printLevel = strings.ToLower(strings.TrimSpace(rawPrintLevel))
	if !validLevel(options.printLevel) {
		_, _ = fmt.Fprintf(stderr, "eracheck: unknown print level %q\n", rawPrintLevel)
		return options, 2
	}
	rawAnalysisLevel := options.analysisLevel
	options.analysisLevel = strings.ToLower(strings.TrimSpace(rawAnalysisLevel))
	if options.analysisLevel != "" {
		if normalized, err := model.NormalizeAnalysisLevel(options.analysisLevel); err == nil {
			options.analysisLevel = normalized
		} else {
			_, _ = fmt.Fprintf(stderr, "eracheck: unknown analysis level %q\n", rawAnalysisLevel)
			return options, 2
		}
	}
	rawEngine := options.engine
	options.engine = strings.ToLower(strings.TrimSpace(rawEngine))
	if options.engine != "" && options.engine != "common" && options.engine != "emuera-em" && options.engine != "emuera-1824" {
		_, _ = fmt.Fprintf(stderr, "eracheck: unknown engine %q\n", rawEngine)
		return options, 2
	}
	var err error
	options.world, err = model.NormalizeWorld(options.world)
	if err == nil {
		options.encoding, err = model.NormalizeEncoding(options.encoding)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "eracheck:", err)
		return options, 2
	}
	if options.explainSet && strings.TrimSpace(options.explain) == "" {
		_, _ = fmt.Fprintln(stderr, "eracheck: -explain requires a diagnostic rule code")
		return options, 2
	}
	ruleMode := options.listRules || options.explainSet
	if !validInvocation(options, ruleMode, flags.NArg()) {
		flags.Usage()
		return options, 2
	}
	if flags.NArg() == 1 {
		options.target = flags.Arg(0)
	}
	return options, -1
}

func validOutputFormat(format string) bool {
	return format == "text" || format == "json" || format == "sarif"
}

func validInvocation(options cliOptions, ruleMode bool, arguments int) bool {
	if options.version {
		return arguments == 0 && !ruleMode && options.format == "text"
	}
	invalid := options.listRules && options.explainSet ||
		ruleMode && arguments != 0 || !ruleMode && arguments != 1 ||
		ruleMode && options.format == "sarif"
	return !invalid
}

func writeResult(stdout, stderr io.Writer, format string, output analyzer.Result) int {
	var outputErr error
	switch format {
	case "sarif":
		outputErr = json.NewEncoder(stdout).Encode(sarif(output))
	case "json":
		outputErr = json.NewEncoder(stdout).Encode(toJSONResult(output))
	default:
		for _, d := range output.Diagnostics {
			_, outputErr = fmt.Fprintf(stdout, "%s:%d:%d: %s[%s]: %s\n", textField(d.File), d.Line, d.Column, d.Severity, d.Code, textField(d.Message))
			if outputErr != nil {
				break
			}
		}
		if outputErr == nil {
			files := output.Files
			if output.Analysis != nil && output.Analysis.AnalyzedFiles != nil {
				files = *output.Analysis.AnalyzedFiles
			}
			_, outputErr = fmt.Fprintf(stdout, "checked %d files, %d functions: %d errors, %d warnings, %d infos\n", files, output.Functions, output.Errors, output.Warnings, output.Infos)
		}
		if outputErr == nil && output.Analysis != nil &&
			(output.Analysis.Level != model.AnalysisLevelFull || len(output.Analysis.Skipped) != 0) {
			_, outputErr = fmt.Fprintf(stdout, "analysis level: %s; skipped: %s\n", output.Analysis.Level, strings.Join(output.Analysis.Skipped, ", "))
		}
		if outputErr == nil && output.Analysis != nil && output.Analysis.IncompleteSources {
			_, outputErr = fmt.Fprintln(stdout, "analysis: incomplete sources; results are partial")
		}
		if outputErr == nil && output.Analysis != nil && output.Analysis.IncompleteAuxiliaryData {
			_, outputErr = fmt.Fprintln(stdout, "analysis: incomplete auxiliary data; results are partial")
		}
		if outputErr == nil && output.Analysis != nil && output.Analysis.Withheld != nil {
			counts := output.Analysis.Withheld
			var reasons []string
			for _, reason := range []struct {
				name  string
				count int
			}{
				{"ambiguous encodings (files)", counts.Encoding},
				{"runtime settings (lines)", counts.RuntimeSettings},
				{"preprocessing (lines)", counts.Preprocessing},
				{"unresolved dynamic calls", counts.DynamicCalls},
			} {
				if reason.count != 0 {
					reasons = append(reasons, fmt.Sprintf("%s=%d", reason.name, reason.count))
				}
			}
			_, outputErr = fmt.Fprintln(stdout, "analysis limited by", strings.Join(reasons, ", "))
		}
	}
	if outputErr != nil {
		_, _ = fmt.Fprintln(stderr, writeOutputError, outputErr)
		return 2
	}
	return 0
}

type jsonResult struct {
	analyzer.Result
	Diagnostics []jsonDiagnostic `json:"diagnostics"`
}

type jsonDiagnostic struct {
	analyzer.Diagnostic
	File         string `json:"file"`
	FileEncoding string `json:"fileEncoding,omitempty"`
}

func toJSONResult(result analyzer.Result) jsonResult {
	diagnostics := make([]jsonDiagnostic, len(result.Diagnostics))
	for index, diagnostic := range result.Diagnostics {
		file, encoding := pathencoding.Encode(diagnostic.File)
		diagnostics[index] = jsonDiagnostic{
			Diagnostic: diagnostic,
			File:       file, FileEncoding: encoding,
		}
	}
	return jsonResult{Result: result, Diagnostics: diagnostics}
}

func textField(value string) string {
	if strings.IndexFunc(value, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return strconv.Quote(value)
	}
	return value
}

func validLevel(level string) bool {
	return levelRank(level) != 0
}

func filterResult(r analyzer.Result, level string) analyzer.Result {
	minimum := levelRank(level)
	out := r
	out.Errors, out.Warnings, out.Infos = 0, 0, 0
	if minimum == levelRank("none") {
		out.Diagnostics = make([]analyzer.Diagnostic, 0)
		return out
	}
	out.Diagnostics = make([]analyzer.Diagnostic, 0, len(r.Diagnostics))
	for _, d := range r.Diagnostics {
		if severityRank(d.Severity) < minimum {
			continue
		}
		out.Diagnostics = append(out.Diagnostics, d)
		switch d.Severity {
		case analyzer.Error:
			out.Errors++
		case analyzer.Warn:
			out.Warnings++
		case analyzer.Info:
			out.Infos++
		}
	}
	return out
}

func levelRank(level string) int {
	switch level {
	case "info":
		return 1
	case "warn":
		return 2
	case "error":
		return 3
	case "none":
		return 4
	default:
		return 0
	}
}

func severityRank(severity analyzer.Severity) int {
	return levelRank(string(severity))
}

func fails(r analyzer.Result, level string) bool {
	switch level {
	case "none":
		return false
	case "info":
		return r.Errors+r.Warnings+r.Infos > 0
	case "warn":
		return r.Errors+r.Warnings > 0
	default:
		return r.Errors > 0
	}
}

func writeRuleOutput(stdout, stderr io.Writer, format string, list bool, code string) int {
	if list {
		return writeRuleList(stdout, stderr, format)
	}
	return writeRuleExplanation(stdout, stderr, format, code)
}

func writeRuleList(stdout, stderr io.Writer, format string) int {
	rules := analyzer.Rules()
	if format == "json" {
		if err := json.NewEncoder(stdout).Encode(rules); err != nil {
			_, _ = fmt.Fprintln(stderr, writeOutputError, err)
			return 2
		}
		return 0
	}
	for _, rule := range rules {
		if _, err := fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", rule.Code, rule.Severity, rule.Status, rule.Title); err != nil {
			_, _ = fmt.Fprintln(stderr, writeOutputError, err)
			return 2
		}
	}
	return 0
}

func writeRuleExplanation(stdout, stderr io.Writer, format, code string) int {
	rule, ok := analyzer.Rule(code)
	if !ok {
		_, _ = fmt.Fprintf(stderr, "eracheck: unknown diagnostic rule %q\n", code)
		return 2
	}
	if format == "json" {
		if err := json.NewEncoder(stdout).Encode(rule); err != nil {
			_, _ = fmt.Fprintln(stderr, writeOutputError, err)
			return 2
		}
		return 0
	}
	_, err := fmt.Fprintf(stdout, "%s [%s, %s]\n%s\nReference: %s\n", rule.Code, rule.Severity, rule.Status, rule.Description, rule.Reference)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, writeOutputError, err)
		return 2
	}
	return 0
}

func sarif(r analyzer.Result) map[string]any {
	rules := map[string]map[string]any{}
	results := make([]map[string]any, 0, len(r.Diagnostics))
	for _, d := range r.Diagnostics {
		if _, ok := rules[d.Code]; !ok {
			rule := map[string]any{"id": d.Code, "name": d.Code}
			if spec, ok := analyzer.Rule(d.Code); ok {
				rule["name"] = spec.Title
				rule["shortDescription"] = map[string]string{"text": spec.Title}
				rule["fullDescription"] = map[string]string{"text": spec.Description}
				rule["properties"] = map[string]string{
					"severity":  string(spec.Severity),
					"status":    string(spec.Status),
					"reference": spec.Reference,
				}
			}
			rules[d.Code] = rule
		}
		level := "note"
		if d.Severity == analyzer.Error {
			level = "error"
		}
		if d.Severity == analyzer.Warn {
			level = "warning"
		}
		results = append(results, map[string]any{
			"ruleId": d.Code, "level": level, "message": map[string]string{"text": d.Message},
			"locations": []map[string]any{{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": sarifArtifactURI(d.File)}, "region": map[string]int{"startLine": d.Line, "startColumn": d.Column}}}},
		})
		if d.Proof != nil {
			results[len(results)-1]["properties"] = map[string]any{"proof": d.Proof}
		}
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	ordered := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		ordered = append(ordered, rules[id])
	}
	run := map[string]any{
		"tool":    map[string]any{"driver": map[string]any{"name": "eracheck", "rules": ordered}},
		"results": results,
	}
	if r.Analysis != nil && (r.Analysis.Level != model.AnalysisLevelFull || len(r.Analysis.Skipped) != 0 || r.Analysis.IncompleteSources || r.Analysis.IncompleteAuxiliaryData || r.Analysis.AnalyzedFiles != nil || r.Analysis.Withheld != nil) {
		run["properties"] = map[string]any{"analysis": r.Analysis}
	}
	return map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []map[string]any{run}}
}

func sarifArtifactURI(name string) string {
	if name == "" {
		return ""
	}
	if os.PathSeparator == '/' {
		uri := url.URL{Path: name}
		if filepath.IsAbs(name) {
			uri.Scheme = "file"
		}
		return uri.String()
	}
	windowsPath := name
	extended := false
	if strings.HasPrefix(windowsPath, `\\?\`) || strings.HasPrefix(windowsPath, `\\.\`) ||
		strings.HasPrefix(windowsPath, "//?/") || strings.HasPrefix(windowsPath, "//./") {
		extended = true
		windowsPath = windowsPath[4:]
		if len(windowsPath) >= 4 && (strings.EqualFold(windowsPath[:4], `UNC\`) || strings.EqualFold(windowsPath[:4], "UNC/")) {
			return sarifWindowsUNCURI(windowsPath[4:])
		}
	}
	if !extended && strings.HasPrefix(windowsPath, `\\`) {
		return sarifWindowsUNCURI(strings.TrimPrefix(windowsPath, `\\`))
	}
	if !extended && strings.HasPrefix(windowsPath, "//") {
		return sarifWindowsUNCURI(strings.TrimPrefix(windowsPath, "//"))
	}
	windowsDrive := len(windowsPath) >= 3 && isASCIIAlpha(windowsPath[0]) && windowsPath[1] == ':' && (windowsPath[2] == '/' || windowsPath[2] == '\\')
	if windowsDrive {
		path := strings.ReplaceAll(windowsPath, `\`, "/")
		return (&url.URL{Scheme: "file", Path: "/" + path}).String()
	}
	path := filepath.ToSlash(name)
	if path == "" {
		return ""
	}
	if filepath.IsAbs(name) || strings.HasPrefix(path, "/") {
		return (&url.URL{Scheme: "file", Path: path}).String()
	}
	return (&url.URL{Path: path}).String()
}

func sarifWindowsUNCURI(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	path = strings.TrimLeft(path, "/")
	host, share, ok := strings.Cut(path, "/")
	if !ok || host == "" || share == "" {
		return (&url.URL{Scheme: "file", Path: "/" + path}).String()
	}
	return (&url.URL{Scheme: "file", Host: host, Path: "/" + share}).String()
}

func isASCIIAlpha(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

type values []string

func (v *values) String() string { return "" }
func (v *values) Set(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("value must not be empty")
	}
	*v = append(*v, s)
	return nil
}
func (v values) mapValues(fold bool) map[string]bool {
	if len(v) == 0 {
		return nil
	}
	out := map[string]bool{}
	for _, s := range v {
		s = strings.TrimSpace(s)
		if fold {
			s = strings.ToUpper(s)
		}
		out[s] = true
	}
	return out
}

type excludeValues []string

func (v *excludeValues) String() string { return "" }
func (v *excludeValues) Set(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return errors.New("exclude pattern must not be empty")
	}
	normalized := strings.ReplaceAll(s, `\`, "/")
	if strings.HasPrefix(normalized, "/") || len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' {
		return fmt.Errorf("exclude pattern must be relative: %q", s)
	}
	for _, part := range strings.Split(normalized, "/") {
		if part == ".." {
			return fmt.Errorf("exclude pattern must stay within the project: %q", s)
		}
	}
	if _, err := path.Match(normalized, ""); err != nil {
		return fmt.Errorf("invalid exclude pattern %q: %w", s, err)
	}
	*v = append(*v, s)
	return nil
}
