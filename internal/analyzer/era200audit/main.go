package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/analyzer"
	"github.com/prepaser/eracheck/internal/auditevidence"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/stagemetrics"
)

func main() {
	unregister := stagemetrics.InstallAuditSignalHandler()
	status := run(os.Args[1:], os.Stdout, os.Stderr)
	unregister()
	os.Exit(status)
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("era200audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	evidence := flags.String("evidence", "", "write ERA200 audit records as JSONL")
	selectorEvidence := flags.String("selector-evidence", "", "write character selector audit records as JSONL")
	suppressionEvidence := flags.String("suppression-evidence", "", "write skipped sharp-directive evidence as JSONL")
	lineageEvidence := flags.String("lineage-suppression-evidence", "", "write suppressed proof-lineage evidence as JSONL")
	proofOutcomeEvidence := flags.String("proof-outcome-evidence", "", "write terminal proof outcome evidence as JSONL")
	proofOutcomeSummary := flags.String("proof-outcome-summary", "", "write proof outcome metric reconciliation as JSONL")
	verifySource := flags.Bool("verify-source", false, "independently verify proof identities and decoded source digests")
	engine := flags.String("engine", "", "override the configured runtime engine")
	world := flags.String("world", "", "override the configured world mode")
	encoding := flags.String("encoding", "", "override the configured source encoding")
	verifyOutcomes := flags.String("verify-outcomes", "", "verify source identities and reanalyze existing proof outcomes against TARGET")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *verifyOutcomes != "" {
		if *engine != "" || *world != "" || *encoding != "" {
			fmt.Fprintln(stderr, "verification uses the options recorded in each outcome")
			return 2
		}
		if flags.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: era200audit -verify-outcomes OUTCOMES.jsonl TARGET")
			return 2
		}
		target, err := validatedTargetPath(flags.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		if err := verifyOutcomeFile(*verifyOutcomes, target); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		return 0
	}
	if *evidence == "" || flags.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: era200audit -evidence PATH [-selector-evidence PATH] [-suppression-evidence PATH] TARGET")
		return 2
	}
	target, outputs, err := validateAuditPaths(flags.Arg(0), *evidence, *selectorEvidence, *suppressionEvidence, *lineageEvidence, *proofOutcomeEvidence, *proofOutcomeSummary)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	selection := analyzer.AuditSelection{
		ERA200:              true,
		Selectors:           *selectorEvidence != "",
		Suppressions:        *suppressionEvidence != "",
		LineageSuppressions: *lineageEvidence != "",
		ProofOutcomes:       *proofOutcomeEvidence != "" || *verifySource,
		ProofOutcomeSummary: *proofOutcomeSummary != "",
	}
	result, audits, err := analyzer.AnalyzeWithOptionsSelectedAudits(target, analyzer.Options{Proofs: true, AnalysisLevel: "full", Engine: *engine, World: *world, Encoding: *encoding}, selection)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := validateAuditInputs(outputs, audits.Inputs); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *verifySource {
		records := make([]auditevidence.OutcomeRecord, 0, len(audits.ProofOutcomes))
		for _, outcome := range audits.ProofOutcomes {
			records = append(records, auditevidence.OutcomeRecord{
				Engine: outcome.Engine, Replay: outcome.Replay,
				Identity: outcome.Identity, File: outcome.File, Line: outcome.Line, Column: outcome.Column,
				Kind: outcome.Kind, Code: outcome.Code, Expression: outcome.Expression, SourceSHA: outcome.SourceSHA256,
			})
		}
		if err := auditevidence.VerifyOutcomes(target, records); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if err := writeJSONLines(outputs[0], audits.ERA200); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if outputs[1] != "" {
		if err := writeJSONLines(outputs[1], audits.Selectors); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if outputs[2] != "" {
		if err := writeJSONLines(outputs[2], audits.Suppressions); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if outputs[3] != "" {
		if err := writeJSONLines(outputs[3], audits.LineageSuppressions); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if outputs[4] != "" {
		if err := writeJSONLines(outputs[4], audits.ProofOutcomes); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if outputs[5] != "" {
		if err := writeJSONLines(outputs[5], audits.ProofOutcomeSummary); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	if err := json.NewEncoder(stdout).Encode(jsonAuditResult(result)); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return 0
}

func validateAuditInputs(outputs, inputs []string) error {
	resolvedOutputs := make([]resolvedAuditPath, 0, len(outputs))
	for _, output := range outputs {
		if output == "" {
			continue
		}
		resolved, err := resolveAuditPath(output, false)
		if err != nil {
			return err
		}
		resolvedOutputs = append(resolvedOutputs, resolved)
	}
	for _, input := range inputs {
		resolved, err := resolveAuditPath(input, false)
		if err != nil {
			return err
		}
		for _, output := range resolvedOutputs {
			if sameAuditPath(resolved, output) || !strings.HasPrefix(filepath.Base(resolved.canonical), ".") &&
				filepath.Dir(resolved.canonical) == filepath.Dir(output.canonical) && strings.EqualFold(filepath.Base(resolved.canonical), filepath.Base(output.canonical)) {
				return fmt.Errorf("output path %q aliases analysis input %q", output.abs, input)
			}
		}
	}
	return nil
}

func verifyOutcomeFile(path, root string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	verifier, err := auditevidence.NewOutcomeVerifier(root)
	if err != nil {
		return err
	}
	defer verifier.Close()
	var outcomes []auditevidence.OutcomeRecord
	for {
		var input auditevidence.OutcomeRecord
		err := decoder.Decode(&input)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("decode outcome evidence: %w", err)
		}
		if err := verifier.Verify(input); err != nil {
			return err
		}
		if input.Status == "" || input.Stage == "" {
			return fmt.Errorf("proof outcome status and stage are required for replay")
		}
		outcomes = append(outcomes, input)
	}
	return verifyCurrentOutcomes(root, outcomes)
}

type outcomeKey struct {
	identity, kind, code, status, stage, reason string
	submitted                                   bool
	dependencies                                string
	failureNode                                 int
	failureExpected, failureActual              pkvalue.Value
	hasExpected, hasActual                      bool
}

func makeOutcomeKey(outcome auditevidence.OutcomeRecord) outcomeKey {
	var keys string
	if len(outcome.Dependencies) != 0 {
		encoded, _ := json.Marshal(outcome.Dependencies)
		keys = string(encoded)
	}
	key := outcomeKey{identity: outcome.Identity, kind: outcome.Kind, code: outcome.Code, status: outcome.Status, stage: outcome.Stage,
		reason: outcome.Reason, submitted: outcome.Submitted, dependencies: keys, failureNode: outcome.FailureNode}
	if outcome.FailureExpected != nil {
		key.failureExpected, key.hasExpected = *outcome.FailureExpected, true
	}
	if outcome.FailureActual != nil {
		key.failureActual, key.hasActual = *outcome.FailureActual, true
	}
	return key
}

func verifyCurrentOutcomes(root string, outcomes []auditevidence.OutcomeRecord) error {
	if len(outcomes) == 0 {
		return nil
	}
	config, err := frontend.ResolveConfig(root, analyzer.Options{})
	if err != nil {
		return err
	}
	type replayKey struct{ engine, context string }
	type replayGroup struct {
		context *model.AuditReplayContext
		wanted  map[outcomeKey]int
	}
	expected := make(map[replayKey]replayGroup)
	for _, outcome := range outcomes {
		engine := outcome.Engine
		if engine == "" {
			engine = config.Engine
		}
		encoded, _ := json.Marshal(outcome.Replay)
		groupKey := replayKey{engine, string(encoded)}
		group, exists := expected[groupKey]
		if !exists {
			group = replayGroup{outcome.Replay, make(map[outcomeKey]int)}
			expected[groupKey] = group
		}
		group.wanted[makeOutcomeKey(outcome)]++
	}
	for groupKey, group := range expected {
		verified, err := analyzer.ReplayProofOutcomes(root, groupKey.engine, group.context)
		if err != nil {
			return fmt.Errorf("reanalyze %s proof outcomes: %w", groupKey.engine, err)
		}
		for _, outcome := range verified {
			key := makeOutcomeKey(auditevidence.OutcomeRecord{
				Identity: outcome.Identity, Kind: outcome.Kind, Code: outcome.Code, Status: outcome.Status,
				Stage: outcome.Stage, Reason: outcome.Reason, Submitted: outcome.Submitted, Dependencies: outcome.Dependencies,
				FailureNode: outcome.FailureNode, FailureExpected: outcome.FailureExpected, FailureActual: outcome.FailureActual,
			})
			if group.wanted[key] > 0 {
				group.wanted[key]--
			}
		}
		for key, count := range group.wanted {
			if count != 0 {
				return fmt.Errorf("proof outcome no longer holds for %s (%s, %s)", key.identity, groupKey.engine, key.kind)
			}
		}
	}
	return nil
}

type resolvedAuditPath struct {
	abs       string
	canonical string
	info      os.FileInfo
}

// All outputs are checked before analysis. Each output is then replaced independently and atomically.
func validateAuditPaths(target string, outputs ...string) (string, []string, error) {
	resolvedTarget, err := resolveAuditPath(target, true)
	if err != nil {
		return "", nil, err
	}
	config, err := resolveAuditPath(frontend.ProjectConfigPath(resolvedTarget.abs), false)
	if err != nil {
		return "", nil, err
	}
	resolvedOutputs := make([]string, len(outputs))
	seen := make([]resolvedAuditPath, 0, len(outputs))
	for i, output := range outputs {
		if output == "" {
			continue
		}
		resolved, err := resolveAuditPath(output, false)
		if err != nil {
			return "", nil, err
		}
		if resolved.info != nil && resolved.info.IsDir() {
			return "", nil, fmt.Errorf("output path %q is a directory", output)
		}
		if sameAuditPath(resolvedTarget, resolved) {
			return "", nil, fmt.Errorf("output path %q aliases target %q", output, target)
		}
		for _, previous := range seen {
			if sameAuditPath(previous, resolved) {
				return "", nil, fmt.Errorf("output paths %q and %q alias", output, previous.abs)
			}
		}
		if resolvedTarget.info.IsDir() &&
			(pathWithin(resolvedTarget.abs, resolved.abs) || pathWithin(resolvedTarget.canonical, resolved.canonical)) {
			return "", nil, fmt.Errorf("output path %q is inside target %q", output, target)
		}
		if sameAuditPath(config, resolved) {
			return "", nil, fmt.Errorf("output path %q aliases project config %q", output, config.abs)
		}
		resolvedOutputs[i] = resolved.canonical
		seen = append(seen, resolved)
	}
	return resolvedTarget.abs, resolvedOutputs, nil
}

func validatedTargetPath(target string) (string, error) {
	resolved, err := resolveAuditPath(target, true)
	if err != nil {
		return "", err
	}
	return resolved.abs, nil
}

func resolveAuditPath(path string, requireExisting bool) (resolvedAuditPath, error) {
	if path == "" {
		return resolvedAuditPath{}, fmt.Errorf("path must not be empty")
	}
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return resolvedAuditPath{}, fmt.Errorf("resolve path %q: %w", path, err)
	}
	if canonical, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		canonical, err = filepath.Abs(filepath.Clean(canonical))
		if err != nil {
			return resolvedAuditPath{}, fmt.Errorf("resolve path %q: %w", path, err)
		}
		info, statErr := os.Stat(canonical)
		if statErr != nil {
			return resolvedAuditPath{}, fmt.Errorf("stat path %q: %w", path, statErr)
		}
		return resolvedAuditPath{abs: abs, canonical: canonical, info: info}, nil
	} else if requireExisting {
		return resolvedAuditPath{}, fmt.Errorf("resolve target %q: %w", path, evalErr)
	}

	canonical := unresolvedPathCanonical(abs)
	info, err := os.Stat(canonical)
	if err != nil && !os.IsNotExist(err) {
		return resolvedAuditPath{}, fmt.Errorf("stat path %q: %w", path, err)
	}
	return resolvedAuditPath{abs: abs, canonical: canonical, info: info}, nil
}

func unresolvedPathCanonical(abs string) string {
	parts := []string{filepath.Base(abs)}
	current := filepath.Dir(abs)
	for {
		if resolved, err := filepath.EvalSymlinks(current); err == nil {
			canonical := filepath.Clean(resolved)
			for i := len(parts) - 1; i >= 0; i-- {
				canonical = filepath.Join(canonical, parts[i])
			}
			return canonical
		}
		parent := filepath.Dir(current)
		if parent == current {
			return abs
		}
		parts = append(parts, filepath.Base(current))
		current = parent
	}
}

func sameAuditPath(left, right resolvedAuditPath) bool {
	if left.canonical == right.canonical {
		return true
	}
	return left.info != nil && right.info != nil && os.SameFile(left.info, right.info)
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func writeJSONLines[T any](path string, records []T) error {
	var mode os.FileMode
	preserveMode := false
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return fmt.Errorf("output path %q is a directory", path)
		}
		mode = info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		preserveMode = true
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = file.Close()
			_ = os.Remove(tempPath)
		}
	}()
	encoder := json.NewEncoder(file)
	for _, record := range records {
		if err := encoder.Encode(jsonAuditRecord(record)); err != nil {
			return err
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if preserveMode {
		if err := file.Chmod(mode); err != nil {
			return err
		}
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	renamed = true
	return nil
}
