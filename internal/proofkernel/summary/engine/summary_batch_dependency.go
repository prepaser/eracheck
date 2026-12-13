package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
)

type summaryBatchDependencySnapshot struct {
	functions   map[string]summaryBatchDependency
	fingerprint [sha256.Size]byte
	projection  evidence.SummaryBatchProjection
}

type summaryBatchDependency struct {
	identity       string
	definitionHash [sha256.Size]byte
	debug          bool
	calls          []string
}

func (s *summaryBatchDependencySnapshot) valid() bool {
	return s != nil && len(s.functions) != 0 && s.fingerprint != [sha256.Size]byte{} && s.projection.Valid()
}

func summaryBatchDependencyFingerprint(functions map[string]summaryBatchDependency) [sha256.Size]byte {
	h := evidence.NewDigest()
	names := make([]string, 0, len(functions))
	for name := range functions {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dependency := functions[name]
		h.WriteString(name)
		h.WriteString(dependency.identity)
		_, _ = h.Write(dependency.definitionHash[:])
		h.WriteUint64(uint64(boolByte(dependency.debug)))
		for _, call := range dependency.calls {
			h.WriteString(call)
		}
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildSummaryBatchDependencySnapshot(functions map[string]SummaryFunction, programs map[string]summaryProgram, functionNames func(string) string) *summaryBatchDependencySnapshot {
	if len(functions) == 0 {
		return nil
	}
	entries := make(map[string]summaryBatchDependency, len(functions))
	for name, function := range functions {
		calls := map[string]bool{}
		for _, values := range programs[name].calls {
			for _, call := range values {
				target := functionNames(call.Target)
				if _, local := functions[target]; target != "" && local {
					calls[target] = true
				}
			}
		}
		for _, helper := range function.PureHelpers {
			target := functionNames(helper.Name())
			if _, local := functions[target]; target != "" && local {
				calls[target] = true
			}
		}
		targets := make([]string, 0, len(calls))
		for target := range calls {
			targets = append(targets, target)
		}
		sort.Strings(targets)
		entries[name] = summaryBatchDependency{
			identity: function.DefinitionIdentity, definitionHash: summaryDefinitionSourceDigest(function),
			debug: function.Debug, calls: targets,
		}
	}
	fingerprint := summaryBatchDependencyFingerprint(entries)
	dependencies := make([]evidence.SummaryBatchDependency, 0, len(entries))
	for name, entry := range entries {
		dependencies = append(dependencies, evidence.SummaryBatchDependency{
			Name: name, Identity: entry.identity, DefinitionSHA256: hex.EncodeToString(entry.definitionHash[:]),
			Debug: entry.debug, Calls: entry.calls,
		})
	}
	projection, _ := evidence.IssueSummaryBatchProjection(dependencies, hex.EncodeToString(fingerprint[:]))
	return &summaryBatchDependencySnapshot{functions: entries, fingerprint: fingerprint, projection: projection}
}
