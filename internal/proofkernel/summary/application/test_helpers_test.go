package application

import (
	"testing"

	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type factMap map[string]expr.Fact

func (facts factMap) Lookup(name string) (expr.Fact, bool) {
	fact, ok := facts[name]
	return fact, ok
}

type evaluationTestSources map[uint32]string

func (sources evaluationTestSources) LookupEvaluationSource(id uint32) (string, bool) {
	source, ok := sources[id]
	return source, ok
}

func bindTestEvaluation(t *testing.T, certificate *expr.ExprCertificate, source string) {
	t.Helper()
	certificate.EvaluationSources = evaluationTestSources{1: source}
	if _, ok := expr.BindStatementEvaluation(*certificate, 1); !ok {
		t.Fatalf("could not bind evaluation context: %q", source)
	}
}
