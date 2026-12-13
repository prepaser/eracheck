package analyzer

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	proofexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestExpressionCertificatesDoNotAcceptVerifierCallbacks(t *testing.T) {
	certificate := reflect.TypeOf(proofexpr.ExprCertificate{})
	for index := range certificate.NumField() {
		field := certificate.Field(index)
		if field.Type.Kind() == reflect.Func {
			t.Errorf("%s.%s accepts a caller-provided verifier", certificate.Name(), field.Name)
		}
	}
}

func TestProofKernelIndependentOfAnalysis(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "proofkernel")
	const prefix = "github.com/prepaser/eracheck/internal/"
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".go" {
			return err
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range parsed.Imports {
			imported, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(imported, prefix) || imported == prefix+"runtimelex" || imported == prefix+"proofkernel" || strings.HasPrefix(imported, prefix+"proofkernel/") {
				continue
			}
			t.Errorf("%s imports analysis-owned package %s", path, imported)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
