package flow

import (
	"path/filepath"
	"testing"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
)

func TestProjectMetricsObserveSummaryAndFormDiscovery(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "main.ERB"), []byte("@MAIN\nCALLFORM TARGET\n@TARGET\nRETURN\n"), 0o644)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	metrics := map[string]uint64{}
	for _, metric := range AnalysisMetrics(flowreport.PublishResult(Result{}, &project.metrics)) {
		metrics[metric.Name] = metric.Value
	}
	for _, name := range []string{"form-rounds/op", "form-discovery-files/op", "form-discovery-functions/op", "form-discovery-nodes/op"} {
		if metrics[name] == 0 {
			t.Fatalf("FORM work was not measured: %s, %+v", name, metrics)
		}
	}
	for _, name := range []string{"summary-components/op", "summary-functions/op", "summary-source-nodes/op"} {
		if metrics[name] == 0 {
			t.Fatalf("summary work was not measured: %s, %+v", name, metrics)
		}
	}
}

func TestDefaultAnalysisDoesNotEnableERA200Audit(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\nRETURN\nPRINTL dead\n"), 0o600)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if project.result.Audit != nil {
		t.Fatal("default analysis enabled ERA200 auditing")
	}
}
