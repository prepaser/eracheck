//go:build aix || android || darwin || dragonfly || freebsd || hurd || illumos || ios || linux || netbsd || openbsd || solaris

package frontend

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoadReportsExplicitSpecialSourceWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "blocked.erb")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	resultCh := make(chan struct{})
	var result Result
	var loadErr error
	go func() {
		result, loadErr = Load(Request{Root: path})
		close(resultCh)
	}()
	select {
	case <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("loading a FIFO source blocked")
	}
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA000" || !strings.Contains(result.Candidates[0].Message, "regular file") {
		t.Fatalf("special source result = %#v", result.Candidates)
	}
}

func TestLoadReportsDiscoveredSpecialSourceWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "blocked.erb")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	resultCh := make(chan struct{})
	var result Result
	var loadErr error
	go func() {
		result, loadErr = Load(Request{Root: root})
		close(resultCh)
	}()
	select {
	case <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("loading a discovered FIFO source blocked")
	}
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Code != "ERA000" || !strings.Contains(result.Candidates[0].Message, "regular file") {
		t.Fatalf("discovered special source result = %#v", result.Candidates)
	}
}

func TestResolveConfigReportsSpecialFileWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".eracheckrc")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	resultCh := make(chan struct{})
	var resolveErr error
	go func() {
		_, resolveErr = ResolveConfig(root, model.Config{})
		close(resultCh)
	}()
	select {
	case <-resultCh:
	case <-time.After(time.Second):
		t.Fatal("reading a FIFO .eracheckrc blocked")
	}
	if resolveErr == nil || !strings.Contains(resolveErr.Error(), "regular file") {
		t.Fatalf("special config error = %v", resolveErr)
	}
}
