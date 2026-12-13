package model

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditIdentityIsStableAndProjectRelative(t *testing.T) {
	root := t.TempDir()
	fields := AuditIdentityFields{File: filepath.Join(root, "src", "main.erb"), Line: 4, Column: 2, Kind: "condition", Code: "ERA200", Expression: "X\n1"}
	identity, err := AuditIdentity(root, fields)
	if err != nil || identity != "v1:9328b1d78f5f06971768a9b567133bd0a3170847dfca4419b309e282ff7c8177" || !VerifyAuditIdentity(root, identity, fields) {
		t.Fatalf("identity=%q err=%v", identity, err)
	}
	if VerifyAuditIdentity(root, identity, fieldsWith(fields, func(f *AuditIdentityFields) { f.Line++ })) {
		t.Fatal("changed location accepted")
	}
}

func TestAuditIdentityRejectsEscapingPath(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"../main.erb", filepath.Join(root, "..", "main.erb")} {
		if _, err := AuditIdentity(root, AuditIdentityFields{File: path, Line: 1, Column: 1}); err == nil {
			t.Fatalf("escaping path accepted: %q", path)
		}
	}
}

func TestAuditIdentityAcceptsAbsoluteAndRootPrefixedPathsEqually(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(filepath.Dir(root)); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	rootPrefixed := filepath.Join(filepath.Base(root), "nested", "main.erb")
	fields := AuditIdentityFields{File: filepath.Join(root, "nested", "main.erb"), Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	want, err := AuditIdentity(root, fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{rootPrefixed, "nested/main.erb", fields.File} {
		got, err := AuditIdentity(root, AuditIdentityFields{File: candidate, Line: 1, Column: 1, Kind: fields.Kind, Code: fields.Code, Expression: fields.Expression})
		if err != nil || got != want {
			t.Fatalf("candidate %q identity=%q err=%v want=%q", candidate, got, err, want)
		}
	}
}

func TestAuditIdentitySingleFileUsesPhysicalDirectoryScope(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fields := AuditIdentityFields{File: path, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	fileIdentity, err := AuditIdentity(path, fields)
	if err != nil {
		t.Fatal(err)
	}
	directoryIdentity, err := AuditIdentity(root, fields)
	if err != nil {
		t.Fatal(err)
	}
	if fileIdentity != directoryIdentity {
		t.Fatalf("single-file identity=%q, directory identity=%q", fileIdentity, directoryIdentity)
	}
}

func TestAuditIdentitySymlinkRootUsesPhysicalDirectoryScope(t *testing.T) {
	parent := t.TempDir()
	physical := filepath.Join(parent, "physical")
	if err := os.Mkdir(physical, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physical, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(physical, link); err != nil {
		t.Fatal(err)
	}
	fields := AuditIdentityFields{File: path, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	want, err := AuditIdentity(physical, fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{link, link + string(filepath.Separator)} {
		got, err := AuditIdentity(root, fields)
		if err != nil || got != want {
			t.Fatalf("root %q identity=%q err=%v want=%q", root, got, err, want)
		}
	}
}

func TestAuditScopeKeepsPhysicalRootAfterAliasChanges(t *testing.T) {
	parent := t.TempDir()
	physical := filepath.Join(parent, "physical")
	if err := os.Mkdir(physical, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physical, "main.erb")
	if err := os.WriteFile(path, []byte("@MAIN\nRETURN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(physical, alias); err != nil {
		t.Fatal(err)
	}
	scope, err := NewAuditScope(alias)
	if err != nil {
		t.Fatal(err)
	}
	if scope.Root() != physical {
		t.Fatalf("scope root=%q want=%q", scope.Root(), physical)
	}
	fields := AuditIdentityFields{File: path, Line: 1, Column: 1, Kind: "condition", Code: "ERA200", Expression: "X"}
	want, err := AuditIdentity(physical, fields)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := scope.AuditIdentity(fields); err != nil || got != want {
		t.Fatalf("scoped identity=%q err=%v want=%q", got, err, want)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if got, err := scope.CanonicalAuditPath(path); err != nil || got != "main.erb" {
			t.Fatalf("iteration %d path=%q err=%v", i, got, err)
		}
		if got, err := scope.AuditIdentity(fields); err != nil || got != want {
			t.Fatalf("iteration %d identity=%q err=%v want=%q", i, got, err, want)
		}
	}
}

func fieldsWith(fields AuditIdentityFields, mutate func(*AuditIdentityFields)) AuditIdentityFields {
	mutate(&fields)
	return fields
}
