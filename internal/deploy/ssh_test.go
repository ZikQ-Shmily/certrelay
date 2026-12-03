package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const testCertificateID = "11111111111111111111111111111111"
const otherCertificateID = "22222222222222222222222222222222"

func requireDeploymentTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"sh", "tar", "mktemp", "sha256sum", "flock", "cp", "mv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("deployment tool unavailable: %s", tool)
		}
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	writeTestFile(t, source, "", 0600)
	if out, err := exec.Command("mv", "-Tf", "--", source, filepath.Join(dir, "target")).CombinedOutput(); err != nil {
		t.Skipf("mv does not support the deployment options: %v: %s", err, out)
	}
}

func writeTestFile(t *testing.T, filename, contents string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(filename, []byte(contents), mode); err != nil {
		t.Fatal(err)
	}
}

func runInstallScript(t *testing.T, directory, mode, id, version string, wantExit int) {
	t.Helper()
	chain := []byte(version + " chain\n")
	key := []byte(version + " key\n")
	var input bytes.Buffer
	archive := tar.NewWriter(&input)
	for name, data := range map[string][]byte{"fullchain.pem": chain, "privkey.pem": key, "SHA256SUMS": sums(chain, key)} {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", installScript, "certrelay", directory, mode, id)
	cmd.Stdin = &input
	out, err := cmd.CombinedOutput()
	exit := 0
	if err != nil {
		var status *exec.ExitError
		if !errors.As(err, &status) {
			t.Fatalf("start deployment: %v", err)
		}
		exit = status.ExitCode()
	}
	if exit != wantExit {
		t.Fatalf("deployment exit = %d, want %d: %s", exit, wantExit, out)
	}
}

func assertTestFile(t *testing.T, filename, want string, perm os.FileMode) {
	t.Helper()
	info, err := os.Lstat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != perm {
		t.Fatalf("%s has mode %v, want regular file with %04o", filename, info.Mode(), perm)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Fatalf("%s = %q, want %q", filename, data, want)
	}
}

func assertDeployment(t *testing.T, dir, version string) {
	t.Helper()
	chain := version + " chain\n"
	key := version + " key\n"
	assertTestFile(t, filepath.Join(dir, "fullchain.pem"), chain, 0644)
	assertTestFile(t, filepath.Join(dir, "privkey.pem"), key, 0600)
	assertTestFile(t, filepath.Join(dir, "SHA256SUMS"), string(sums([]byte(chain), []byte(key))), 0600)
	assertTestFile(t, filepath.Join(dir, ".certrelay-owner"), testCertificateID+"\n", 0600)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatalf("deployment left an unexpected directory %s", entry.Name())
		}
	}
}

func TestInstallScriptDeploysAndProtectsDirectFiles(t *testing.T) {
	requireDeploymentTools(t)
	dir := t.TempDir()
	runInstallScript(t, dir, "files", testCertificateID, "first", 0)
	assertDeployment(t, dir, "first")
	runInstallScript(t, dir, "files", testCertificateID, "replacement", 0)
	assertDeployment(t, dir, "replacement")
	runInstallScript(t, dir, "files", otherCertificateID, "unrelated", 17)
	assertDeployment(t, dir, "replacement")
	manualDir := t.TempDir()
	manualKey := filepath.Join(manualDir, "privkey.pem")
	writeTestFile(t, manualKey, "unmanaged key\n", 0600)
	runInstallScript(t, manualDir, "files", testCertificateID, "unrelated", 17)
	assertTestFile(t, manualKey, "unmanaged key\n", 0600)
}

func TestInstallScriptRestoresFilesWhenNginxReloadFails(t *testing.T) {
	requireDeploymentTools(t)
	dir := t.TempDir()
	runInstallScript(t, dir, "files", testCertificateID, "first", 0)
	tools := t.TempDir()
	log := filepath.Join(tools, "nginx.log")
	writeTestFile(t, filepath.Join(tools, "sudo"), `#!/bin/sh
if [ "$2" = -l ]; then exit 0; fi
chain=$(cat fullchain.pem) || exit 1
printf '%s %s\n' "$3" "$chain" >> "$CERTRELAY_TEST_NGINX_LOG"
if [ "$3" = reload ] && [ "$chain" = 'replacement chain' ]; then exit 1; fi
`, 0700)
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CERTRELAY_TEST_NGINX_LOG", log)
	runInstallScript(t, dir, "nginx", testCertificateID, "replacement", 14)
	assertDeployment(t, dir, "first")
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	want := "check replacement chain\nreload replacement chain\ncheck first chain\nreload first chain\n"
	if string(data) != want {
		t.Fatalf("nginx calls = %q, want %q", data, want)
	}
}

func TestInstallScriptRecoversInterruptedReplacement(t *testing.T) {
	requireDeploymentTools(t)
	dir := t.TempDir()
	runInstallScript(t, dir, "files", testCertificateID, "first", 0)
	backup := filepath.Join(dir, ".certrelay-pending", "old")
	if err := os.MkdirAll(backup, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem", "SHA256SUMS", ".certrelay-owner"} {
		original := filepath.Join(dir, name)
		if err := os.Rename(original, filepath.Join(backup, name)); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(dir, "fullchain.pem"), "interrupted chain\n", 0644)
	runInstallScript(t, dir, "files", otherCertificateID, "unrelated", 17)
	assertDeployment(t, dir, "first")
}
