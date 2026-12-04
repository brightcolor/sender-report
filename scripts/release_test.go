// Tests der Versionsvergabe (next-version und release-version).
package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// bashPath liefert die Bash, mit der auch die CI die Skripte ausführt. Unter
// Windows ist das die Bash aus Git for Windows; "bash" im PATH zeigt dort oft auf
// den WSL-Starter.
func bashPath(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		git, err := exec.LookPath("git")
		if err != nil {
			t.Skip("git fehlt, die Versionsskripte lassen sich hier nicht prüfen")
		}
		// git.exe liegt je nach PATH in cmd/, bin/ oder mingw64/bin/.
		for dir := filepath.Dir(git); dir != filepath.Dir(dir); dir = filepath.Dir(dir) {
			candidate := filepath.Join(dir, "bin", "bash.exe")
			if _, err := os.Stat(candidate); err == nil && !strings.Contains(strings.ToLower(candidate), "system32") {
				return candidate
			}
		}
		t.Skip("die Bash aus Git for Windows fehlt, die Versionsskripte lassen sich hier nicht prüfen")
	}
	p, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash fehlt, die Versionsskripte lassen sich hier nicht prüfen")
	}
	return p
}

func TestNextVersion(t *testing.T) {
	bash := bashPath(t)
	cases := []struct {
		version, labels, want string
	}{
		{"1.45.3", "", "1.45.4"},
		{"1.45.3", "patch", "1.45.4"},
		{"1.45.3", "minor", "1.46.0"},
		{"1.45.3", "major", "2.0.0"},
		{"1.45.3", "patch,minor", "1.46.0"},
		{"1.45.3", "minor,major,patch", "2.0.0"},
		{"1.45.3", "Minor, dependencies", "1.46.0"},
		{"1.45.3", "dependencies,go", "1.45.4"},
		{"1.9.9", "", "1.9.10"},
	}
	for _, tc := range cases {
		out, err := exec.Command(bash, "next-version", tc.version, tc.labels).CombinedOutput()
		if err != nil {
			t.Fatalf("next-version %q %q: %v: %s", tc.version, tc.labels, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != tc.want {
			t.Errorf("next-version %q %q = %q, want %q", tc.version, tc.labels, got, tc.want)
		}
	}
}

func TestNextVersionRejectsMalformedVersion(t *testing.T) {
	bash := bashPath(t)
	out, err := exec.Command(bash, "next-version", "v1.2", "").CombinedOutput()
	if err == nil {
		t.Fatalf("expected an error, got %s", out)
	}
	if !strings.Contains(string(out), "MAJOR.MINOR.PATCH") {
		t.Fatalf("message does not name the expected form: %s", out)
	}
}

// git runs a git command in dir and returns its output.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return string(out)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestReleaseVersion spielt den Merge gegen ein lokales Repository durch: Nummer
// in der Versionsdatei, ersetzter Platzhalter, Tag auf dem Server und ein
// zweiter Lauf, der nichts verdoppelt.
func TestReleaseVersion(t *testing.T) {
	bash := bashPath(t)
	script, err := filepath.Abs("release-version")
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	git(t, root, "init", "--quiet", "--bare", "--initial-branch=main", remote)
	git(t, root, "clone", "--quiet", remote, work)
	git(t, work, "config", "user.name", "test")
	git(t, work, "config", "user.email", "test@example.invalid")
	git(t, work, "config", "core.autocrlf", "false")
	git(t, work, "config", "commit.gpgsign", "false")
	git(t, work, "config", "tag.gpgsign", "false")
	git(t, work, "checkout", "--quiet", "-B", "main")

	write(t, filepath.Join(work, "internal", "version", "version.go"), "package version\n\nvar Version = \"v1.45.3\"\n")
	write(t, filepath.Join(work, "CHANGELOG.md"), "## [@@VERSION@@]\n\nDer Platzhalter @@VERSION@@ bleibt in dieser Zeile.\n")
	write(t, filepath.Join(work, "README.md"), "Since @@VERSION@@.\nThe placeholder @@VERSION@@ stays on this line.\n")
	git(t, work, "add", "-A")
	git(t, work, "commit", "--quiet", "-m", "start")
	git(t, work, "tag", "-a", "v1.45.3", "-m", "v1.45.3")
	git(t, work, "push", "--quiet", "origin", "main", "refs/tags/v1.45.3")

	output := filepath.Join(root, "github_output")
	run := func() string {
		cmd := exec.Command(bash, filepath.ToSlash(script))
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"NUMBER=12", "LABELS=minor", "TITLE=Testlauf",
			"RELEASE_PUSH_WAIT_SECONDS=0",
			"GITHUB_OUTPUT="+filepath.ToSlash(output),
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("release-version: %v: %s", err, out)
		}
		return string(out)
	}
	run()

	if got := git(t, remote, "show", "v1.46.0:internal/version/version.go"); !strings.Contains(got, "var Version = \"v1.46.0\"") {
		t.Errorf("version file = %q", got)
	}
	changelog := git(t, remote, "show", "main:CHANGELOG.md")
	if !strings.Contains(changelog, "## [1.46.0]") || !strings.Contains(changelog, "Platzhalter @@VERSION@@ bleibt") {
		t.Errorf("changelog = %q", changelog)
	}
	readme := git(t, remote, "show", "main:README.md")
	if !strings.Contains(readme, "Since 1.46.0.") || !strings.Contains(readme, "placeholder @@VERSION@@ stays") {
		t.Errorf("readme = %q", readme)
	}
	if got := git(t, remote, "log", "-1", "--format=%B", "main"); !strings.Contains(got, "[skip ci]") {
		t.Errorf("version commit lacks [skip ci]: %q", got)
	}

	run()
	if got := git(t, remote, "tag", "--list"); strings.Contains(got, "v1.47.0") {
		t.Errorf("a second run must not create another version: %q", got)
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "new=1.46.0\ndispatch=true") {
		t.Errorf("workflow output = %q", data)
	}
}
