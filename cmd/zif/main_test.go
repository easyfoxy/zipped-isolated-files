package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReorderArgs(t *testing.T) {
	cases := []struct {
		in, want []string
	}{
		{[]string{"a.txt", "-o", "out", "-c"}, []string{"-o", "out", "-c", "a.txt"}},
		{[]string{"-d", "v.zif", "--key", "k", "--output", "out"}, []string{"-d", "--key", "k", "--output", "out", "v.zif"}},
		{[]string{"-c", "-o=out", "a.txt"}, []string{"-c", "-o=out", "a.txt"}},
		{[]string{"-c", "-o", "out", "--", "-name"}, []string{"-c", "-o", "out", "--", "-name"}},
	}
	for _, c := range cases {
		if got := reorderArgs(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("reorderArgs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestMain lets the tests below run this test binary as the zif program.
func TestMain(m *testing.M) {
	if os.Getenv("ZIF_RUN_MAIN") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func zif(stdin string, args ...string) (string, error) {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "ZIF_RUN_MAIN=1")
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestBadCommandLines(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"x", "-o", "out"}, "choose exactly one action"},
		{[]string{"-c", "-d", "x", "-o", "out"}, "choose exactly one action"},
		{[]string{"-c", "-o", "out"}, "exactly one file or folder"},
		{[]string{"-c", "x", "y", "-o", "out"}, "exactly one file or folder"},
		{[]string{"-c", "x"}, "missing required option -o"},
	}
	for _, c := range cases {
		out, err := zif("", c.args...)
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(out, c.want) {
			t.Errorf("zif %q: err = %v, want exit 1 with %q, got:\n%s", c.args, err, c.want, out)
		}
	}
}

func TestCompressThenDecompress(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "a.txt")
	if err := os.WriteFile(src, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	vaults, keys, restored := filepath.Join(base, "v"), filepath.Join(base, "k"), filepath.Join(base, "r")

	if out, err := zif("pass1234\npass1234\n", src, "-o", vaults, "-k", keys, "-c"); err != nil {
		t.Fatalf("compress: %v\n%s", err, out)
	}
	found, _ := filepath.Glob(filepath.Join(vaults, "*.zif"))
	if len(found) != 1 {
		t.Fatalf("vaults = %q, want exactly one", found)
	}
	if out, err := zif("pass1234\n", "-d", found[0], "-o", restored, "-k", keys); err != nil {
		t.Fatalf("decompress: %v\n%s", err, out)
	}
	got, err := os.ReadFile(filepath.Join(restored, "a.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("restored file: %q, %v", got, err)
	}
}
