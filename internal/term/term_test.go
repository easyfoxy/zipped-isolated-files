package term

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// feed makes input the text that AskPassword reads. os.Stdin is replaced by a
// pipe so that the tests never touch a real terminal.
func feed(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldFile, oldReader := os.Stdin, Stdin
	os.Stdin, Stdin = r, bufio.NewReader(strings.NewReader(input))
	t.Cleanup(func() {
		os.Stdin, Stdin = oldFile, oldReader
		r.Close()
		w.Close()
	})
}

func TestAskPassword(t *testing.T) {
	long := strings.Repeat("x", 10000)
	cases := []struct {
		name, input string
		confirm     bool
		want        string
		wantErr     string
	}{
		{"plain", "secret\n", false, "secret", ""},
		{"windows line ending", "secret\r\n", false, "secret", ""},
		{"no final newline", "secret", false, "secret", ""},
		{"spaces are kept", " a b \n", false, " a b ", ""},
		{"longer than the read buffer", long + "\n", false, long, ""},
		{"confirmed", "abcd\nabcd\n", true, "abcd", ""},
		{"short is allowed when opening", "ab\n", false, "ab", ""},
		{"empty", "\n", false, "", "must not be empty"},
		{"no input", "", false, "", "could not read"},
		{"too short", "abc\nabc\n", true, "", "at least 4"},
		{"mismatch", "abcd\nabce\n", true, "", "do not match"},
		{"missing confirmation", "abcd\n", true, "", "could not read"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			feed(t, c.input)
			got, err := AskPassword(c.confirm)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("error = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil || string(got) != c.want {
				t.Fatalf("got %d bytes, err = %v, want %d bytes", len(got), err, len(c.want))
			}
		})
	}
}
