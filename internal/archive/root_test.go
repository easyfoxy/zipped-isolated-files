package archive

import (
	"archive/zip"
	"path/filepath"
	"testing"
)

func TestEntryPathTargets(t *testing.T) {
	root, err := filepath.Abs(string(filepath.Separator))
	if err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "out")
	cases := []struct {
		target, name string
		ok           bool
	}{
		{root, "a.txt", true},
		{root, "dir/a.txt", true},
		{sub, "a.txt", true},
		{sub, "..a", true},
		{sub, "../a.txt", false},
		{sub, "../out2/a.txt", false},
		{sub, "x/../../a.txt", false},
	}
	for _, c := range cases {
		f := &zip.File{FileHeader: zip.FileHeader{Name: c.name}}
		f.SetMode(0644)
		if _, err := entryPath(c.target, f); (err == nil) != c.ok {
			t.Errorf("entryPath(%q, %q): err = %v, want ok = %v", c.target, c.name, err, c.ok)
		}
	}
}
