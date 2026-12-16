package web

import (
	"io/fs"
	"testing"
)

func TestDistFS(t *testing.T) {
	sub, ok := DistFS()
	if !ok {
		if sub != nil {
			t.Fatal("expected nil fs.FS when DistFS returns ok=false")
		}
		return
	}

	data, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		t.Fatalf("failed to read embedded index.html: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("embedded index.html must not be empty")
	}
}
