package profile

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/aidotmarket/aim-data-gateway/internal/config"
	"github.com/aidotmarket/aim-data-gateway/internal/ids"
	"github.com/aidotmarket/aim-data-gateway/internal/inventory"
)

func gzBytes(t *testing.T, raw string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, e := w.Write([]byte(raw)); e != nil {
		t.Fatal(e)
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	return buf.Bytes()
}

func TestJ507GzipTabularProfiles(t *testing.T) {
	root := t.TempDir()
	files := map[string][]byte{
		"sales.csv.gz":    gzBytes(t, "id,amount\n1,10.5\n2,20.0\n"),
		"metrics.tsv.gz":  gzBytes(t, "k\tv\na\t1\nb\t2\n"),
		"events.jsonl.gz": gzBytes(t, "{\"sku\":\"A\",\"qty\":3}\n{\"sku\":\"B\",\"qty\":null}\n"),
		"corrupt.csv.gz":  append([]byte{0x1f, 0x8b, 0x08, 0x00}, []byte("not-valid-gzip")...),
	}
	for name, body := range files {
		if e := os.WriteFile(filepath.Join(root, name), body, 0600); e != nil {
			t.Fatal(e)
		}
	}
	key, _ := ids.Derive(make([]byte, 32))
	records, e := inventory.Scan(config.Config{Sources: []config.Source{{Name: "s", Path: root}}}, key)
	if e != nil {
		t.Fatal(e)
	}
	byName := map[string]inventory.Record{}
	for _, r := range records {
		byName[filepath.Base(r.Path)] = r
	}
	for _, tc := range []struct {
		name string
		rows int64
		cols int
	}{
		{"sales.csv.gz", 2, 2},
		{"metrics.tsv.gz", 2, 2},
		{"events.jsonl.gz", 2, 2},
		{"corrupt.csv.gz", 0, 0},
	} {
		rec, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing scanned record %s", tc.name)
		}
		d, err := File(rec, config.Columns{})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if d.RowCount != tc.rows || len(d.Columns) != tc.cols {
			t.Fatalf("%s: got rows=%d cols=%d (%+v), want rows=%d cols=%d", tc.name, d.RowCount, len(d.Columns), d.Columns, tc.rows, tc.cols)
		}
	}
}
