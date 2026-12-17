package profile

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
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

func TestJ507OverlongCSVRecordFailsClosed(t *testing.T) {
	body := "id,v\n1,\"" + strings.Repeat("data\n", (16<<20)/5+1) + "\"\n"
	for _, zipped := range []bool{false, true} {
		raw := []byte(body)
		if zipped {
			raw = gzBytes(t, body)
		}
		r := inventoryBody(t, raw)
		if zipped {
			path := filepath.Join(r.Root, "data.csv.gz")
			if err := os.Rename(r.Path, path); err != nil {
				t.Fatal(err)
			}
			r.Path, r.RelativePath = path, filepath.Base(path)
		}
		d, err := File(r, config.Columns{Header: []string{"id", "v"}})
		if err != nil || d.RowCount != 0 || len(d.Columns) != 0 {
			t.Fatalf("gzip=%v: overlong record returned %+v: %v", zipped, d, err)
		}
	}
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
		name   string
		rows   int64
		cols   int
		header []string
	}{
		{"sales.csv.gz", 2, 2, []string{"id", "amount"}},
		{"metrics.tsv.gz", 2, 2, []string{"k", "v"}},
		{"events.jsonl.gz", 2, 2, nil},
		{"corrupt.csv.gz", 0, 0, []string{"id", "amount"}},
	} {
		rec, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing scanned record %s", tc.name)
		}
		d, err := File(rec, config.Columns{Header: tc.header})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if d.RowCount != tc.rows || len(d.Columns) != tc.cols {
			t.Fatalf("%s: got rows=%d cols=%d (%+v), want rows=%d cols=%d", tc.name, d.RowCount, len(d.Columns), d.Columns, tc.rows, tc.cols)
		}
	}
}

// writeRepetitiveGz streams header + line repeated until > total bytes of
// decompressed data, producing a tiny, >1000x-compressible gzip file.
func writeRepetitiveGz(t *testing.T, path, header, line string, total int) {
	t.Helper()
	out, e := os.Create(path)
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	w := gzip.NewWriter(out)
	chunk := bytes.Repeat([]byte(line), (1<<20)/len(line))
	written, _ := w.Write([]byte(header))
	for written <= total {
		n, e := w.Write(chunk)
		if e != nil {
			t.Fatal(e)
		}
		written += n
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
}

// HIGH-57-1: io.LimitReader reports a clean io.EOF at the decompression cap, so
// a >20x-compressible file used to be profiled from a truncated prefix and
// signed with a falsified RowCount. Exceeding the cap must fail closed to opaque.
func TestJ507GzipDecompressionCapFailsClosedToOpaque(t *testing.T) {
	if testing.Short() {
		t.Skip("streams >64 MiB of decompressed data")
	}
	root := t.TempDir()
	over := 64<<20 + 4096
	writeRepetitiveGz(t, filepath.Join(root, "ticks.csv.gz"), "id,v\n", "1,a\n", over)
	writeRepetitiveGz(t, filepath.Join(root, "ticks.jsonl.gz"), "", "{\"v\":1}\n", over)
	if e := os.WriteFile(filepath.Join(root, "small.csv.gz"), gzBytes(t, "id,v\n1,a\n2,b\n3,c\n"), 0600); e != nil {
		t.Fatal(e)
	}
	key, _ := ids.Derive(make([]byte, 32))
	records, e := inventory.Scan(config.Config{Sources: []config.Source{{Name: "s", Path: root}}}, key)
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range records {
		d, err := File(r, config.Columns{Header: []string{"id", "v"}})
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", r.Path, err)
		}
		switch filepath.Base(r.Path) {
		case "ticks.csv.gz", "ticks.jsonl.gz":
			if d.RowCount != 0 || len(d.Columns) != 0 {
				t.Fatalf("%s: over-cap gzip must be opaque, got rows=%d cols=%d", r.Path, d.RowCount, len(d.Columns))
			}
		case "small.csv.gz":
			if d.RowCount != 3 || len(d.Columns) != 2 {
				t.Fatalf("small.csv.gz: got rows=%d cols=%d, want 3/2", d.RowCount, len(d.Columns))
			}
		}
	}
}
