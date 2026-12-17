package profile

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/config"
	"github.com/aidotmarket/aim-data-gateway/internal/inventory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/file"
	"github.com/apache/arrow-go/v18/parquet/schema"
)

type Column struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	NullRatePct    *int   `json:"null_rate_pct"`
	DistinctBucket string `json:"distinct_bucket"`
}
type Description struct {
	SHA256   string   `json:"sha256"`
	RowCount int64    `json:"row_count"`
	Columns  []Column `json:"columns"`
}
type accumulator struct {
	name, kind string
	nulls      int64
	seen       int
	hll        [1 << 14]uint8
}

func (a *accumulator) add(v string, valid bool) {
	if !valid {
		a.nulls++
		return
	}
	a.hllAdd(v)
	if a.seen < 10000 {
		a.seen++
		t := infer(v)
		if a.kind == "" {
			a.kind = t
		} else if a.kind != t {
			if (a.kind == "integer" && t == "float") || (a.kind == "float" && t == "integer") {
				a.kind = "float"
			} else {
				a.kind = "string"
			}
		}
	}
}
func infer(v string) string {
	if v == "true" || v == "false" {
		return "boolean"
	}
	if _, e := strconv.ParseInt(v, 10, 64); e == nil {
		return "integer"
	}
	if _, e := strconv.ParseFloat(v, 64); e == nil {
		return "float"
	}
	if _, e := time.Parse("2006-01-02", v); e == nil {
		return "date"
	}
	if _, e := time.Parse(time.RFC3339Nano, v); e == nil {
		return "timestamp"
	}
	return "string"
}
func (a *accumulator) hllAdd(s string) {
	h := sha256.Sum256([]byte(s))
	v := binary.BigEndian.Uint64(h[:8])
	idx, rank := v>>(64-14), uint8(min(bits.LeadingZeros64(v<<14)+1, 51))
	a.hll[idx] = max(a.hll[idx], rank)
}
func (a *accumulator) bucket() string {
	const m = 1 << 14
	sum := 0.0
	zeros := 0
	for _, v := range a.hll {
		sum += math.Ldexp(1, -int(v))
		if v == 0 {
			zeros++
		}
	}
	n := 0.7213 / (1 + 1.079/float64(m)) * float64(m*m) / sum
	if n <= 2.5*m && zeros > 0 {
		n = float64(m) * math.Log(float64(m)/float64(zeros))
	}
	switch {
	case n <= 1.5:
		return "1"
	case n <= 10.5:
		return "2-10"
	case n <= 100.5:
		return "11-100"
	case n <= 1000.5:
		return "101-1000"
	default:
		return ">1000"
	}
}
func NullRate(nulls, rows int64) *int {
	if rows == 0 {
		return nil
	}
	v := int(5 * ((40*nulls + rows) / (2 * rows)))
	return &v
}
func describe(acc []*accumulator, rows int64, rule config.Columns, sha string) Description {
	d := Description{SHA256: sha, RowCount: rows, Columns: make([]Column, 0, len(acc))}
	drop := map[string]bool{}
	for _, name := range rule.Drop {
		drop[name] = true
	}
	for _, a := range acc {
		if a == nil {
			continue
		}
		if drop[a.name] {
			continue
		}
		name := a.name
		if x := rule.Rename[name]; x != "" {
			name = x
		}
		kind := a.kind
		if kind == "" {
			kind = "string"
		}
		d.Columns = append(d.Columns, Column{name, kind, NullRate(a.nulls, rows), a.bucket()})
	}
	return d
}
func File(r inventory.Record, rule config.Columns) (Description, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	return FileContext(ctx, r, rule)
}

var errTooManyColumns = errors.New("too many columns")
var errHeaderMismatch = errors.New("delimited header does not match local schema")
var errRecordTooLong = errors.New("delimited record too long")
var ErrGatewayTimeout = errors.New("gateway_timeout")

func effectiveMedia(r inventory.Record) string {
	if r.Phase1.MediaType != "application/octet-stream" {
		return r.Phase1.MediaType
	}
	n := strings.ToLower(r.Path)
	for _, p := range [4][2]string{{".csv.gz", "text/csv"}, {".tsv.gz", "text/tab-separated-values"}, {".jsonl.gz", "application/x-ndjson"}, {".ndjson.gz", "application/x-ndjson"}} {
		if strings.HasSuffix(n, p[0]) {
			return p[1]
		}
	}
	return ""
}

func FileContext(ctx context.Context, r inventory.Record, rule config.Columns) (Description, error) {
	if e := checkDeadline(ctx); e != nil {
		return Description{}, e
	}
	switch effectiveMedia(r) {
	case "text/csv", "text/tab-separated-values", "application/x-ndjson", "application/vnd.apache.parquet":
	default:
		return opaque(inventory.SHAHex(r)), nil
	}
	f, e := r.Open()
	if e != nil {
		return Description{}, e
	}
	defer f.Close()
	defer context.AfterFunc(ctx, func() { _ = f.Close() })()
	d, e := fileFromReader(ctx, r, rule, f)
	if timeout := checkDeadline(ctx); timeout != nil {
		return Description{}, timeout
	}
	return d, e
}

func fileFromReader(ctx context.Context, r inventory.Record, rule config.Columns, source profileSource) (Description, error) {
	f, e := newVerifiedReader(ctx, source, r)
	if e != nil {
		return Description{}, e
	}
	sha, mt, rd, lr := inventory.SHAHex(r), effectiveMedia(r), io.Reader(f), (*io.LimitedReader)(nil)
	if r.Phase1.MediaType == "application/octet-stream" {
		gz, ge := gzip.NewReader(f)
		if ge != nil {
			return opaque(sha), f.verify()
		}
		defer gz.Close()
		lr = &io.LimitedReader{R: gz, N: max(int64(64<<20), min(r.Phase1.SizeBytes, 1<<56)*20) + 1} // +1: N==0 means cap exceeded
		rd = lr
	}
	d := opaque(sha)
	if mt == "application/vnd.apache.parquet" {
		d, e = parquetFile(ctx, f, rule, sha)
	} else {
		br := bufio.NewReaderSize(rd, inventory.DetectPrefixSize)
		var prefix []byte
		prefix, e = br.Peek(inventory.DetectPrefixSize)
		if e == io.EOF {
			e = nil
		}
		if e == nil && inventory.Detect(prefix) == mt {
			if mt == "application/x-ndjson" {
				d, e = jsonLines(ctx, br, rule, sha)
			} else if len(rule.Header) != 0 {
				d, e = delimited(ctx, br, mt, rule, sha)
			}
		}
	}
	if lr != nil && (lr.N == 0 && e == nil || e != nil && !errors.Is(e, errSourceChanged) && !errors.Is(e, ErrGatewayTimeout) && checkDeadline(ctx) == nil) {
		d, e = opaque(sha), nil
	}
	if e == nil {
		e = f.verify()
	}
	if e != nil {
		return Description{}, e
	}
	return d, nil
}
func opaque(sha string) Description { return Description{SHA256: sha, Columns: []Column{}} }

type rec struct {
	r   io.Reader
	err error
}

func (r *rec) Read(p []byte) (int, error) {
	n, e := r.r.Read(p)
	if e != nil && e != io.EOF && r.err == nil {
		r.err = e
	}
	return n, e
}
func (r *rec) fallback(ctx context.Context, sha string, e error) (Description, error) {
	var ce *csv.ParseError
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	if errors.As(e, &ce) && (errors.Is(e, csv.ErrBareQuote) || errors.Is(e, csv.ErrQuote)) || errors.As(e, &se) || errors.As(e, &te) || errors.Is(e, errTooManyColumns) || errors.Is(e, bufio.ErrTooLong) || errors.Is(e, errHeaderMismatch) || errors.Is(e, errRecordTooLong) {
		_, e = io.Copy(io.Discard, r)
		if r.err != nil {
			e = r.err
		}
	}
	if timeout := checkDeadline(ctx); timeout != nil {
		e = timeout
	}
	if e != nil {
		return Description{}, e
	}
	return opaque(sha), nil
}
func checkDeadline(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrGatewayTimeout
	}
	return nil
}

// Bound each CSV read, including records that span physical lines. InputOffset
// excludes bytes prefetched by csv.Reader, while offset counts all bytes read.
type delimitedReader struct {
	io.Reader
	offset int64
	limit  int64
}

func (r *delimitedReader) Read(p []byte) (int, error) {
	left := r.limit - r.offset
	if left <= 0 {
		return 0, errRecordTooLong
	}
	n, e := r.Reader.Read(p[:min(int64(len(p)), left)])
	r.offset += int64(n)
	return n, e
}

func delimited(ctx context.Context, f io.Reader, mediaType string, rule config.Columns, sha string) (Description, error) {
	rr := &rec{r: f}
	const maxRecordBytes = 16 << 20
	bounded := &delimitedReader{Reader: rr, limit: maxRecordBytes}
	cr := csv.NewReader(bounded)
	if mediaType == "text/tab-separated-values" {
		cr.Comma = '\t'
	}
	cr.FieldsPerRecord = -1
	// A data row can look exactly like a header. Only a matching local schema
	// authorizes names, and the exported names come from that schema.
	names, e := cr.Read()
	if e != nil {
		return rr.fallback(ctx, sha, e)
	}
	if !slices.Equal(names, rule.Header) {
		return rr.fallback(ctx, sha, errHeaderMismatch)
	}
	acc := make([]*accumulator, len(rule.Header))
	for i, n := range rule.Header {
		if !dropped(rule, n) {
			acc[i] = &accumulator{name: n}
		}
	}
	var rows int64
	for {
		if e := checkDeadline(ctx); e != nil {
			return Description{}, e
		}
		bounded.limit = cr.InputOffset() + maxRecordBytes
		values, e := cr.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return rr.fallback(ctx, sha, e)
		}
		rows++
		for i, a := range acc {
			if a == nil {
				continue
			}
			v := ""
			if i < len(values) {
				v = values[i]
			}
			a.add(v, v != "")
		}
	}
	return describe(acc, rows, rule, sha), nil
}
func jsonLines(ctx context.Context, f io.Reader, rule config.Columns, sha string) (Description, error) {
	rr := &rec{r: f}
	sc := bufio.NewScanner(rr)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	acc := map[string]*accumulator{}
	order := []string{}
	var rows int64
	for sc.Scan() {
		if e := checkDeadline(ctx); e != nil {
			return Description{}, e
		}
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var obj map[string]json.RawMessage
		if e := json.Unmarshal(sc.Bytes(), &obj); e != nil {
			return rr.fallback(ctx, sha, e)
		}
		rows++
		for k, v := range obj {
			if dropped(rule, k) {
				continue
			}
			a := acc[k]
			if a == nil {
				if len(acc) >= 1000 {
					return rr.fallback(ctx, sha, errTooManyColumns)
				}
				a = &accumulator{name: k, nulls: rows - 1}
				acc[k] = a
				order = append(order, k)
			}
			if string(v) == "null" {
				a.add("", false)
			} else {
				var s string
				if e := json.Unmarshal(v, &s); e != nil {
					s = string(v)
				}
				a.add(s, true)
			}
		}
		for k, a := range acc {
			if _, ok := obj[k]; !ok {
				a.add("", false)
			}
		}
	}
	if e := sc.Err(); e != nil {
		return rr.fallback(ctx, sha, e)
	}
	cols := make([]*accumulator, 0, len(order))
	sort.Strings(order)
	for _, k := range order {
		cols = append(cols, acc[k])
	}
	return describe(cols, rows, rule, sha), nil
}
func parquetFile(ctx context.Context, f *verifiedReader, rule config.Columns, sha string) (Description, error) {
	pf, e := file.NewParquetReader(f)
	if e != nil {
		return Description{}, e
	}
	defer pf.Close()
	sch := pf.MetaData().Schema
	for i := 0; i < sch.NumColumns(); i++ {
		if sch.Column(i).MaxRepetitionLevel() != 0 || sch.Column(i).MaxDefinitionLevel() > 1 {
			return opaque(sha), nil
		}
	}
	rows := pf.NumRows()
	acc := make([]*accumulator, sch.NumColumns())
	for i := range acc {
		if dropped(rule, sch.Column(i).Name()) {
			continue
		}
		kind := parquetType(sch.Column(i).PhysicalType())
		switch sch.Column(i).LogicalType().(type) {
		case schema.DateLogicalType:
			kind = "date"
		case schema.TimestampLogicalType:
			kind = "timestamp"
		}
		acc[i] = &accumulator{name: sch.Column(i).Name(), kind: kind}
	}
	for rg := 0; rg < pf.NumRowGroups(); rg++ {
		if e := checkDeadline(ctx); e != nil {
			return Description{}, e
		}
		group := pf.RowGroup(rg)
		for i, a := range acc {
			if a == nil {
				continue
			}
			col, e := group.Column(i)
			if e != nil {
				return Description{}, e
			}
			if e := readParquetColumn(ctx, col, group.NumRows(), a); e != nil {
				return Description{}, fmt.Errorf("parquet column %d: %w", i, e)
			}
		}
	}
	// ReadBatch supplies definition levels. Footer null counts are preferred when complete.
	for i, a := range acc {
		if a == nil {
			continue
		}
		var count int64
		all := true
		for rg := 0; rg < pf.NumRowGroups(); rg++ {
			m, e := pf.RowGroup(rg).MetaData().ColumnChunk(i)
			if e != nil {
				return Description{}, e
			}
			s, e := m.Statistics()
			if e != nil || s == nil || !s.HasNullCount() {
				all = false
				break
			}
			count += s.NullCount()
		}
		if all {
			a.nulls = count
		}
	}
	return describe(acc, rows, rule, sha), nil
}
func dropped(rule config.Columns, name string) bool {
	for _, n := range rule.Drop {
		if n == name {
			return true
		}
	}
	return false
}
func parquetType(t parquet.Type) string {
	switch t {
	case parquet.Types.Int32, parquet.Types.Int64:
		return "integer"
	case parquet.Types.Float, parquet.Types.Double:
		return "float"
	case parquet.Types.Boolean:
		return "boolean"
	default:
		return "string"
	}
}
func readBatch[T any](n int64, defs, reps []int16, read func(int64, []T, []int16, []int16) (int64, int, error), fmtVal func(T) string) (int64, []string, error) {
	v := make([]T, n)
	total, count, e := read(n, v, defs, reps)
	out := make([]string, count)
	for i, z := range v[:count] {
		out[i] = fmtVal(z)
	}
	return total, out, e
}
func readParquetColumn(ctx context.Context, c file.ColumnChunkReader, rows int64, a *accumulator) error {
	defs, reps := make([]int16, 1024), make([]int16, 1024)
	for remaining := rows; remaining > 0; {
		if e := checkDeadline(ctx); e != nil {
			return e
		}
		n := min(remaining, 1024)
		var total int64
		var values []string
		var e error
		switch x := c.(type) {
		case *file.Int32ColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z int32) string { return strconv.FormatInt(int64(z), 10) })
		case *file.Int64ColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z int64) string { return strconv.FormatInt(z, 10) })
		case *file.Float32ColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z float32) string { return strconv.FormatFloat(float64(z), 'g', -1, 32) })
		case *file.Float64ColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z float64) string { return strconv.FormatFloat(z, 'g', -1, 64) })
		case *file.BooleanColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, strconv.FormatBool)
		case *file.ByteArrayColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z parquet.ByteArray) string { return string(z) })
		case *file.FixedLenByteArrayColumnChunkReader:
			total, values, e = readBatch(n, defs, reps, x.ReadBatch, func(z parquet.FixedLenByteArray) string { return string(z) })
		default:
			return errors.New("unsupported parquet physical type")
		}
		if e != nil {
			return e
		}
		if total == 0 {
			return io.ErrUnexpectedEOF
		}
		remaining -= total
		for j, vi := int64(0), 0; j < total; j++ {
			if c.Descriptor().MaxDefinitionLevel() == 0 || defs[j] == c.Descriptor().MaxDefinitionLevel() {
				a.hllAdd(values[vi])
				vi++
			} else {
				a.nulls++
			}
		}
	}
	return nil
}
