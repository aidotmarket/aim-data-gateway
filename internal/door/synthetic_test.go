package door

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

const syntheticID = "22222222-2222-4222-8222-222222222222"
const syntheticPath = "/v1/synthetic/" + syntheticID

func syntheticFixture(t *testing.T, s *Synthetic, ctx context.Context, deadline time.Time, kind, form string, seq *uint64) (secret, digest string) {
	t.Helper()
	req := wire.SyntheticRequest{SyntheticFields: wire.SyntheticFields{
		Protocol: 1, RequestSeq: *seq + 1, GatewayID: gatewayID, TestID: syntheticID,
		Nonce: strings.Repeat("a", 32), DoorURL: "https://door.example", Kind: kind, Form: form,
	}, ExpiresAt: 60}
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	raw := s.Begin(ctx, deadline, req, seq, "gateway", key)
	var frame map[string]string
	if err := json.Unmarshal(raw, &frame); err != nil || len(frame) != 1 {
		t.Fatal("missing commitment frame")
	}
	var claims map[string]any
	if err := wire.Verify(frame["synthetic_commitment"], "aim-synthetic+jwt",
		map[string]ed25519.PublicKey{"gateway": key.Public().(ed25519.PublicKey)}, &claims); err != nil {
		t.Fatal(err)
	}
	return claims["fetch_secret"].(string), claims["sha256"].(string)
}

func syntheticHTTP(method, path, secret, form string, ranges ...string) *http.Request {
	if form == "query" || form == "both" {
		path += "?t=" + secret
	}
	r := httptest.NewRequest(method, path, nil)
	if form == "header" || form == "both" {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	for _, value := range ranges {
		r.Header.Add("Range", value)
	}
	return r
}

func syntheticCall(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertSyntheticResponse(t *testing.T, w *httptest.ResponseRecorder, status, size int, contentRange string) {
	t.Helper()
	headers := w.Result().Header
	if w.Code != status || w.Body.Len() != size {
		t.Fatalf("status/length = %d/%d, want %d/%d", w.Code, w.Body.Len(), status, size)
	}
	for key, want := range map[string]string{
		"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
		"Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="aim-gateway-test.bin"`,
		"Accept-Ranges": "bytes", "Content-Length": fmt.Sprint(size), "Content-Range": contentRange,
		"Access-Control-Allow-Origin": "",
	} {
		if got := headers.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestSyntheticFormsAndIntegrity(t *testing.T) {
	s := &Synthetic{}
	t.Cleanup(s.Clear)
	h := (&Door{Synthetic: s}).Handler()
	var seq uint64
	for _, kind := range []struct {
		name string
		size int
	}{{"full", 65536}, {"light", 4096}} {
		for _, form := range []string{"header", "query", "range", "both"} {
			t.Run(kind.name+"/"+form, func(t *testing.T) {
				if form != "range" {
					mode := form
					if form == "both" {
						mode = "query"
					}
					secret, digest := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), kind.name, mode, &seq)
					w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, form))
					assertSyntheticResponse(t, w, 200, kind.size, "")
					if !strings.HasPrefix(w.Body.String(), "aim-gateway/synthetic/v1\n") || wire.Digest(w.Body.Bytes()) != digest {
						t.Fatal("object prefix or digest mismatch")
					}
					if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, form)); w.Code != 401 {
						t.Fatal("full GET replay")
					}
					return
				}
				half := kind.size / 2
				for _, second := range []string{fmt.Sprintf("%d-%d", half, kind.size-1), fmt.Sprintf("%d-", half), fmt.Sprintf("-%d", half)} {
					secret, digest := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), kind.name, form, &seq)
					a := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", fmt.Sprintf("bytes=0-%d", half-1)))
					if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes="+second)); w.Code != 401 {
						t.Fatalf("header transport for valid second leg returned %d", w.Code)
					}
					b := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes="+second))
					assertSyntheticResponse(t, a, 206, half, fmt.Sprintf("bytes 0-%d/%d", half-1, kind.size))
					assertSyntheticResponse(t, b, 206, half, fmt.Sprintf("bytes %d-%d/%d", half, kind.size-1, kind.size))
					if !strings.HasPrefix(a.Body.String(), "aim-gateway/synthetic/v1\n") || wire.Digest(append(a.Body.Bytes(), b.Body.Bytes()...)) != digest {
						t.Fatal("reconstructed object prefix or digest mismatch")
					}
					if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes="+second)); w.Code != 401 {
						t.Fatal("extra leg with consumed credential")
					}
				}
			})
		}
	}
}

func TestSyntheticInvalidRangeConsumes(t *testing.T) {
	s := &Synthetic{}
	h := (&Door{Synthetic: s}).Handler()
	var seq uint64
	cases := []struct {
		name, form, transport string
		ranges                []string
	}{
		{"header range", "header", "header", []string{"bytes=0-2047"}},
		{"query empty range", "query", "query", []string{""}},
		{"missing first leg", "range", "header", nil},
		{"empty first leg", "range", "header", []string{""}},
		{"multi-range", "range", "header", []string{"bytes=0-2047,2048-4095"}},
		{"duplicate Range lines", "range", "header", []string{"bytes=0-2047", "bytes=0-2047"}},
		{"wrong unit", "range", "header", []string{"items=0-2047"}},
		{"positive sign", "range", "header", []string{"bytes=+0-2047"}},
		{"first gap", "range", "header", []string{"bytes=1-2047"}},
		{"first off by one", "range", "header", []string{"bytes=0-2048"}},
		{"first suffix", "range", "header", []string{"bytes=-2048"}},
		{"first open", "range", "header", []string{"bytes=0-"}},
		{"missing second leg", "range", "query", nil},
		{"repeated first leg", "range", "query", []string{"bytes=0-2047"}},
		{"second overlap", "range", "query", []string{"bytes=2047-"}},
		{"second gap", "range", "query", []string{"bytes=2049-"}},
		{"second short", "range", "query", []string{"bytes=2048-4094"}},
		{"start outside object", "range", "query", []string{"bytes=4096-"}},
		{"end overflow", "range", "query", []string{"bytes=2048-4096"}},
		{"suffix overflow", "range", "query", []string{"bytes=-99999"}},
		{"integer overflow", "range", "query", []string{"bytes=2048-9223372036854775808"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			secret, _ := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", tc.form, &seq)
			if tc.form == "range" && tc.transport == "query" {
				w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047"))
				assertSyntheticResponse(t, w, 206, 2048, "bytes 0-2047/4096")
			}
			w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, tc.transport, tc.ranges...))
			if w.Code != 416 || w.Header().Get("Content-Range") != "bytes */4096" || !strings.Contains(w.Body.String(), `"code":"invalid_range"`) {
				t.Fatalf("invalid Range response %d %v %s", w.Code, w.Header(), w.Body)
			}
			if replay := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, tc.transport)); replay.Code != 401 {
				t.Fatal("invalid Range left a live credential")
			}
		})
	}
	t.Run("verbatim first leg replay", func(t *testing.T) {
		secret, _ := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", "range", &seq)
		if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes=0-2047")); w.Code != 401 {
			t.Fatalf("query transport for first leg returned %d", w.Code)
		}
		firstLeg := func() *http.Request {
			return syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047")
		}
		assertSyntheticResponse(t, syntheticCall(h, firstLeg()), 206, 2048, "bytes 0-2047/4096")
		w := syntheticCall(h, firstLeg())
		if w.Code != 416 || w.Header().Get("Content-Range") != "bytes */4096" || !strings.Contains(w.Body.String(), `"code":"invalid_range"`) {
			t.Fatalf("replayed Range response %d %v %s", w.Code, w.Header(), w.Body)
		}
		w = syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes=2048-"))
		if w.Code != 401 || !strings.Contains(w.Body.String(), `"code":"synthetic_unauthorized"`) {
			t.Fatalf("leg 2 after replay returned %d %s", w.Code, w.Body)
		}
	})
}

func TestSyntheticAuthorizationAndZeroAccounting(t *testing.T) {
	d, p, key, _ := setup(t)
	s := &Synthetic{}
	d.Synthetic = s
	h := d.Handler()
	var seq uint64
	secret, _ := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", "header", &seq)
	purchase, err := wire.Sign("aim-permission+jwt", "permission", p, key)
	if err != nil {
		t.Fatal(err)
	}
	missing := syntheticCall(h, syntheticHTTP("GET", syntheticPath, "", ""))
	unequal := syntheticHTTP("GET", syntheticPath, secret, "both")
	unequal.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43))
	duplicate := syntheticHTTP("GET", syntheticPath, secret, "header")
	duplicate.Header.Add("Authorization", "Bearer "+secret)
	for _, r := range []*http.Request{
		syntheticHTTP("GET", syntheticPath, "short", "header"),
		syntheticHTTP("GET", syntheticPath, strings.Repeat("a", 43), "header"),
		syntheticHTTP("GET", syntheticPath+"/anything", secret, "header"),
		syntheticHTTP("GET", syntheticPath, secret, "query"),
		syntheticHTTP("GET", syntheticPath, purchase, "header"),
		syntheticHTTP("GET", syntheticPath+"?t="+secret+"&t="+secret, secret, "header"),
		syntheticHTTP("GET", syntheticPath+"?t="+secret+"&t=%XX", secret, "header"),
		unequal, duplicate,
	} {
		got := syntheticCall(h, r)
		if got.Code != 401 || got.Body.String() != missing.Body.String() || got.Header().Get("WWW-Authenticate") != "" {
			t.Fatal("different unauthorized response")
		}
	}
	if missing.Code != 401 || !strings.Contains(missing.Body.String(), `"code":"synthetic_unauthorized"`) {
		t.Fatal("wrong generic unauthorized response")
	}
	if w := syntheticCall(h, syntheticHTTP("HEAD", syntheticPath, secret, "header")); w.Code != 405 {
		t.Fatal("synthetic non-GET route")
	}
	if w := syntheticCall(h, syntheticHTTP("GET", "/v1/files/"+fileID, secret, "header")); w.Code != 401 {
		t.Fatal("synthetic secret used as a purchase credential")
	}
	for range cap(d.sem) {
		d.sem <- struct{}{}
	}
	w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header"))
	assertSyntheticResponse(t, w, 200, 4096, "")
	if replay := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header")); replay.Code != 401 || replay.Body.String() != missing.Body.String() {
		t.Fatal("different consumed response")
	}
	for _, table := range []string{"permissions", "serves", "transmitted", "requests", "revocations", "receipts_outbox", "receipts_audited", "completed", "seen_instructions"} {
		var count int
		err := d.Ledger.DB.QueryRowContext(t.Context(), "SELECT count(*) FROM "+table).Scan(&count)
		if err != nil || count != 0 {
			t.Errorf("%s rows = %d, err = %v", table, count, err)
		}
	}
}

type syntheticBlockingWriter struct {
	*httptest.ResponseRecorder
	started, canceled chan struct{}
	once              sync.Once
}

func (w *syntheticBlockingWriter) Write([]byte) (int, error) {
	close(w.started)
	<-w.canceled
	return 0, errors.New("write canceled")
}

func (w *syntheticBlockingWriter) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		w.once.Do(func() { close(w.canceled) })
	}
	return nil
}

func TestSyntheticConcurrentCancellation(t *testing.T) {
	for _, form := range []string{"header", "range-first", "range-second"} {
		t.Run(form, func(t *testing.T) {
			s := &Synthetic{}
			t.Cleanup(s.Clear)
			h := (&Door{Synthetic: s}).Handler()
			var seq uint64
			mode := strings.Split(form, "-")[0]
			secret, _ := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", mode, &seq)
			object := s.live
			body := object.body
			write := func() *http.Request {
				switch form {
				case "range-first":
					return syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047")
				case "range-second":
					return syntheticHTTP("GET", syntheticPath, secret, "query", "bytes=2048-")
				default:
					return syntheticHTTP("GET", syntheticPath, secret, "header")
				}
			}
			if form == "range-second" {
				w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047"))
				assertSyntheticResponse(t, w, 206, 2048, "bytes 0-2047/4096")
			}
			active := &syntheticBlockingWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), canceled: make(chan struct{})}
			done := make(chan struct{})
			go func() {
				h.ServeHTTP(active, write())
				close(done)
			}()
			select {
			case <-active.started:
			case <-time.After(time.Second):
				t.Fatal("active writer never reserved")
			}
			w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, strings.Repeat("x", 43), "header"))
			if w.Code != 401 || object.ctx.Err() != nil {
				t.Fatal("unauthenticated call interfered with active writer")
			}
			w = syntheticCall(h, write())
			if w.Code != 409 || !strings.Contains(w.Body.String(), `"code":"synthetic_busy"`) {
				t.Fatalf("authenticated collision returned %d %s", w.Code, w.Body)
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("active response did not observe cancellation")
			}
			if object.verifier != [sha256.Size]byte{} || !bytes.Equal(body, make([]byte, len(body))) || s.live != nil {
				t.Fatal("canceled object was not cleared")
			}
			if w := syntheticCall(h, write()); w.Code != 401 {
				t.Fatal("collision left replayable credential")
			}
		})
	}
}

type syntheticReadBeforeWrite struct {
	http.ResponseWriter
	body    io.Reader
	started chan struct{}
}

func (w *syntheticReadBeforeWrite) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *syntheticReadBeforeWrite) Write(p []byte) (int, error) {
	// Model a wrapper that drains the HTTP/1 body before sending the response.
	close(w.started)
	if _, err := io.Copy(io.Discard, w.body); err != nil {
		return 0, err
	}
	return w.ResponseWriter.Write(p)
}

type syntheticCancelAfterFlush struct {
	http.ResponseWriter
	cancel context.CancelFunc
}

func (w *syntheticCancelAfterFlush) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *syntheticCancelAfterFlush) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	w.cancel()
	return err
}

func TestSyntheticStalledHTTP1RequestBody(t *testing.T) {
	for _, mode := range []string{"authorized", "unauthorized", "method rejected", "cancel after flush", "expiry", "parent cancel", "concurrent 409"} {
		t.Run(mode, func(t *testing.T) {
			s := &Synthetic{}
			server := (&Door{Synthetic: s}).Server("")
			h := server.Handler
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started, finished := make(chan struct{}), make(chan struct{})
			method, status := "GET", http.StatusOK
			switch mode {
			case "unauthorized":
				status = http.StatusUnauthorized
			case "method rejected":
				method, status = "POST", http.StatusMethodNotAllowed
			}
			drainsBeforeWrite := mode == "expiry" || mode == "parent cancel" || mode == "concurrent 409"
			body := "Content-Length: 100\r\n\r\nx"
			if mode == "cancel after flush" {
				body = "\r\n"
			}
			server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(finished)
				switch {
				case drainsBeforeWrite:
					w = &syntheticReadBeforeWrite{ResponseWriter: w, body: r.Body, started: started}
				case mode == "cancel after flush":
					w = &syntheticCancelAfterFlush{ResponseWriter: w, cancel: cancel}
				}
				h.ServeHTTP(w, r)
			})
			port := cmp.Or(os.Getenv("KD_BRIDGE_PORT_BASE"), "0")
			listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
			if err != nil {
				t.Fatal(err)
			}
			srv := &httptest.Server{Listener: listener, Config: server}
			srv.Start()
			defer srv.Close()
			dialer := net.Dialer{Timeout: 3 * time.Second}
			conn, err := dialer.DialContext(ctx, "tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(time.Minute)
			if mode == "expiry" {
				deadline = time.Now().Add(time.Second)
			}
			var seq uint64
			secret, _ := syntheticFixture(t, s, ctx, deadline, "light", "header", &seq)
			s.mu.RLock()
			object := s.live
			objectBody := object.body
			s.mu.RUnlock()
			presented := secret
			if status == http.StatusUnauthorized {
				presented = "invalid"
			}
			if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: synthetic.test\r\nAuthorization: Bearer %s\r\n%s", method, syntheticPath, presented, body); err != nil {
				t.Fatal(err)
			}
			if !drainsBeforeWrite {
				reader := bufio.NewReader(conn)
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				n, err := io.Copy(io.Discard, resp.Body)
				if resp.StatusCode != status || mode != "cancel after flush" && !resp.Close || err != nil || status == http.StatusOK && n != 4096 {
					t.Fatalf("response with stalled request body: status=%d close=%t bytes=%d error=%v", resp.StatusCode, resp.Close, n, err)
				}
				if _, err := reader.ReadByte(); err != io.EOF {
					t.Fatalf("waiting for server to close the connection: got %v, want EOF", err)
				}
				if status != http.StatusOK {
					s.Clear()
					return
				}
			} else {
				select {
				case <-started:
				case <-time.After(3 * time.Second):
					t.Fatal("writer never reached the stalled body read")
				}
				switch mode {
				case "parent cancel":
					cancel()
				case "concurrent 409":
					w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header"))
					if w.Code != 409 || !strings.Contains(w.Body.String(), `"code":"synthetic_busy"`) {
						t.Fatalf("authenticated collision returned %d %s", w.Code, w.Body)
					}
				}
			}
			select {
			case <-finished:
			case <-time.After(3 * time.Second):
				t.Fatal("handler retained its writer while the request body was stalled")
			}
			s.mu.RLock()
			cleared := s.live == nil && object.writer == nil && object.verifier == [sha256.Size]byte{} && bytes.Equal(objectBody, make([]byte, len(objectBody)))
			s.mu.RUnlock()
			if !cleared {
				t.Fatal("stalled request retained the synthetic slot or data")
			}
			syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", "header", &seq)
			s.Clear()
		})
	}
}

type syntheticPanicWriter struct {
	*httptest.ResponseRecorder
	readReset, writeReset bool
}

func (w *syntheticPanicWriter) Write([]byte) (int, error) { panic("response write") }

func (w *syntheticPanicWriter) SetReadDeadline(deadline time.Time) error {
	w.readReset = deadline.IsZero()
	return nil
}

func (w *syntheticPanicWriter) SetWriteDeadline(deadline time.Time) error {
	w.writeReset = deadline.IsZero()
	return nil
}

func TestSyntheticPanicReleasesWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Synthetic{}
		h := (&Door{Synthetic: s}).Handler()
		var seq uint64
		secret, _ := syntheticFixture(t, s, t.Context(), time.Now().Add(time.Minute), "light", "header", &seq)
		object := s.live
		body := object.body
		w := &syntheticPanicWriter{ResponseRecorder: httptest.NewRecorder()}
		func() {
			defer func() {
				if recover() != "response write" {
					t.Error("expected response write panic")
				}
			}()
			h.ServeHTTP(w, syntheticHTTP("GET", syntheticPath, secret, "header"))
		}()
		synctest.Wait()
		if !w.readReset || !w.writeReset || s.live != nil || object.writer != nil ||
			object.verifier != [sha256.Size]byte{} || !bytes.Equal(body, make([]byte, len(body))) {
			t.Fatal("panic left deadlines, the writer or synthetic data behind")
		}
	})
}

func TestSyntheticLifetimeAndFailedFirstLeg(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Synthetic{}
		h := (&Door{Synthetic: s}).Handler()
		var seq uint64
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		secret, _ := syntheticFixture(t, s, ctx, time.Now().Add(time.Minute), "light", "range", &seq)
		object := s.live
		time.Sleep(59 * time.Second)
		w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047"))
		assertSyntheticResponse(t, w, 206, 2048, "bytes 0-2047/4096")
		time.Sleep(time.Second)
		synctest.Wait()
		w = syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes=2048-"))
		missing := syntheticCall(h, syntheticHTTP("GET", syntheticPath, "", ""))
		if w.Code != 401 || w.Body.String() != missing.Body.String() || s.live != nil ||
			object.verifier != [sha256.Size]byte{} || !bytes.Equal(object.body, make([]byte, len(object.body))) {
			t.Fatal("first leg extended the monotonic deadline")
		}

		secret, _ = syntheticFixture(t, s, ctx, time.Now().Add(time.Minute), "light", "range", &seq)
		h.ServeHTTP(&brokenWriter{remaining: 7}, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047"))
		synctest.Wait()
		if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "query", "bytes=2048-")); w.Code != 401 {
			t.Fatal("failed write advanced to the second leg")
		}

		secret, _ = syntheticFixture(t, s, ctx, time.Now().Add(time.Minute), "light", "range", &seq)
		cancel()
		synctest.Wait()
		if w := syntheticCall(h, syntheticHTTP("GET", syntheticPath, secret, "header", "bytes=0-2047")); w.Code != 401 || s.live != nil {
			t.Fatal("parent cancellation left a live credential")
		}
	})
}

func TestSyntheticAdmissionFenceSurvivesFailureAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Synthetic{Random: strings.NewReader("short randomness")}
		var highWater uint64
		req := wire.SyntheticRequest{SyntheticFields: wire.SyntheticFields{
			Protocol: 1, RequestSeq: 3, GatewayID: gatewayID, TestID: syntheticID,
			Nonce: strings.Repeat("a", 32), DoorURL: "https://door.example", Kind: "light", Form: "header",
		}, ExpiresAt: 60}
		key := ed25519.NewKeyFromSeed(make([]byte, 32))
		begin := func() []byte {
			return s.Begin(t.Context(), time.Now().Add(time.Minute), req, &highWater, "gateway", key)
		}
		if begin() != nil || highWater != 3 || s.live != nil {
			t.Fatal("failed generation did not spend the admitted sequence")
		}
		rng := bytes.NewReader(make([]byte, 2*65536))
		s.Random = rng
		remaining := rng.Len()
		if begin() != nil || rng.Len() != remaining {
			t.Fatal("failed sequence was retried against the RNG")
		}
		req.RequestSeq = ^uint64(0)
		if begin() == nil || highWater != ^uint64(0) {
			t.Fatal("max sequence refused")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		remaining = rng.Len()
		for _, seq := range []uint64{0, 1, 3, ^uint64(0)} {
			req.RequestSeq = seq
			if begin() != nil || rng.Len() != remaining || s.live != nil {
				t.Fatalf("sequence %d bypassed expired high-water fence", seq)
			}
		}
	})
}
