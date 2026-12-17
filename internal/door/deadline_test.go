package door

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/inventory"
	"github.com/aidotmarket/aim-data-gateway/internal/ledger"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

func deadlineServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	port := cmp.Or(os.Getenv("KD_BRIDGE_PORT_BASE"), "0")
	l, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{Listener: l, Config: &http.Server{
		Handler: h,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			// Limit queued server bytes so an idle reader causes backpressure
			// without constraining how quickly it can drain after the deadline.
			if err := conn.(*net.TCPConn).SetWriteBuffer(64 << 10); err != nil {
				t.Error(err)
			}
			return ctx
		},
	}}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func deadlineRequest(t *testing.T, s *httptest.Server, p wire.Permission, key ed25519.PrivateKey, requestRange string) *http.Request {
	t.Helper()
	token, err := wire.Sign("aim-permission+jwt", "permission", p, key)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+"/v1/files/"+fileID, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Range", requestRange)
	return r
}

// Delay the first use of download headers, after reservation and file verification.
type delayedDownloadHeaders struct {
	http.ResponseWriter
	deadline time.Time
	delayed  bool
}

func (w *delayedDownloadHeaders) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *delayedDownloadHeaders) Header() http.Header {
	h := w.ResponseWriter.Header()
	if !w.delayed && h.Get("Content-Disposition") != "" {
		w.delayed = true
		time.Sleep(time.Until(w.deadline))
	}
	return h
}

func TestDownloadDeadlineBeforeFirstByteReturns403(t *testing.T) {
	d, p, key, _ := setup(t)
	p.TransferDeadline = time.Now().Unix() + 2
	p.StartDeadline = p.TransferDeadline
	h := d.Handler()
	s := deadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(&delayedDownloadHeaders{ResponseWriter: w, deadline: time.Unix(p.TransferDeadline, 0)}, r)
	}))
	res, err := s.Client().Do(deadlineRequest(t, s, p, key, "bytes=0-4"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 403 || !bytes.Contains(body, []byte(`"code":"permission_expired"`)) ||
		res.Header.Get("Content-Range") != "" || res.Header.Get("Content-Disposition") != "" {
		t.Fatalf("want expired JSON response, got %d %v %q: %v", res.StatusCode, res.Header, body, err)
	}
	assertDeadlineSettlement(t, d, 0)
}

type partialFlushListener struct{ net.Listener }

func (l partialFlushListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &partialFlushConn{Conn: conn}, nil
}

type partialFlushConn struct {
	net.Conn
	headersFlushed bool
}

func (c *partialFlushConn) Write(b []byte) (int, error) {
	if !c.headersFlushed {
		c.headersFlushed = true
		return c.Conn.Write(b)
	}
	n, err := c.Conn.Write(b[:min(4, len(b))])
	if err != nil {
		return n, err
	}
	return n, os.ErrDeadlineExceeded
}

func TestDownloadPartialFinalFlushAccountsForAcceptedBytes(t *testing.T) {
	d, p, key, _ := setup(t)
	port := cmp.Or(os.Getenv("KD_BRIDGE_PORT_BASE"), "0")
	listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	s := &httptest.Server{
		Listener: countingListener{partialFlushListener{listener}},
		Config:   d.Server(""),
	}
	s.Start()
	t.Cleanup(s.Close)

	res, err := s.Client().Do(deadlineRequest(t, s, p, key, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(body) != "abcd" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("want a truncated response with four bytes, got %d %q: %v", res.StatusCode, body, err)
	}
	assertDeadlineSettlement(t, d, int64(len(body)))
}

func TestDownloadStalledReaderDeadlines(t *testing.T) {
	for _, nearExpiry := range []bool{true, false} {
		name := "write_stall"
		if nearExpiry {
			name = "transfer_expiry"
		}
		t.Run(name, func(t *testing.T) {
			d, p, key, root := setup(t)
			block := bytes.Repeat([]byte("d"), inventory.BlockSize)
			size := int64(len(block))*2 + 1
			path := filepath.Join(root, "data.bin")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.ReadFrom(io.MultiReader(bytes.NewReader(block), bytes.NewReader(block), strings.NewReader("z"))); err != nil {
				f.Close()
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			digest := sha256.New()
			digest.Write(block)
			digest.Write(block)
			digest.Write([]byte("z"))
			hash := [32]byte(digest.Sum(nil))
			p.SHA256 = hex.EncodeToString(hash[:])
			if err := d.Ledger.PutFile(t.Context(), inventory.Record{
				Phase1: inventory.Phase1{FileID: fileID, DisplayName: "data.bin", SizeBytes: size},
				Source: "source", RelativePath: "data.bin", Root: root, SHA256: hash,
				BlockHashes: [][32]byte{sha256.Sum256(block), sha256.Sum256(block), sha256.Sum256([]byte("z"))},
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Ledger.PutOffer(t.Context(), ledger.Offer{FileID: fileID, SHA256: p.SHA256, ListingVersionID: listingID, IID: orderID, State: "offered", KeyClass: "listing"}); err != nil {
				t.Fatal(err)
			}
			if nearExpiry {
				p.TransferDeadline = time.Now().Unix() + 3
				p.StartDeadline = p.TransferDeadline
			}
			h := d.Handler()
			firstDone := make(chan struct{})
			s := deadlineServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Range") == "" {
					defer close(firstDone)
				}
				h.ServeHTTP(w, r)
			}))
			conn, err := net.DialTCP("tcp4", nil, s.Listener.Addr().(*net.TCPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(14 * time.Second)); err != nil {
				t.Fatal(err)
			}
			req := deadlineRequest(t, s, p, key, "")
			if err := req.Write(conn); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), req)
			if err != nil || res.StatusCode != 200 || res.ContentLength != size {
				t.Fatalf("invalid initial response: %v, %v", res, err)
			}

			// A second request for the same order/file waits on the stalled write.
			second := make(chan error, 1)
			next := deadlineRequest(t, s, p, key, fmt.Sprintf("bytes=%d-", size-1))
			go func() {
				res, err := s.Client().Do(next)
				if err != nil {
					second <- err
					return
				}
				defer res.Body.Close()
				body, err := io.ReadAll(res.Body)
				if err == nil && (nearExpiry && (res.StatusCode != 403 || !bytes.Contains(body, []byte("permission_expired"))) ||
					!nearExpiry && (res.StatusCode != 206 || string(body) != "z")) {
					err = fmt.Errorf("concurrent response %d: %q", res.StatusCode, body)
				}
				second <- err
			}()
			select {
			case err := <-second:
				t.Fatalf("concurrent request escaped the write barrier: %v", err)
			case <-time.After(150 * time.Millisecond):
			}
			wait := time.Now().Add(12 * time.Second)
			if nearExpiry {
				wait = time.Unix(p.TransferDeadline, 0).Add(time.Second)
			}
			select {
			case <-firstDone:
			case <-time.After(time.Until(wait)):
				t.Fatal("stalled write held the handler past its deadline")
			}
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			n, err := io.Copy(io.Discard, res.Body)
			if !errors.Is(err, io.ErrUnexpectedEOF) || n <= 0 || n >= int64(len(block)) {
				t.Fatalf("want a truncated first block, received %d bytes: %v", n, err)
			}
			select {
			case err := <-second:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("concurrent request did not exit after stalled write")
			}
			assertDeadlineSettlement(t, d, n)
		})
	}
}

func assertDeadlineSettlement(t *testing.T, d *Door, bytesWritten int64) {
	t.Helper()
	var written int64
	var open, completed int
	db := d.Ledger.DB
	if err := db.QueryRow(`SELECT written_through, open FROM requests ORDER BY id LIMIT 1`).Scan(&written, &open); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM completed`).Scan(&completed); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT body FROM receipts_outbox`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	keys := map[string]ed25519.PublicKey{"gateway": d.GatewayKey.Public().(ed25519.PublicKey)}
	aborted := false
	for rows.Next() {
		var token string
		var receipt wire.Receipt
		if err := rows.Scan(&token); err != nil {
			t.Fatal(err)
		}
		if err := wire.Verify(token, "aim-receipt+jwt", keys, &receipt); err != nil {
			t.Fatal(err)
		}
		if receipt.Outcome == "aborted_deadline" {
			aborted = true
			if bytesWritten > 0 && (len(receipt.Transmitted) == 0 || receipt.Transmitted[0] != (wire.Interval{0, bytesWritten - 1})) {
				t.Fatalf("unexpected transmitted intervals: %v", receipt.Transmitted)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if written+1 != bytesWritten || open != 0 || completed != 0 || !aborted {
		t.Fatalf("settled bytes=%d want=%d, open=%d, completed=%d, aborted=%v", written+1, bytesWritten, open, completed, aborted)
	}
}
