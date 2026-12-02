package door

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
)

type Synthetic struct {
	Random io.Reader
	mu     sync.RWMutex
	live   *syntheticObject
}
type syntheticObject struct {
	id, form string
	ctx      context.Context
	cancel   context.CancelFunc
	body     []byte
	verifier [sha256.Size]byte
	writer   *http.ResponseController
	second   bool
}

func (s *Synthetic) Begin(ctx context.Context, deadline time.Time, req wire.SyntheticRequest, highWater *uint64, kid string, key ed25519.PrivateKey) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *highWater >= req.RequestSeq || s.live != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil
	}
	*highWater = req.RequestSeq
	size := map[string]int{"light": 4096, "full": 65536}[req.Kind]
	ctx, cancel := context.WithDeadline(ctx, deadline)
	buf := make([]byte, size+32)
	o := &syntheticObject{id: req.TestID, form: req.Form, ctx: ctx, cancel: cancel, body: buf[:size:size]}
	s.live = o
	defer clear(buf[size:])
	prefix := copy(o.body, "aim-gateway/synthetic/v1\n")
	if _, err := io.ReadFull(cmp.Or(s.Random, rand.Reader), buf[prefix:]); err != nil {
		s.release(o)
		return nil
	}
	var secret [43]byte
	base64.RawURLEncoding.Encode(secret[:], buf[size:])
	o.verifier = sha256.Sum256(secret[:])
	commitment, err := wire.Sign("aim-synthetic+jwt", kid, struct {
		wire.SyntheticFields
		Size      int    `json:"size_bytes"`
		SHA       string `json:"sha256"`
		Secret    string `json:"fetch_secret"`
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
	}{req.SyntheticFields, size, wire.Digest(o.body), string(secret[:]), req.ExpiresAt - 60, req.ExpiresAt}, key)
	clear(secret[:])
	if err != nil || ctx.Err() != nil {
		s.release(o)
		return nil
	}
	context.AfterFunc(ctx, func() { s.clear(o) })
	response, _ := json.Marshal(map[string]string{"synthetic_commitment": commitment})
	return response
}

// release runs under mu. A writer retains its buffer until the fetch exits.
func (s *Synthetic) release(o *syntheticObject) {
	o.cancel()
	clear(o.verifier[:])
	if o.writer != nil {
		now := time.Now()
		_ = o.writer.SetReadDeadline(now)
		_ = o.writer.SetWriteDeadline(now)
		return
	}
	clear(o.body)
	s.live = nil
}
func (s *Synthetic) Clear() { s.clear(nil) }
func (s *Synthetic) clear(o *syntheticObject) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live != nil && (o == nil || s.live == o) {
		s.release(s.live)
	}
}
func (s *Synthetic) serve(w http.ResponseWriter, r *http.Request, id string) {
	raw, err := token(r)
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	var presented [43]byte
	copy(presented[:], raw)
	expected, verifier := [sha256.Size]byte{}, sha256.Sum256(presented[:])
	s.mu.Lock()
	o := s.live
	found := o != nil && o.id == id && o.ctx.Err() == nil
	if found {
		expected = o.verifier
	}
	if subtle.ConstantTimeCompare(expected[:], verifier[:]) == 1 && found && len(raw) == len(presented) &&
		err == nil && queryErr == nil && len(r.Header.Values("Authorization")) <= 1 && o.ctx.Err() == nil {
		s.fetch(w, r, o, query.Has("t"))
		return
	}
	s.mu.Unlock()
	fail(w, 401, "synthetic_unauthorized")
}

// fetch owns mu on entry. Only the reserved writer may read the body.
func (s *Synthetic) fetch(w http.ResponseWriter, r *http.Request, o *syntheticObject, query bool) {
	if o.writer != nil {
		s.release(o)
		s.mu.Unlock()
		fail(w, 409, "synthetic_busy")
		return
	}
	size := int64(len(o.body))
	ranges := r.Header.Values("Range")
	start, end, partial, err := parseRange(r.Header.Get("Range"), size, true)
	valid := o.form != "range" && len(ranges) == 0
	if o.form == "range" && len(ranges) == 1 && partial && err == nil {
		valid = end-start+1 == size/2 && (o.second && end == size-1 || !o.second && start == 0)
	}
	needsQuery := o.form == "query" || o.second
	wrongTransport := needsQuery && !query || !needsQuery && r.Header.Get("Authorization") == ""
	if wrongTransport && (!o.second || valid) {
		s.mu.Unlock()
		fail(w, 401, "synthetic_unauthorized")
		return
	}
	if !valid {
		s.release(o)
		s.mu.Unlock()
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		fail(w, 416, "invalid_range")
		return
	}
	ctrl := http.NewResponseController(w)
	deadline, _ := o.ctx.Deadline()
	_ = ctrl.SetWriteDeadline(deadline)
	o.writer = ctrl
	s.mu.Unlock()
	ok := false
	defer func() {
		s.mu.Lock()
		o.writer = nil
		canceled := o.ctx.Err() != nil
		_ = ctrl.SetWriteDeadline(time.Time{})
		if ok && partial && !o.second && !canceled && r.Context().Err() == nil {
			o.second = true
		} else {
			s.release(o)
		}
		s.mu.Unlock()
		if canceled && r.ProtoMajor == 1 && r.ContentLength == 0 {
			w.Header().Set("Connection", "close")
			_ = ctrl.SetReadDeadline(time.Now())
			// A flushed response has committed its headers and may still be pooled.
			if conn, _, err := ctrl.Hijack(); err == nil {
				_ = conn.Close()
			}
		} else if r.ProtoMajor != 1 || r.ContentLength == 0 {
			_ = ctrl.SetReadDeadline(time.Time{})
		}
	}()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="aim-gateway-test.bin"`)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	if o.ctx.Err() == nil && r.Context().Err() == nil {
		if partial {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
			w.WriteHeader(206)
		}
		leg := o.body[start : end+1]
		n, err := w.Write(leg)
		ok = err == nil && n == len(leg) && ctrl.Flush() == nil
	}
}
