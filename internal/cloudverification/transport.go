package cloudverification

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

// Computed from the unmodified authoritative PEM bytes in testdata/tls.
const ISRG_ROOT_X1_SPKI_SHA256 = "0b9fa5a59eed715c26c1020c711b4f6ec42d58b0015e14337a39dad301c5afc3"
const ISRG_ROOT_X2_SPKI_SHA256 = "762195c225586ee6c0237456e2107dc54f1efc21f61a792ebd515913cce68332"
const ISRG_ROOT_YE_SPKI_SHA256 = "b0292ae545978e0fbb98abbd94c861605e5b18bb32ed523f50d5b7b5c71d47bc"
const ISRG_ROOT_YR_SPKI_SHA256 = "7e4e8838a8add6295de7ae3b047d3aba3488ab95db0a0aa56d897a00d8618bcf"

var ErrTLSPin = errors.New("tls_pin_mismatch")
var ErrRegistrationRefused = errors.New("registration_refused")

type RegistrationAck struct {
	Runner  string     `json:"runner_id"`
	Receipt string     `json:"receipt_key_id"`
	Keys    []wire.Key `json:"scan_spec_keys"`
	JWS     string     `json:"ack_jws"`
}

func VerifyTLS(s tls.ConnectionState) error {
	if s.ServerName != "api.ai.market" {
		return ErrRefused
	}
	for _, chain := range s.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		h := sha256.Sum256(chain[len(chain)-1].RawSubjectPublicKeyInfo)
		switch hex.EncodeToString(h[:]) {
		case ISRG_ROOT_X1_SPKI_SHA256, ISRG_ROOT_X2_SPKI_SHA256, ISRG_ROOT_YE_SPKI_SHA256, ISRG_ROOT_YR_SPKI_SHA256:
			return nil
		}
	}
	return ErrTLSPin
}

func MarketplaceClient(roots *x509.CertPool, audits ...Audit) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return ErrRefused
	}, Transport: &http.Transport{
		Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "api.ai.market", VerifyConnection: func(s tls.ConnectionState) error {
			e := VerifyTLS(s)
			if errors.Is(e, ErrTLSPin) {
				for _, a := range audits {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					a.Event(ctx, "tls_pin_mismatch", wire.Digest(nil))
					cancel()
				}
			}
			return e
		}},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "api.ai.market:443" {
				return nil, ErrRefused
			}
			return d.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 16 << 10,
	}}
}

func RandomToken() (string, error) {
	var b [32]byte
	_, e := rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]), e
}

func SignJWS(key ed25519.PrivateKey, kid, typ string, claims any) (string, error) {
	h, e := wire.Canonical(map[string]any{"alg": "EdDSA", "typ": typ, "kid": kid})
	if e != nil {
		return "", e
	}
	b, e := wire.Canonical(claims)
	if e != nil {
		return "", e
	}
	s := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	return s + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(s))), nil
}

type HTTPAuth struct {
	Private ed25519.PrivateKey
	Runner  string
	Receipt string
	Claims  map[string]any
}

type HTTPClient struct {
	Client                   *http.Client
	APIBaseURL               string
	MaxReport                int
	CheckRegistrationRefused bool
	Now                      func() time.Time
}

func (c HTTPClient) Request(ctx context.Context, auth *HTTPAuth, method, path string, body []byte, limit int) ([]byte, error) {
	if len(body) > c.MaxReport || !strings.HasPrefix(path, "/api/v1/verification-runners/") || strings.ContainsAny(path, "?#\\") {
		return nil, ErrRefused
	}
	r, e := http.NewRequestWithContext(ctx, method, c.APIBaseURL+path, bytes.NewReader(body))
	if e != nil {
		return nil, ErrRefused
	}
	r.Header.Set("Content-Type", "application/json")
	if auth != nil {
		n, e := RandomToken()
		if e != nil {
			return nil, ErrRefused
		}
		at := time.Now()
		if c.Now != nil {
			at = c.Now()
		}
		claims := map[string]any{
			"runner_id":   auth.Runner,
			"method":      method,
			"path":        path,
			"nonce":       n,
			"iat":         at.Unix(),
			"body_sha256": wire.Digest(body),
		}
		for k, v := range auth.Claims {
			claims[k] = v
		}
		t, e := SignJWS(auth.Private, auth.Receipt, "aim-verification-request+jwt", claims)
		if e != nil || len(t) > 4096 {
			return nil, ErrRefused
		}
		r.Header.Set("Authorization", "Bearer "+t)
	}
	resp, e := c.Client.Do(r)
	if e != nil {
		return nil, ErrRefused
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if c.CheckRegistrationRefused && e == nil && len(raw) <= limit && path == "/api/v1/verification-runners/register" && (resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403) {
		var failure struct {
			Error  string          `json:"error"`
			Detail json.RawMessage `json:"detail"`
		}
		if json.Unmarshal(raw, &failure) == nil {
			var detail struct {
				Error string `json:"error"`
			}
			var code string
			_ = json.Unmarshal(failure.Detail, &detail)
			_ = json.Unmarshal(failure.Detail, &code)
			if failure.Error == "registration_refused" || detail.Error == "registration_refused" || code == "registration_refused" {
				return nil, ErrRegistrationRefused
			}
		}
	}
	if e != nil || len(raw) > limit || resp.StatusCode != 200 {
		return nil, ErrRefused
	}
	return raw, nil
}

func (c HTTPClient) Register(ctx context.Context, body []byte) (RegistrationAck, error) {
	var a RegistrationAck
	raw, e := c.Request(ctx, nil, "POST", "/api/v1/verification-runners/register", body, 16<<10)
	if e == nil {
		_, e = Closed(raw, "runner_id receipt_key_id scan_spec_keys ack_jws")
	}
	if e == nil {
		e = json.Unmarshal(raw, &a)
	}
	return a, e
}

func (c HTTPClient) Work(ctx context.Context, auth *HTTPAuth) (string, error) {
	raw, e := c.Request(ctx, auth, "POST", "/api/v1/verification-runners/"+auth.Runner+"/work", []byte("{}"), 64<<10)
	if e != nil {
		return "", e
	}
	return CoreWorkResponse(raw)
}

func (c HTTPClient) Snapshot(ctx context.Context, auth *HTTPAuth, hash string) (string, error) {
	if !Hex64.MatchString(hash) {
		return "", ErrRefused
	}
	raw, e := c.Request(ctx, auth, "GET", "/api/v1/verification-runners/"+auth.Runner+"/snapshot/"+hash, nil, wire.MaxSnapshot)
	return string(raw), e
}

func (c HTTPClient) Report(ctx context.Context, auth *HTTPAuth, body []byte, iid string) error {
	raw, e := c.Request(ctx, auth, "POST", "/api/v1/verification-runners/"+auth.Runner+"/report", body, 4096)
	if e != nil {
		return e
	}
	m, e := Closed(raw, "iid status")
	if e != nil || m["iid"] != iid || m["status"] != "stored" {
		return ErrRefused
	}
	return nil
}

func CoreWorkResponse(raw []byte) (string, error) {
	v, e := core.ParseCanonical(raw)
	if e != nil {
		return "", ErrRefused
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return "", ErrRefused
	}
	v, ok = m["work_jws"]
	if !ok {
		return "", ErrRefused
	}
	if v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 64<<10 {
		return "", ErrRefused
	}
	return s, nil
}
