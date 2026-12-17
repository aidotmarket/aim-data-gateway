package cloudflareverification

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"embed"
	"net/http"
	"time"

	cv "github.com/aidotmarket/aim-data-gateway/internal/cloudverification"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

const (
	ISRG_ROOT_X1_SPKI_SHA256      = cv.ISRG_ROOT_X1_SPKI_SHA256
	ISRG_ROOT_X2_SPKI_SHA256      = cv.ISRG_ROOT_X2_SPKI_SHA256
	ISRG_ROOT_YE_SPKI_SHA256      = cv.ISRG_ROOT_YE_SPKI_SHA256
	ISRG_ROOT_YR_SPKI_SHA256      = cv.ISRG_ROOT_YR_SPKI_SHA256
	ScannerVersion                = "0.2.0"
	censusR1BudgetBytes           = core.CensusR1CloudflareBudgetBytes
	censusR1ArchiveAllowanceBytes = core.CensusR1ArchiveAllowanceBytes
)

var (
	ErrTLSPin              = cv.ErrTLSPin
	ErrRegistrationRefused = cv.ErrRegistrationRefused
	identifier             = cv.Identifier
	uuid                   = cv.UUID
	hex64                  = cv.Hex64
	randomToken            = cv.RandomToken
	closed                 = cv.Closed
	utc                    = cv.UTC
	tableFormat            = cv.TableFormat
	censusJob              = cv.CensusJob
	plannedBytes           = cv.PlannedBytes
	terminal               = cv.Terminal
)

var workProfile = cv.WorkProfile{
	SourceKind:        "r2_listing",
	ConnectorType:     "r2_verifier",
	ConnectorVersion:  "r2_verifier-v1",
	MinMinor:          2,
	CensusBudgetBytes: censusR1BudgetBytes,
}

func VerifyWork(token string, keys map[string]ed25519.PublicKey, gateway, runner, version string, now time.Time) (wire.ScanJob, error) {
	return cv.VerifyWork(token, keys, gateway, runner, version, now, workProfile)
}

//go:embed roots/*.pem
var rootFiles embed.FS

func MarketplaceClient(audits ...Audit) *http.Client {
	roots := x509.NewCertPool()
	files, _ := rootFiles.ReadDir("roots")
	for _, f := range files {
		b, _ := rootFiles.ReadFile("roots/" + f.Name())
		roots.AppendCertsFromPEM(b)
	}
	return cv.MarketplaceClient(roots, audits...)
}

type Backend interface {
	Register(context.Context, []byte) (RegistrationAck, error)
	Work(context.Context, *Secret) (string, error)
	Snapshot(context.Context, *Secret, string) (string, error)
	Report(context.Context, *Secret, []byte, string) error
}

type HTTPBackend struct {
	Client *http.Client
	Config Config
	Now    func() time.Time
}

func (b HTTPBackend) httpClient() cv.HTTPClient {
	return cv.HTTPClient{Client: b.Client, APIBaseURL: APIBaseURL, MaxReport: MaxReport, CheckRegistrationRefused: true, Now: b.Now}
}
func (b HTTPBackend) auth(s *Secret) *cv.HTTPAuth {
	return &cv.HTTPAuth{
		Private: s.Private,
		Runner:  s.Runner,
		Receipt: s.Receipt,
		Claims: map[string]any{
			"kind":            "cloudflare",
			"connection_id":   b.Config.Connection,
			"scanner_version": b.Config.Version,
			"release_id":      b.Config.Release,
			"binary_sha256":   b.Config.Binary,
			"worker_identity": b.Config.Worker,
		},
	}
}
func (b HTTPBackend) Register(ctx context.Context, body []byte) (RegistrationAck, error) {
	return b.httpClient().Register(ctx, body)
}
func (b HTTPBackend) Work(ctx context.Context, s *Secret) (string, error) {
	return b.httpClient().Work(ctx, b.auth(s))
}
func (b HTTPBackend) Snapshot(ctx context.Context, s *Secret, hash string) (string, error) {
	return b.httpClient().Snapshot(ctx, b.auth(s), hash)
}
func (b HTTPBackend) Report(ctx context.Context, s *Secret, body []byte, iid string) error {
	return b.httpClient().Report(ctx, b.auth(s), body, iid)
}
