package awsverification

import (
	"context"

	cv "github.com/aidotmarket/aim-data-gateway/internal/cloudverification"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

const (
	probeFields  = cv.ProbeFields
	censusFields = cv.CensusFields
)

type preflightTotals = cv.PreflightTotals

var (
	verifyTLS      = cv.VerifyTLS
	signJWS        = cv.SignJWS
	report         = cv.Report
	receiptBinding = cv.ReceiptBinding
	signReceipt    = cv.SignReceipt
	errorCode      = cv.ErrorCode
	zipPreflight   = cv.ZipPreflight
)

func probe(ctx context.Context, src *Source, p core.Policy) (cv.ProbeResult, error) {
	return cv.Probe(ctx, src, p)
}

func preflight(ctx context.Context, src *Source, m core.Member, p core.Policy) cv.PreflightMember {
	return cv.Preflight(ctx, src, m, p)
}

func (b HTTPBackend) request(ctx context.Context, s *Secret, method, path string, body []byte, limit int) ([]byte, error) {
	var auth *cv.HTTPAuth
	if s != nil {
		auth = b.auth(s)
	}
	return b.httpClient().Request(ctx, auth, method, path, body, limit)
}
