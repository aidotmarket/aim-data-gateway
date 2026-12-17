package cloudflareverification

import (
	"context"
	"time"

	cv "github.com/aidotmarket/aim-data-gateway/internal/cloudverification"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

type Handler struct {
	Config Config
	Now    func() time.Time
}

func (h Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

type collectedCommitments = cv.CollectedCommitments

func scanPolicy(j wire.ScanJob, c *collectedCommitments) core.Policy {
	return cv.ScanPolicy(j, c, CF_VERIFY_DEADLINE_SECONDS*time.Second, censusR1BudgetBytes, censusR1ArchiveAllowanceBytes)
}

func (h Handler) scan(ctx context.Context, s *Secret, j wire.ScanJob, src *Source) ([]byte, error) {
	return cv.RunScan(ctx, j, src, Commitments{Bucket: h.Config.Bucket, ManifestHash: j.Text("manifest_hash"), Key: s.Commitment}, cv.ScanParams{
		Deadline:              CF_VERIFY_DEADLINE_SECONDS * time.Second,
		CensusBudgetBytes:     censusR1BudgetBytes,
		ArchiveAllowanceBytes: censusR1ArchiveAllowanceBytes,
		ConnectorType:         "r2_verifier",
		ConnectorVersion:      "r2_verifier-v1",
		MaxMembers:            MaxMembers,
		MaxReport:             MaxReport,
		ReceiptKeyID:          s.Receipt,
		PrivateKey:            s.Private,
		Now:                   h.now,
	})
}

func encodeReport(s *Secret, j wire.ScanJob, variant string, d map[string]any, digests []string) ([]byte, error) {
	return cv.EncodeReport(s.Private, j, variant, d, digests, MaxMembers, MaxReport)
}
