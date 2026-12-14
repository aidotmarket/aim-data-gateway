package awsverification

import (
	"context"
	"time"

	cv "github.com/aidotmarket/aim-data-gateway/internal/cloudverification"
	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

type Audit = cv.Audit
type Logs = cv.Logs
type Handler struct {
	Config  Config
	Ledger  Ledger
	Store   SecretStore
	Backend Backend
	S3      S3
	Audit   Audit
	Now     func() time.Time
}

func (h Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}
func (h Handler) event(ctx context.Context, event, hash string) error {
	if h.Audit == nil || h.Audit.Event(ctx, event, hash) != nil {
		return ErrRefused
	}
	return nil
}
func (h Handler) Invoke(ctx context.Context) error {
	start := h.now()
	if e := h.Ledger.Observe(ctx, start); e != nil {
		return e
	}
	s, e := Bootstrap(ctx, h.Config, h.Ledger, h.Store, h.Backend, start)
	if e != nil {
		return ErrRefused
	}
	// Recover before every work request, including invocations with no new work.
	if e = h.recover(ctx, s); e != nil {
		return ErrRefused
	}
	pickup := h.now()
	token, e := h.Backend.Work(ctx, s)
	if e != nil {
		return ErrRefused
	}
	if token == "" {
		return nil
	}
	hash := wire.Digest([]byte(token))
	if e = h.event(ctx, "received", hash); e != nil {
		return e
	}
	if e = Rotate(ctx, h.Store, s, token, h.now()); e == nil {
		return h.event(ctx, "key_rotation", hash)
	}
	j, e := VerifyWork(token, s.keys(h.now()), s.Runner, s.Runner, h.Config.Version, h.now())
	if e != nil {
		h.event(ctx, "refused", hash)
		return ErrRefused
	}
	j.ScannerVersion, j.ReceiptKeyID = h.Config.Version, s.Receipt
	// Exact redelivery is answered from state, never opened again, even if expired.
	if r, ok, e := h.Ledger.record(ctx, j.Text("spec_id")); e != nil {
		h.event(ctx, "refused", hash)
		return e
	} else if ok {
		if r.Job.Token != token {
			h.event(ctx, "refused", hash)
			return ErrRefused
		}
		return h.event(ctx, "accepted", hash)
	}
	snapshot, e := h.Backend.Snapshot(ctx, s, j.Text("manifest_hash"))
	if e != nil {
		h.event(ctx, "refused", hash)
		return ErrRefused
	}
	objects, e := Snapshot(snapshot, s.keys(h.now()), j, h.Config)
	if e != nil {
		h.event(ctx, "refused", hash)
		return ErrRefused
	}
	src, e := NewSource(h.S3, h.Config.Bucket, objects)
	if e != nil {
		h.event(ctx, "refused", hash)
		return ErrRefused
	}
	// Revalidate freshness after the bounded snapshot fetch; no expiry crossing.
	if _, e = VerifyWork(token, s.keys(h.now()), s.Runner, s.Runner, h.Config.Version, h.now()); e != nil {
		h.event(ctx, "refused", hash)
		return ErrRefused
	}
	fresh, e := h.Ledger.Admit(ctx, j, h.now(), pickup)
	if e != nil {
		h.event(ctx, "refused", hash)
		return e
	}
	if !fresh {
		return h.event(ctx, "accepted", hash)
	}
	if e = h.event(ctx, "accepted", hash); e != nil {
		return e
	}
	r, ok, e := h.Ledger.record(ctx, j.Text("spec_id"))
	if e != nil || !ok {
		return ErrRefused
	}
	deadline := start.Add(AWS_VERIFY_DEADLINE_SECONDS * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Add(-30*time.Second).Before(deadline) {
		deadline = d.Add(-30 * time.Second)
	}
	scanCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	body, e := h.scan(scanCtx, s, j, src)
	if e != nil {
		return ErrRefused
	}
	if e = h.Ledger.Commit(ctx, r, body, h.now()); e != nil {
		return e
	}
	if e = h.event(ctx, "committed", hash); e != nil {
		return e
	}
	return h.recover(ctx, s)
}
func (h Handler) recover(ctx context.Context, s *Secret) error {
	c, exists, e := h.Ledger.clock(ctx)
	if e != nil || c.Last > h.now().Unix()+300 {
		return ErrRefused
	}
	if !exists || c.Active == "" {
		return nil
	}
	r, ok, e := h.Ledger.record(ctx, c.Active)
	if e != nil || !ok {
		return ErrRefused
	}
	if h.now().Unix() > r.Pickup+AWS_VERIFY_TERMINAL_DEADLINE_SECONDS {
		if e = h.event(ctx, "expired", r.Job.Envelope.SpecHash); e != nil {
			return e
		}
		return h.Ledger.Settle(ctx, r, h.now(), "expired")
	}
	if r.State != "committed" {
		if h.now().Unix() <= r.Pickup+1020 {
			return ErrRefused
		}
		// No committed outbox: interrupted traversal cannot resume under consent.
		if r.Job.Envelope.Variant == "probe" {
			if e = h.event(ctx, "interrupted", r.Job.Envelope.SpecHash); e != nil {
				return e
			}
			return h.Ledger.Settle(ctx, r, h.now(), "interrupted")
		}
		d := terminal(r.Job, "scanner_failure", h.now())
		body, e := encodeReport(s, r.Job, "terminal", d, nil)
		if e != nil {
			return e
		}
		if e = h.Ledger.Commit(ctx, r, body, h.now()); e != nil {
			return e
		}
		r, _, e = h.Ledger.record(ctx, c.Active)
		if e != nil {
			return e
		}
	}
	body, e := h.Ledger.Body(ctx, r, h.now())
	if e != nil {
		return e
	}
	// Loading multiple outbox chunks can cross the pickup deadline. Recheck
	// immediately before sending; backend intake independently enforces it too.
	if h.now().Unix() > r.Pickup+AWS_VERIFY_TERMINAL_DEADLINE_SECONDS {
		return ErrRefused
	}
	if e = h.Backend.Report(ctx, s, body, r.Job.Envelope.IID); e != nil {
		return ErrRefused
	}
	if e = h.event(ctx, "reported", r.Job.Envelope.SpecHash); e != nil {
		return e
	}
	return h.Ledger.Settle(ctx, r, h.now(), "reported")
}

type collectedCommitments = cv.CollectedCommitments

func scanPolicy(j wire.ScanJob, c *collectedCommitments) core.Policy {
	return cv.ScanPolicy(j, c, AWS_VERIFY_DEADLINE_SECONDS*time.Second, censusR1BudgetBytes, censusR1ArchiveAllowanceBytes)
}
func (h Handler) scan(ctx context.Context, s *Secret, j wire.ScanJob, src *Source) ([]byte, error) {
	return cv.RunScan(ctx, j, src, Commitments{Bucket: h.Config.Bucket, ManifestHash: j.Text("manifest_hash"), Key: s.Commitment}, cv.ScanParams{
		Deadline:              AWS_VERIFY_DEADLINE_SECONDS * time.Second,
		CensusBudgetBytes:     censusR1BudgetBytes,
		ArchiveAllowanceBytes: censusR1ArchiveAllowanceBytes,
		ConnectorType:         "aws_s3_verifier",
		ConnectorVersion:      "aws_s3_verifier-v1",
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
