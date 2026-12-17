package cloudverification

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

func Timestamp(t time.Time) string {
	t = t.UTC().Truncate(time.Microsecond)
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05Z")
	}
	return t.Format("2006-01-02T15:04:05.000000Z")
}

func Terminal(j wire.ScanJob, code string, at time.Time) map[string]any {
	d := map[string]any{}
	for _, k := range strings.Fields("verification_id listing_id source_handle_id spec_id spec_version connector_type connector_version") {
		d[k] = j.Payload[k]
	}
	d["spec_hash"], d["nonce_echo"], d["install_key_id"] = j.Envelope.SpecHash, j.Text("nonce"), j.ReceiptKeyID
	d["agent_version"], d["terminal_error_code"], d["completed_at_utc"], d["canonicalization_version"], d["signature_algorithm"] = j.ScannerVersion, code, Timestamp(at), "python-json-sort-compact-v1", "Ed25519"
	return d
}

func Report(j wire.ScanJob, f core.Facts, start, end time.Time) map[string]any {
	d := map[string]any{}
	for _, k := range strings.Fields("verification_id listing_id owner_authorization_id quote_id idempotency_key wire_manifest_version corpus_disclosure_version payment_disclosure_version accepted_at_utc requested_action source_handle_id spec_id spec_version connector_type connector_version depth_class row_count_algorithm_version histogram_version numeric_bucket_version canonicalization_version preview_requested") {
		d[k] = j.Payload[k]
	}
	d["spec_hash"], d["nonce_echo"], d["install_key_id"] = j.Envelope.SpecHash, j.Text("nonce"), j.ReceiptKeyID
	d["agent_version"], d["distinct_algorithm_version"], d["started_at_utc"], d["completed_at_utc"], d["duration_ms"], d["signature_algorithm"] = j.ScannerVersion, "hll-sha256-v1", Timestamp(start), Timestamp(end), end.Sub(start).Milliseconds(), "Ed25519"
	d["artifact_locator_commitment"], d["content_sha256"], d["coverage"], d["objects"], d["fingerprint_hash"], d["d6_description"] = f.LocatorCommitment, f.ContentSHA256, f.Coverage, f.Objects, f.FingerprintHash, j.D6
	if CensusJob(j) {
		for _, k := range strings.Fields("scan_mode planned_processed_bytes binding_method") {
			d[k] = j.Payload[k]
		}
		d["content_census"], d["unread_binding_sha256"] = f.ContentCensus, f.UnreadBindingSHA256
		if f.ContentCensus != nil {
			d["depth_class"] = f.ContentCensus.DepthClass
		}
	}
	return d
}

func ReceiptBinding(d map[string]any, variant string) map[string]any {
	binding := d
	if variant == "scan" {
		binding = map[string]any{}
		for _, k := range strings.Fields("spec_hash nonce_echo install_key_id artifact_locator_commitment content_sha256 started_at_utc completed_at_utc duration_ms coverage fingerprint_hash") {
			binding[k] = d[k]
		}
		if d["binding_method"] == "planned_read_commitment_v2" {
			for _, k := range strings.Fields("scan_mode binding_method planned_processed_bytes depth_class content_census unread_binding_sha256") {
				binding[k] = d[k]
			}
		}
	}
	return binding
}

func SignReceipt(d map[string]any, key ed25519.PrivateKey, variant string) error {
	binding := ReceiptBinding(d, variant)
	raw, e := core.Canonical(binding)
	if e != nil {
		return e
	}
	d["receipt_signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	return nil
}

func ReportBody(j wire.ScanJob, variant string, raw []byte) map[string]any {
	return map[string]any{
		"op":           "scan_report",
		"variant":      variant,
		"runner_id":    j.Envelope.RunnerID,
		"iid":          j.Envelope.IID,
		"document_b64": base64.RawURLEncoding.EncodeToString(raw),
	}
}

func ErrorCode(e error) string { return core.RefusalReason(e) }

func EncodeReport(key ed25519.PrivateKey, j wire.ScanJob, variant string, d map[string]any, digests []string, maxMembers, maxReport int) ([]byte, error) {
	if e := SignReceipt(d, key, variant); e != nil {
		return nil, e
	}
	raw, e := core.Canonical(d)
	if e != nil || len(raw) > wire.MaxScanDocument {
		return nil, ErrRefused
	}
	b := ReportBody(j, variant, raw)
	if variant == "scan" && !CensusJob(j) {
		if len(digests) == 0 || len(digests) > maxMembers {
			return nil, ErrRefused
		}
		b["member_sha256s"] = digests
	}
	raw, e = core.Canonical(b)
	if e != nil || len(raw) > maxReport {
		return nil, ErrRefused
	}
	return raw, nil
}
