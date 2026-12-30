package cloudverification

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"time"

	"github.com/aidotmarket/aim-data-gateway/internal/wire"
	core "github.com/aidotmarket/aim-data-gateway/verification"
)

type ScanSource interface {
	RangeSource
	CheckMember(ctx context.Context, id string) error
}

type Commitments interface {
	LocatorCommitment() string
	ObjectID(core.Member) string
}

type CollectedCommitments struct {
	Commitments
	Digests map[string]string
}

func (c *CollectedCommitments) ObjectID(m core.Member) string {
	c.Digests[m.Identity] = hex.EncodeToString(m.SHA256[:])
	return c.Commitments.ObjectID(m)
}

type ScanParams struct {
	Deadline              time.Duration
	CensusBudgetBytes     int64
	ArchiveAllowanceBytes int64
	ConnectorType         string
	ConnectorVersion      string
	MaxMembers            int
	MaxReport             int
	ReceiptKeyID          string
	PrivateKey            ed25519.PrivateKey
	Now                   func() time.Time
}

func ScanPolicy(j wire.ScanJob, c *CollectedCommitments, deadline time.Duration, censusBudgetBytes, archiveAllowanceBytes int64) core.Policy {
	p := core.Policy{
		CanonicalizationVersion:   "python-json-sort-compact-v1",
		RowCountAlgorithmVersion:  "exact-v1",
		DistinctAlgorithmVersion:  "hll-sha256-v1",
		HistogramVersion:          "fixed-buckets-v1",
		NumericBucketVersion:      "fixed-buckets-v1",
		MinimumAggregateOccupancy: 10,
		LengthBounds:              []int{0, 1, 4, 8, 16, 32, 64, 128, 256},
		NumericBoundaries:         []float64{-1000, -100, -10, 0, 10, 100, 1000},
		MaxMemoryBytes:            core.MaxMemoryBytes,
		MaxRecordBytes:            16 << 20,
		MaxScalarBytes:            16 << 20,
		MaxColumns:                1000,
		MaxFactBytes:              32768,
		Deadline:                  deadline,
	}
	if c != nil {
		p.Commitments = c
	}
	if CensusJob(j) {
		p.ScanMode, p.BindingMethod = core.ContentCensusV1, "planned_read_commitment_v2"
		p.ContentReadBudgetBytes, p.ArchiveAllowanceBytes = censusBudgetBytes, archiveAllowanceBytes
		p.PlannedProcessedBytes = PlannedBytes(j)
		p.ArchiveCaps = core.ArchiveCaps{UncompressedBytes: 256 << 20, Entries: 10000, CompressionRatio: 1000}
		p.PatternVersions = []string{"email_v1", "phone_e164_or_separated_v1", "credential_v1", "licence_families_v1", "simhash64_5shingle_v1"}
	}
	b, _ := hex.DecodeString(j.Text("deterministic_seed"))
	copy(p.Seed[:], b)
	return p
}

func RunScan(ctx context.Context, j wire.ScanJob, src ScanSource, commitments Commitments, params ScanParams) ([]byte, error) {
	started := params.Now()
	c := &CollectedCommitments{Commitments: commitments, Digests: map[string]string{}}
	var e error
	if CensusJob(j) {
		e = HeadMembers(ctx, src)
	} else {
		for _, m := range src.Members() {
			e = src.CheckMember(ctx, m.Identity)
			if e != nil {
				break
			}
		}
	}
	variant := j.Envelope.Variant
	var document map[string]any
	var digests []string
	policy := ScanPolicy(j, c, params.Deadline, params.CensusBudgetBytes, params.ArchiveAllowanceBytes)
	if variant == "probe" {
		var result ProbeResult
		if e == nil {
			result, e = Probe(ctx, src, policy)
		}
		class := "large"
		var total int64
		for _, m := range src.Members() {
			total += m.Size
		}
		if total < 10000000 {
			class = "small"
		} else if total < 100000000 {
			class = "medium"
		}
		if result.EstimatedMaxInputTokens == 0 {
			result.EstimatedMaxInputTokens = 8192
		}
		document = map[string]any{
			"probe_id":            j.Text("probe_id"),
			"spec_id":             j.Text("spec_id"),
			"spec_hash":           j.Envelope.SpecHash,
			"nonce_echo":          j.Text("nonce"),
			"install_key_id":      params.ReceiptKeyID,
			"affected_file_ids":   []string{},
			"signature_algorithm": "Ed25519",
			"probe": map[string]any{
				"listing_id":         j.Text("listing_id"),
				"source_handle_id":   j.Text("source_handle_id"),
				"connector_type":     params.ConnectorType,
				"connector_version":  params.ConnectorVersion,
				"owner_consent":      true,
				"source_reachable":   e == nil,
				"objects_discovered": len(src.Members()),
				"size_class":         class,
				"supported_capabilities": []string{
					"complete_traversal",
					"deterministic_object_order",
					"fixed_bucket_aggregates",
					"exact_or_declared_estimated_row_counts",
				},
				"estimated_max_input_tokens": result.EstimatedMaxInputTokens,
				"preview_requested":          j.Preview(),
			},
		}
		if CensusJob(j) && result.CensusPreflight != nil {
			document["probe"].(map[string]any)["census_preflight"] = result.CensusPreflight
		}
		if e != nil {
			document["probe"].(map[string]any)["refusal_reason"] = ErrorCode(e)
		}
	} else {
		var f core.Facts
		if e == nil {
			f, e = core.Scan(ctx, src, policy)
		}
		if e == nil {
			e = ctx.Err()
		}
		if e != nil {
			variant = "terminal"
			document = Terminal(j, ErrorCode(e), params.Now())
		} else {
			document = Report(j, f, started, params.Now())
			digests = make([]string, 0, len(src.Members()))
			for _, m := range src.Members() {
				if CensusJob(j) {
					break
				}
				digest := c.Digests[m.Identity]
				if !Hex64.MatchString(digest) {
					return nil, ErrRefused
				}
				digests = append(digests, digest)
			}
		}
	}
	return EncodeReport(params.PrivateKey, j, variant, document, digests, params.MaxMembers, params.MaxReport)
}
