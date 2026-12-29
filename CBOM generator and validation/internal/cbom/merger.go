package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type mergeKey struct {
	source     string
	asset      string
	algorithm  string
	hasKeySize bool
	keySize    int
	location   string
	service    string
	mode       string
	padding    string
	parameters string
	runID      string
}

func makeMergeKey(f Finding, includeSource bool) mergeKey {
	k := mergeKey{
		asset:      f.NormalizedAsset,
		algorithm:  f.Algorithm,
		location:   f.NormalizedLocation,
		service:    f.NormalizedService,
		mode:       f.NormalizedMode,
		padding:    f.NormalizedPadding,
		parameters: strings.TrimSpace(f.Parameters),
		runID:      strings.TrimSpace(f.RunID),
	}
	if includeSource {
		k.source = f.Source
	}
	if f.KeySize != nil {
		k.hasKeySize = true
		k.keySize = *f.KeySize
	}
	return k
}

// ComputeComponentRef builds a deterministic, collision-resistant CycloneDX bom-ref
// for a normalized cryptographic finding.
func ComputeComponentRef(f Finding) string {
	k := makeMergeKey(f, true)
	ks := "unknown"
	if k.hasKeySize {
		ks = strconv.Itoa(k.keySize)
	}
	payload := strings.Join([]string{
		k.runID,
		k.source,
		k.asset,
		k.algorithm,
		ks,
		k.mode,
		k.padding,
		k.parameters,
		k.location,
		k.service,
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	slug := slugify(f.Algorithm)
	if k.hasKeySize {
		slug = slug + "-" + ks
	}
	if slug == "" {
		slug = "asset"
	}
	return fmt.Sprintf("crypto-%s-%s", slug, hex.EncodeToString(sum[:6]))
}

func slugify(s string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// MergeFindings normalizes and deduplicates findings from one or more sources.
//
// Rules:
//   - Considers source, asset identity, algorithm, key size, location, service, mode,
//     padding, parameters, and run_id.
//   - Merges scored and unscored copies of the same finding (same source or generic
//     risk-engine source) without double counting.
//   - Preserves distinct services sharing the same endpoint IP:port.
//   - Selects highest confidence, preserves all original finding IDs and evidence
//     provenance, and records explicit conflicts when metadata differs.
//   - Rejects accidental merging of different run IDs.
func MergeFindings(expectedRunID string, lists ...[]Finding) (MergeResult, error) {
	result := MergeResult{
		Findings: make([]Finding, 0),
	}

	// Collect all distinct run IDs across all inputs before merging.
	runIDSet := make(map[string]bool)
	var normalizedAll []Finding
	for _, list := range lists {
		for _, raw := range list {
			result.InputCount++
			f := NormalizeFinding(raw)
			if f.RunID != "" {
				runIDSet[f.RunID] = true
			}
			normalizedAll = append(normalizedAll, f)
		}
	}
	result.RunIDs = sortedKeys(runIDSet)

	if len(result.RunIDs) > 1 {
		return result, fmt.Errorf("conflicting run_id values detected across inputs (%s); refusing to merge different scan runs",
			strings.Join(result.RunIDs, ", "))
	}
	if expectedRunID != "" {
		if len(result.RunIDs) == 1 && result.RunIDs[0] != expectedRunID {
			return result, fmt.Errorf("input run_id %q does not match --run-id %q", result.RunIDs[0], expectedRunID)
		}
		result.ResolvedRunID = expectedRunID
	} else if len(result.RunIDs) == 1 {
		result.ResolvedRunID = result.RunIDs[0]
	}

	indexExact := make(map[mergeKey]int)
	indexBase := make(map[mergeKey]int)

	for _, f := range normalizedAll {
		if result.ResolvedRunID != "" && f.RunID == "" {
			f.RunID = result.ResolvedRunID
		}
		exactKey := makeMergeKey(f, true)
		baseKey := makeMergeKey(f, false)

		idx, exists := indexExact[exactKey]
		if !exists {
			// Also merge scored copies whose source was labeled "risk-engine" or empty
			// with an existing unscored finding sharing the exact base key.
			if baseIdx, baseExists := indexBase[baseKey]; baseExists {
				existing := result.Findings[baseIdx]
				if isScoredAliasSource(f.Source) || isScoredAliasSource(existing.Source) {
					idx = baseIdx
					exists = true
				}
			}
		}

		if exists {
			result.DuplicatesRemoved++
			mergeInto(&result.Findings[idx], f, &result)
			continue
		}

		// Record new unique finding.
		f.ComponentBOMRef = ComputeComponentRef(f)
		sum := sha256.Sum256([]byte(f.ComponentBOMRef))
		f.MergeKeyHash = hex.EncodeToString(sum[:8])
		idx = len(result.Findings)
		result.Findings = append(result.Findings, f)
		indexExact[exactKey] = idx
		if _, hasBase := indexBase[baseKey]; !hasBase {
			indexBase[baseKey] = idx
		}
	}

	// Sort deterministically across all relevant fields.
	sort.Slice(result.Findings, func(i, j int) bool {
		a, b := result.Findings[i], result.Findings[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.NormalizedLocation != b.NormalizedLocation {
			return a.NormalizedLocation < b.NormalizedLocation
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		if a.NormalizedService != b.NormalizedService {
			return a.NormalizedService < b.NormalizedService
		}
		ka, kb := -1, -1
		if a.KeySize != nil {
			ka = *a.KeySize
		}
		if b.KeySize != nil {
			kb = *b.KeySize
		}
		if ka != kb {
			return ka < kb
		}
		if a.NormalizedMode != b.NormalizedMode {
			return a.NormalizedMode < b.NormalizedMode
		}
		if a.NormalizedPadding != b.NormalizedPadding {
			return a.NormalizedPadding < b.NormalizedPadding
		}
		if a.NormalizedAsset != b.NormalizedAsset {
			return a.NormalizedAsset < b.NormalizedAsset
		}
		return a.Parameters < b.Parameters
	})

	// Recompute deterministic bom-ref after merging so references are independent of input ordering.
	refUsed := make(map[string]int, len(result.Findings))
	for i := range result.Findings {
		f := &result.Findings[i]
		f.ID = fmt.Sprintf("F-%03d", i+1)
		baseRef := ComputeComponentRef(*f)
		// Guard against any hypothetical hash collision in bom-ref.
		if count, seen := refUsed[baseRef]; seen {
			refUsed[baseRef] = count + 1
			f.ComponentBOMRef = fmt.Sprintf("%s-%d", baseRef, count+1)
		} else {
			refUsed[baseRef] = 1
			f.ComponentBOMRef = baseRef
		}
		sum := sha256.Sum256([]byte(f.ComponentBOMRef))
		f.MergeKeyHash = hex.EncodeToString(sum[:8])
	}

	// Re-link any conflict FindingIDs by location if still blank, and emit warnings.
	for i := range result.Conflicts {
		c := &result.Conflicts[i]
		result.Warnings = append(result.Warnings, ValidationIssue{
			Category: "merge",
			Severity: "warning",
			Code:     "METADATA_CONFLICT",
			Path:     fmt.Sprintf("$.components[%s]", c.FindingID),
			Message: fmt.Sprintf("conflicting %s during merge: existing=%q incoming=%q kept=%q (%s)",
				c.Field, c.Existing, c.Incoming, c.Kept, c.Reason),
		})
	}

	return result, nil
}

func isScoredAliasSource(source string) bool {
	return source == "" || source == "risk-engine" || source == "scored"
}

func mergeInto(existing *Finding, incoming Finding, result *MergeResult) {
	label := firstNonEmpty(existing.ComponentBOMRef, existing.Algorithm+"@"+existing.NormalizedLocation)

	// Prefer concrete scanner source over generic "risk-engine" / "scored".
	if isScoredAliasSource(existing.Source) && !isScoredAliasSource(incoming.Source) {
		existing.Source = incoming.Source
	}
	for _, s := range incoming.Sources {
		if s != "" && !containsString(existing.Sources, s) {
			existing.Sources = append(existing.Sources, s)
		}
	}
	sort.Strings(existing.Sources)

	// Preserve all original finding IDs.
	for _, id := range incoming.OriginalIDs {
		if id != "" && !containsString(existing.OriginalIDs, id) {
			existing.OriginalIDs = append(existing.OriginalIDs, id)
		}
	}
	sort.Strings(existing.OriginalIDs)

	// Merge evidence occurrences uniquely.
	for _, occ := range incoming.EvidenceOccs {
		if !hasOccurrence(existing.EvidenceOccs, occ) {
			existing.EvidenceOccs = append(existing.EvidenceOccs, occ)
		}
	}
	for _, loc := range incoming.EvidenceLocations {
		if loc != "" && !containsString(existing.EvidenceLocations, loc) {
			existing.EvidenceLocations = append(existing.EvidenceLocations, loc)
		}
	}

	// Confidence: select highest available; report conflict if levels differ.
	if incoming.Confidence != "" && existing.Confidence != "" && incoming.Confidence != existing.Confidence {
		prevConf := existing.Confidence
		kept := prevConf
		if ConfidenceRank(incoming.Confidence) > ConfidenceRank(prevConf) {
			kept = incoming.Confidence
			existing.Confidence = incoming.Confidence
		}
		result.Conflicts = append(result.Conflicts, MergeConflict{
			FindingID: label,
			Field:     "confidence",
			Existing:  prevConf,
			Incoming:  incoming.Confidence,
			Kept:      kept,
			Reason:    "selected highest confidence",
		})
	} else if existing.Confidence == "" && incoming.Confidence != "" {
		existing.Confidence = incoming.Confidence
	}

	// Risk metadata: fill if absent, report conflict if both set and disagree.
	if incoming.Risk != "" {
		result.ScoredMergedCount++
		if existing.Risk == "" {
			existing.Risk = incoming.Risk
			existing.Reason = incoming.Reason
			existing.Replacement = incoming.Replacement
			existing.RiskSource = incoming.RiskSource
			existing.MergedFromScored = true
		} else if existing.Risk != incoming.Risk {
			result.Conflicts = append(result.Conflicts, MergeConflict{
				FindingID: label,
				Field:     "risk",
				Existing:  existing.Risk,
				Incoming:  incoming.Risk,
				Kept:      existing.Risk,
				Reason:    "retained first non-empty risk assessment",
			})
		}
	}
	if existing.RiskScore == nil && incoming.RiskScore != nil {
		existing.RiskScore = copyFloatPtr(incoming.RiskScore)
	}
	if existing.ReadinessScore == nil && incoming.ReadinessScore != nil {
		existing.ReadinessScore = copyFloatPtr(incoming.ReadinessScore)
	}
	if existing.Reason == "" && incoming.Reason != "" {
		existing.Reason = incoming.Reason
	}
	if existing.Replacement == "" && incoming.Replacement != "" {
		existing.Replacement = incoming.Replacement
	}

	// Optional enriched metadata.
	mergeStringField(&existing.Owner, incoming.Owner, "owner", label, result)
	mergeStringField(&existing.AssetID, incoming.AssetID, "asset_id", label, result)
	mergeStringField(&existing.AssetName, incoming.AssetName, "asset_name", label, result)
	mergeStringField(&existing.Application, incoming.Application, "application", label, result)
	mergeStringField(&existing.Environment, incoming.Environment, "environment", label, result)
	mergeStringField(&existing.Criticality, incoming.Criticality, "criticality", label, result)
	mergeStringField(&existing.RemediationStatus, incoming.RemediationStatus, "remediation_status", label, result)

	if existing.Tier0 == nil && incoming.Tier0 != nil {
		existing.Tier0 = copyBoolPtr(incoming.Tier0)
	}
	if existing.OID == "" && incoming.OID != "" {
		existing.OID = incoming.OID
	}
	if existing.Curve == "" && incoming.Curve != "" {
		existing.Curve = incoming.Curve
	}
	if existing.Certificate == nil && incoming.Certificate != nil {
		c := *incoming.Certificate
		existing.Certificate = &c
	}
	if existing.CryptoMaterial == nil && incoming.CryptoMaterial != nil {
		m := *incoming.CryptoMaterial
		existing.CryptoMaterial = &m
	}
	if incoming.Synthetic {
		existing.Synthetic = true
	}
	for _, d := range incoming.Dependencies {
		if d != "" && !containsString(existing.Dependencies, d) {
			existing.Dependencies = append(existing.Dependencies, d)
		}
	}
	sort.Strings(existing.Dependencies)
	existing.NormalizedAsset = strings.TrimSpace(firstNonEmpty(existing.AssetID, existing.AssetName))
}

func mergeStringField(dst *string, incoming, fieldName, label string, result *MergeResult) {
	in := strings.TrimSpace(incoming)
	if in == "" {
		return
	}
	if strings.TrimSpace(*dst) == "" {
		*dst = in
		return
	}
	if *dst != in {
		result.Conflicts = append(result.Conflicts, MergeConflict{
			FindingID: label,
			Field:     fieldName,
			Existing:  *dst,
			Incoming:  in,
			Kept:      *dst,
			Reason:    "retained first non-empty value",
		})
	}
}

func hasOccurrence(list []Occurrence, candidate Occurrence) bool {
	for _, existing := range list {
		if existing.Location != candidate.Location ||
			existing.Symbol != candidate.Symbol ||
			existing.AdditionalContext != candidate.AdditionalContext {
			continue
		}
		if (existing.Line == nil) != (candidate.Line == nil) {
			continue
		}
		if existing.Line != nil && *existing.Line != *candidate.Line {
			continue
		}
		if (existing.Offset == nil) != (candidate.Offset == nil) {
			continue
		}
		if existing.Offset != nil && *existing.Offset != *candidate.Offset {
			continue
		}
		return true
	}
	return false
}
