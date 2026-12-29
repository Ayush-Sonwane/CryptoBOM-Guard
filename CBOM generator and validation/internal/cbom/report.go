package cbom

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// GenerateValidationReport builds a complete ValidationReport combining input statistics,
// merge conflicts, ownership warnings, schema validation results, and timing metadata.
func GenerateValidationReport(
	runID string,
	mode string,
	targetFile string,
	inputCounts map[string]int,
	mergeRes *MergeResult,
	ownershipRes *OwnershipResult,
	extraWarnings []ValidationIssue,
	valRes ValidationResult,
	duration time.Duration,
	now time.Time,
) ValidationReport {
	countsCopy := make(map[string]int, len(inputCounts))
	totalInput := 0
	for k, v := range inputCounts {
		countsCopy[k] = v
		totalInput += v
	}

	var warnings []ValidationIssue
	warnings = append(warnings, extraWarnings...)
	if mergeRes != nil {
		warnings = append(warnings, mergeRes.Warnings...)
	}
	if ownershipRes != nil {
		warnings = append(warnings, ownershipRes.Warnings...)
	}
	warnings = append(warnings, valRes.Warnings...)

	var allErrors []ValidationIssue
	allErrors = append(allErrors, valRes.SchemaErrors...)
	allErrors = append(allErrors, valRes.SemanticErrors...)

	schemaChecksum := ""
	for _, cs := range valRes.SchemaChecksums {
		if cs.Name == bomSchemaFile {
			schemaChecksum = cs.SHA256
			break
		}
	}

	dupes := 0
	uniqueFindings := 0
	var conflicts []MergeConflict
	if mergeRes != nil {
		dupes = mergeRes.DuplicatesRemoved
		uniqueFindings = len(mergeRes.Findings)
		conflicts = mergeRes.Conflicts
	}

	unmappedAssets := valRes.UnmappedAssetCount
	if ownershipRes != nil {
		unmappedAssets = ownershipRes.UnmappedAssetCount
	}

	// Ensure deterministic non-nil slices in JSON output.
	if valRes.SchemaErrors == nil {
		valRes.SchemaErrors = []ValidationIssue{}
	}
	if valRes.SemanticErrors == nil {
		valRes.SemanticErrors = []ValidationIssue{}
	}
	if warnings == nil {
		warnings = []ValidationIssue{}
	}
	if allErrors == nil {
		allErrors = []ValidationIssue{}
	}

	return ValidationReport{
		RunID:                    runID,
		ValidationTimestamp:      now.UTC().Format(time.RFC3339),
		Mode:                     mode,
		TargetFile:               targetFile,
		CycloneDXVersion:         CycloneDXSpecVersion,
		SchemaVersion:            valRes.SchemaVersion,
		SchemaChecksum:           schemaChecksum,
		SchemaChecksums:          valRes.SchemaChecksums,
		OverallStatus:            valRes.OverallStatus,
		SyntaxStatus:             valRes.SyntaxStatus,
		SchemaValidationStatus:   valRes.SchemaStatus,
		SemanticValidationStatus: valRes.SemanticStatus,
		CycloneDXCLIStatus:       valRes.CycloneDXCLIStatus,
		CycloneDXCLIDetail:       valRes.CycloneDXCLIDetail,
		InputCountsByScanner:     countsCopy,
		TotalInputFindings:       totalInput,
		DuplicatesRemoved:        dupes,
		UniqueFindings:           uniqueFindings,
		ExportedComponentCount:   valRes.ComponentCount,
		CryptographicAssetCount:  valRes.CryptoAssetCount,
		ServiceCount:             valRes.ServiceCount,
		DependencyCount:          valRes.DependencyCount,
		UnmappedAssetCount:       unmappedAssets,
		MergeConflictCount:       len(conflicts),
		MergeConflicts:           conflicts,
		WarningCount:             len(warnings),
		ErrorCount:               len(allErrors),
		SchemaErrors:             valRes.SchemaErrors,
		SemanticErrors:           valRes.SemanticErrors,
		Warnings:                 warnings,
		Errors:                   allErrors,
		ExecutionDurationMS:      duration.Milliseconds(),
	}
}

// BuildSummary generates the dashboard-consumable summary.json structure without inventing
// risk scores or quantum readiness values.
func BuildSummary(
	runID string,
	cbomPath string,
	findings []Finding,
	cbomDoc *CBOM,
	ownershipRes OwnershipResult,
	report ValidationReport,
	now time.Time,
) Summary {
	findingsBySource := make(map[string]int)
	algsByCategory := make(map[string]map[string]int)
	riskDist := make(map[string]int)
	ownerMapping := make(map[string]int)
	remediationStatus := make(map[string]int)
	syntheticPresent := false

	for _, f := range findings {
		findingsBySource[f.Source]++

		cat := ClassifyAlgorithmCategory(f.Algorithm)
		if _, ok := algsByCategory[cat]; !ok {
			algsByCategory[cat] = make(map[string]int)
		}
		algsByCategory[cat][f.Algorithm]++

		if f.Risk != "" {
			riskDist[f.Risk]++
		}
		owner := strings.TrimSpace(f.Owner)
		if owner == "" {
			owner = OwnerUnmapped
		}
		ownerMapping[owner]++

		if f.RemediationStatus != "" {
			remediationStatus[f.RemediationStatus]++
		} else {
			remediationStatus["unspecified"]++
		}
		if f.Synthetic {
			syntheticPresent = true
		}
	}

	var deps []Dependency
	if cbomDoc != nil {
		deps = cbomDoc.Dependencies
	}
	if deps == nil {
		deps = []Dependency{}
	}
	tier0 := ownershipRes.Tier0Refs
	if tier0 == nil {
		tier0 = []string{}
	}

	var riskOut map[string]int
	riskNote := "No risk scores supplied; Member 2 Risk Engine output was not included in this run."
	if len(riskDist) > 0 {
		riskOut = riskDist
		riskNote = "Risk distribution reflects values supplied by Member 2 Risk Engine / input findings without recalculation."
	}

	return Summary{
		RunID:                runID,
		GeneratedAt:          now.UTC().Format(time.RFC3339),
		CycloneDXVersion:     CycloneDXSpecVersion,
		CBOMPath:             cbomPath,
		ValidationStatus:     report.OverallStatus,
		SchemaStatus:         report.SchemaValidationStatus,
		SemanticStatus:       report.SemanticValidationStatus,
		TotalInputFindings:   report.TotalInputFindings,
		DuplicatesRemoved:    report.DuplicatesRemoved,
		UniqueFindings:       report.UniqueFindings,
		UniqueCryptoAssets:   report.CryptographicAssetCount,
		ExportedComponents:   report.ExportedComponentCount,
		ServiceCount:         report.ServiceCount,
		DependencyCount:      report.DependencyCount,
		FindingsBySource:     findingsBySource,
		AlgorithmsByCategory: algsByCategory,
		RiskDistribution:     riskOut,
		OwnerMapping:         ownerMapping,
		UnmappedAssetCount:   report.UnmappedAssetCount,
		Tier0AssetRefs:       tier0,
		Dependencies:         deps,
		RemediationStatus:    remediationStatus,
		WarningCount:         report.WarningCount,
		ErrorCount:           report.ErrorCount,
		SyntheticDataPresent: syntheticPresent,
		RiskEngineNote:       riskNote,
	}
}

// FormatValidationLog renders a human-readable structured audit log for validation.log.
func FormatValidationLog(report ValidationReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== CryptoBOM-Guard CBOM Validation Log ===\n")
	fmt.Fprintf(&b, "Timestamp:             %s\n", report.ValidationTimestamp)
	fmt.Fprintf(&b, "Run ID:                %s\n", firstNonEmpty(report.RunID, "(unspecified)"))
	fmt.Fprintf(&b, "Mode:                  %s\n", report.Mode)
	fmt.Fprintf(&b, "Target File:           %s\n", report.TargetFile)
	fmt.Fprintf(&b, "CycloneDX Version:     %s\n", report.CycloneDXVersion)
	fmt.Fprintf(&b, "Schema Checksum:       %s\n", firstNonEmpty(report.SchemaChecksum, "(unavailable)"))
	fmt.Fprintf(&b, "Overall Status:        %s\n", report.OverallStatus)
	fmt.Fprintf(&b, "Syntax Status:         %s\n", report.SyntaxStatus)
	fmt.Fprintf(&b, "Schema Status:         %s\n", report.SchemaValidationStatus)
	fmt.Fprintf(&b, "Semantic Status:       %s\n", report.SemanticValidationStatus)
	fmt.Fprintf(&b, "CycloneDX CLI Status:  %s\n", report.CycloneDXCLIStatus)
	if report.CycloneDXCLIDetail != "" {
		fmt.Fprintf(&b, "CycloneDX CLI Detail:  %s\n", report.CycloneDXCLIDetail)
	}
	fmt.Fprintf(&b, "Duration:              %d ms\n", report.ExecutionDurationMS)
	fmt.Fprintf(&b, "\n--- Counts ---\n")
	sources := make([]string, 0, len(report.InputCountsByScanner))
	for k := range report.InputCountsByScanner {
		sources = append(sources, k)
	}
	sort.Strings(sources)
	for _, s := range sources {
		fmt.Fprintf(&b, "Input [%s]: %d\n", s, report.InputCountsByScanner[s])
	}
	fmt.Fprintf(&b, "Total Input Findings:  %d\n", report.TotalInputFindings)
	fmt.Fprintf(&b, "Duplicates Removed:    %d\n", report.DuplicatesRemoved)
	fmt.Fprintf(&b, "Unique Findings:       %d\n", report.UniqueFindings)
	fmt.Fprintf(&b, "Exported Components:   %d\n", report.ExportedComponentCount)
	fmt.Fprintf(&b, "Cryptographic Assets:  %d\n", report.CryptographicAssetCount)
	fmt.Fprintf(&b, "Services:              %d\n", report.ServiceCount)
	fmt.Fprintf(&b, "Dependencies:          %d\n", report.DependencyCount)
	fmt.Fprintf(&b, "Unmapped Assets:       %d\n", report.UnmappedAssetCount)
	fmt.Fprintf(&b, "Merge Conflicts:       %d\n", report.MergeConflictCount)
	fmt.Fprintf(&b, "Warnings:              %d\n", report.WarningCount)
	fmt.Fprintf(&b, "Errors:                %d\n", report.ErrorCount)

	if len(report.SchemaErrors) > 0 {
		fmt.Fprintf(&b, "\n--- Schema Validation Errors (%d) ---\n", len(report.SchemaErrors))
		for _, e := range report.SchemaErrors {
			fmt.Fprintf(&b, "[ERROR][%s][%s] %s: %s\n", e.Category, e.Code, e.Path, e.Message)
		}
	}
	if len(report.SemanticErrors) > 0 {
		fmt.Fprintf(&b, "\n--- Semantic Validation Errors (%d) ---\n", len(report.SemanticErrors))
		for _, e := range report.SemanticErrors {
			fmt.Fprintf(&b, "[ERROR][%s][%s] %s: %s\n", e.Category, e.Code, e.Path, e.Message)
		}
	}
	if len(report.Warnings) > 0 {
		fmt.Fprintf(&b, "\n--- Warnings (%d) ---\n", len(report.Warnings))
		for _, w := range report.Warnings {
			fmt.Fprintf(&b, "[WARN][%s][%s] %s: %s\n", w.Category, w.Code, w.Path, w.Message)
		}
	}
	return b.String()
}
