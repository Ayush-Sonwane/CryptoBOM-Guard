package cbom

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// RunGenerate executes the complete end-to-end CBOM pipeline:
//  1. Load inputs strictly (AST, Binary, TLS, Scored, optional Assets)
//  2. Normalize, deduplicate, and check run ID consistency
//  3. Map assets to ownership & Tier-0 metadata
//  4. Build dependency graph (components, services, dependencies)
//  5. Generate CycloneDX 1.6 JSON document
//  6. Validate (JSON syntax, official offline schema, semantics, refs, reconciliation)
//  7. Write validation_report.json, validation.log, summary.json (even on failure when writable)
//  8. Atomically write cbom.json ONLY if validation passes (or if explicitly unvalidated)
//     so a previously valid CBOM is never overwritten by an invalid export.
func RunGenerate(opts GenerateOptions) (PipelineResult, error) {
	start := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	inputCounts := make(map[string]int)
	var extraWarnings []ValidationIssue
	var inputErrors []ValidationIssue

	recordInputErr := func(code, path string, err error) {
		inputErrors = append(inputErrors, ValidationIssue{
			Category: "input",
			Severity: "error",
			Code:     code,
			Path:     path,
			Message:  err.Error(),
		})
	}

	failWithReport := func(runID string, mergeRes *MergeResult, ownRes *OwnershipResult, cause error) (PipelineResult, error) {
		valRes := ValidationResult{
			OverallStatus:      StatusFail,
			SyntaxStatus:       StatusUnavailable,
			SchemaStatus:       StatusUnavailable,
			SemanticStatus:     StatusFail,
			CycloneDXCLIStatus: StatusSkipped,
			SchemaVersion:      CycloneDXSpecVersion,
			SchemaErrors:       []ValidationIssue{},
			SemanticErrors:     inputErrors,
			Warnings:           []ValidationIssue{},
		}
		report := GenerateValidationReport(runID, "generate", opts.OutputPath, inputCounts, mergeRes, ownRes, extraWarnings, valRes, time.Since(start), now)
		writeAuxiliaryReports(opts.ReportPath, opts.LogPath, "", report, nil)
		return PipelineResult{Report: report}, cause
	}

	if opts.RequireAllSources {
		var missing []string
		if opts.ASTPath == "" {
			missing = append(missing, "--ast")
		}
		if opts.BinaryPath == "" {
			missing = append(missing, "--binary")
		}
		if opts.TLSPath == "" {
			missing = append(missing, "--tls")
		}
		if len(missing) > 0 {
			err := fmt.Errorf("--require-all-sources requires %v to be supplied", missing)
			recordInputErr("MISSING_REQUIRED_SOURCE", "cli", err)
			return failWithReport(opts.RunID, nil, nil, err)
		}
	}

	var lists [][]Finding
	loadOne := func(label, path string) {
		if path == "" {
			return
		}
		findings, meta, err := LoadFindings(path, label)
		if err != nil {
			recordInputErr("INPUT_LOAD_FAILED", path, err)
			return
		}
		inputCounts[label] = meta.Count
		extraWarnings = append(extraWarnings, meta.Warnings...)
		lists = append(lists, findings)
	}

	// Load scored findings first so risk metadata populates cleanly during merge.
	loadOne("scored", opts.ScoredPath)
	loadOne("ast", opts.ASTPath)
	loadOne("binary", opts.BinaryPath)
	loadOne("tls", opts.TLSPath)

	var inventory *AssetInventory
	if opts.AssetsPath != "" {
		inv, err := LoadAssetInventory(opts.AssetsPath)
		if err != nil {
			recordInputErr("ASSETS_LOAD_FAILED", opts.AssetsPath, err)
		} else {
			inventory = inv
			if inventory.RunID != "" && opts.RunID != "" && inventory.RunID != opts.RunID {
				recordInputErr("ASSETS_RUN_ID_MISMATCH", opts.AssetsPath,
					fmt.Errorf("assets.json run_id %q does not match --run-id %q", inventory.RunID, opts.RunID))
			}
		}
	}

	if len(inputErrors) > 0 {
		return failWithReport(opts.RunID, nil, nil, fmt.Errorf("input loading failed: %s", inputErrors[0].Message))
	}

	mergeRes, err := MergeFindings(opts.RunID, lists...)
	if err != nil {
		recordInputErr("MERGE_FAILED", "$", err)
		return failWithReport(opts.RunID, &mergeRes, nil, err)
	}
	runID := mergeRes.ResolvedRunID

	ownershipRes := MapAssets(mergeRes.Findings, inventory)
	graph := BuildDependencies(mergeRes.Findings, inventory)
	extraWarnings = append(extraWarnings, graph.Warnings...)

	cbomDoc, err := GenerateCBOM(mergeRes.Findings, graph, runID, now)
	if err != nil {
		recordInputErr("GENERATION_FAILED", "$", err)
		return failWithReport(runID, &mergeRes, &ownershipRes, err)
	}

	rawCBOM, err := json.MarshalIndent(cbomDoc, "", "  ")
	if err != nil {
		recordInputErr("MARSHAL_FAILED", "$", err)
		return failWithReport(runID, &mergeRes, &ownershipRes, err)
	}
	rawCBOM = append(rawCBOM, '\n')

	var valRes ValidationResult
	if opts.Validate {
		expected := &ExpectedCounts{
			ExpectedRunID:  runID,
			UniqueFindings: len(mergeRes.Findings),
			CryptoAssets:   len(mergeRes.Findings),
			Components:     len(cbomDoc.Components),
			Services:       len(cbomDoc.Services),
			UnmappedAssets: ownershipRes.UnmappedAssetCount,
		}
		valRes = ValidateCBOM(rawCBOM, opts.SchemaDir, expected, opts.Strict, opts.CheckCycloneDXCLI)
	} else {
		valRes = ValidationResult{
			OverallStatus:      StatusSkipped,
			SyntaxStatus:       StatusPass,
			SchemaStatus:       StatusSkipped,
			SemanticStatus:     StatusSkipped,
			CycloneDXCLIStatus: StatusSkipped,
			SchemaVersion:      CycloneDXSpecVersion,
			SchemaErrors:       []ValidationIssue{},
			SemanticErrors:     []ValidationIssue{},
			Warnings: []ValidationIssue{{
				Category: "schema",
				Severity: "warning",
				Code:     "VALIDATION_SKIPPED",
				Path:     "$",
				Message:  "validation was explicitly disabled via --validate=false; document is NOT verified",
			}},
			ComponentCount:     len(cbomDoc.Components),
			CryptoAssetCount:   len(mergeRes.Findings),
			ServiceCount:       len(cbomDoc.Services),
			DependencyCount:    len(cbomDoc.Dependencies),
			UnmappedAssetCount: ownershipRes.UnmappedAssetCount,
		}
	}

	report := GenerateValidationReport(
		runID,
		"generate",
		opts.OutputPath,
		inputCounts,
		&mergeRes,
		&ownershipRes,
		extraWarnings,
		valRes,
		time.Since(start),
		now,
	)

	summary := BuildSummary(runID, opts.OutputPath, mergeRes.Findings, &cbomDoc, ownershipRes, report, now)

	// In strict mode, warnings produced during merge/ownership also fail overall status.
	if opts.Strict && report.WarningCount > 0 && report.OverallStatus == StatusPass {
		report.OverallStatus = StatusFail
		summary.ValidationStatus = StatusFail
	}

	// Only write cbom.json if validation did NOT fail.
	// This preserves any previously valid CBOM when generation or validation fails.
	var writeErr error
	if opts.OutputPath != "" && report.OverallStatus != StatusFail {
		writeErr = WriteAtomic(opts.OutputPath, rawCBOM)
		if writeErr != nil {
			report.OverallStatus = StatusFail
			summary.ValidationStatus = StatusFail
			report.Errors = append(report.Errors, ValidationIssue{
				Category: "output",
				Severity: "error",
				Code:     "CBOM_WRITE_FAILED",
				Path:     opts.OutputPath,
				Message:  writeErr.Error(),
			})
			report.ErrorCount = len(report.Errors)
		}
	}

	writeAuxiliaryReports(opts.ReportPath, opts.LogPath, opts.SummaryPath, report, &summary)

	result := PipelineResult{
		CBOM:    &cbomDoc,
		Report:  report,
		Summary: &summary,
	}
	if writeErr != nil {
		return result, writeErr
	}
	if report.OverallStatus == StatusFail {
		return result, fmt.Errorf("CBOM validation failed (%d error(s), %d warning(s))", report.ErrorCount, report.WarningCount)
	}
	return result, nil
}

// RunValidateOnly validates an existing CBOM file without modifying or regenerating it.
func RunValidateOnly(opts ValidateOptions) (PipelineResult, error) {
	start := time.Now()
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	var expected *ExpectedCounts
	if opts.ExpectedRunID != "" {
		expected = &ExpectedCounts{ExpectedRunID: opts.ExpectedRunID}
	}

	valRes, _ := ValidateCBOMFile(opts.CBOMPath, opts.SchemaDir, expected, opts.Strict, opts.CheckCycloneDXCLI)
	runID := opts.ExpectedRunID
	if runID == "" && len(valRes.DetectedRunIDs) == 1 {
		runID = valRes.DetectedRunIDs[0]
	}

	report := GenerateValidationReport(
		runID,
		"validate-only",
		opts.CBOMPath,
		map[string]int{},
		nil,
		nil,
		nil,
		valRes,
		time.Since(start),
		now,
	)
	writeAuxiliaryReports(opts.ReportPath, opts.LogPath, "", report, nil)

	res := PipelineResult{Report: report}
	if report.OverallStatus != StatusPass {
		return res, fmt.Errorf("CBOM validation %s (%d error(s), %d warning(s))",
			report.OverallStatus, report.ErrorCount, report.WarningCount)
	}
	return res, nil
}

func writeAuxiliaryReports(reportPath, logPath, summaryPath string, report ValidationReport, summary *Summary) {
	if reportPath != "" {
		if _, err := ExportJSON(reportPath, report); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write validation report %q: %v\n", reportPath, err)
		}
	}
	if logPath != "" {
		if err := WriteAtomic(logPath, []byte(FormatValidationLog(report))); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write validation log %q: %v\n", logPath, err)
		}
	}
	if summaryPath != "" && summary != nil {
		if _, err := ExportJSON(summaryPath, summary); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write summary %q: %v\n", summaryPath, err)
		}
	}
}
