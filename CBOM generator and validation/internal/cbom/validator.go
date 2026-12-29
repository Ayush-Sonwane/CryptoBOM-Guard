package cbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

const (
	bomSchemaFile  = "bom-1.6.schema.json"
	spdxSchemaFile = "spdx.schema.json"
	jsfSchemaFile  = "jsf-0.82.schema.json"

	bomSchemaURI  = "http://cyclonedx.org/schema/bom-1.6.schema.json"
	spdxSchemaURI = "http://cyclonedx.org/schema/spdx.schema.json"
	jsfSchemaURI  = "http://cyclonedx.org/schema/jsf-0.82.schema.json"
)

var (
	uuidURNRe = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidateCBOM performs complete offline validation of a CycloneDX 1.6 JSON byte slice:
//   - A. JSON syntax validation
//   - B. Official CycloneDX 1.6 JSON Schema validation (bundled locally; remote refs blocked)
//   - C. Project-specific semantic validation
//   - D. Dependency reference integrity (no dangling refs, no self-dependencies)
//   - E. Duplicate bom-ref detection
//   - F. Run ID consistency check (when expected run ID provided)
//   - G. Required project metadata checks
//   - H. Finding and export count reconciliation (when expected counts provided)
//
// Official schema errors are kept strictly separate from semantic errors and warnings.
// Validation never reports PASS when validation is unavailable, skipped, or incomplete.
func ValidateCBOM(data []byte, schemaDir string, expected *ExpectedCounts, strict bool, checkCLI bool) ValidationResult {
	res := ValidationResult{
		OverallStatus:      StatusFail,
		SyntaxStatus:       StatusFail,
		SchemaStatus:       StatusUnavailable,
		SemanticStatus:     StatusFail,
		CycloneDXCLIStatus: StatusSkipped,
		SchemaVersion:      CycloneDXSpecVersion,
		SchemaErrors:       []ValidationIssue{},
		SemanticErrors:     []ValidationIssue{},
		Warnings:           []ValidationIssue{},
	}

	// Stage A: JSON syntax validation.
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "syntax",
			Severity: "error",
			Code:     "EMPTY_JSON",
			Path:     "$",
			Message:  "CBOM JSON document is empty",
		})
		return res
	}
	var genericDoc interface{}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&genericDoc); err != nil {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "syntax",
			Severity: "error",
			Code:     "INVALID_JSON_SYNTAX",
			Path:     "$",
			Message:  fmt.Sprintf("invalid JSON syntax: %v", err),
		})
		return res
	}
	if err := ensureEOF(dec); err != nil {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "syntax",
			Severity: "error",
			Code:     "TRAILING_JSON_DATA",
			Path:     "$",
			Message:  fmt.Sprintf("unexpected trailing content after JSON root: %v", err),
		})
		return res
	}
	if _, ok := genericDoc.(map[string]interface{}); !ok {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "syntax",
			Severity: "error",
			Code:     "INVALID_JSON_ROOT",
			Path:     "$",
			Message:  "CBOM root must be a JSON object",
		})
		return res
	}
	res.SyntaxStatus = StatusPass

	// Stage B: Official CycloneDX 1.6 JSON Schema validation (offline, local $ref only).
	resolvedDir, err := resolveSchemaDir(schemaDir)
	if err != nil {
		res.SchemaStatus = StatusUnavailable
		res.SchemaErrors = append(res.SchemaErrors, ValidationIssue{
			Category: "schema",
			Severity: "error",
			Code:     "SCHEMA_UNAVAILABLE",
			Path:     "$schema",
			Message:  err.Error(),
		})
	} else {
		compiled, checksums, compileErr := compileLocalCycloneDXSchema(resolvedDir)
		res.SchemaChecksums = checksums
		if compileErr != nil {
			res.SchemaStatus = StatusUnavailable
			res.SchemaErrors = append(res.SchemaErrors, ValidationIssue{
				Category: "schema",
				Severity: "error",
				Code:     "SCHEMA_LOAD_FAILED",
				Path:     "$schema",
				Message:  compileErr.Error(),
			})
		} else if verr := compiled.Validate(genericDoc); verr != nil {
			res.SchemaStatus = StatusFail
			res.SchemaErrors = append(res.SchemaErrors, extractSchemaIssues(verr)...)
		} else {
			res.SchemaStatus = StatusPass
		}
	}

	// Stage C–H: Decode structured CBOM for project-specific semantic validation.
	var doc CBOM
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "semantic",
			Severity: "error",
			Code:     "STRUCT_DECODE_ERROR",
			Path:     "$",
			Message:  fmt.Sprintf("failed to decode CBOM structure: %v", err),
		})
	} else {
		validateSemantics(doc, genericDoc, expected, &res)
	}

	// Check for unredacted sensitive material across the serialized JSON text.
	if ContainsSensitiveMaterial(string(trimmed)) {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "semantic",
			Severity: "error",
			Code:     "SENSITIVE_MATERIAL_DETECTED",
			Path:     "$",
			Message:  "CBOM contains unredacted private key block or bearer token",
		})
	}

	// Determine semantic status.
	if len(res.SemanticErrors) == 0 {
		res.SemanticStatus = StatusPass
	} else {
		res.SemanticStatus = StatusFail
	}

	// Optional official CycloneDX CLI cross-check when requested.
	if checkCLI {
		cliStatus, cliDetail := crossCheckCycloneDXCLI(trimmed)
		res.CycloneDXCLIStatus = cliStatus
		res.CycloneDXCLIDetail = cliDetail
		if cliStatus == StatusFail {
			res.SchemaErrors = append(res.SchemaErrors, ValidationIssue{
				Category: "schema",
				Severity: "error",
				Code:     "CYCLONEDX_CLI_FAIL",
				Path:     "$",
				Message:  cliDetail,
			})
			res.SchemaStatus = StatusFail
		}
	} else {
		res.CycloneDXCLIStatus = StatusSkipped
		res.CycloneDXCLIDetail = "not requested"
	}

	// Strict mode treats warnings as validation failures.
	if res.SyntaxStatus == StatusPass &&
		res.SchemaStatus == StatusPass &&
		res.SemanticStatus == StatusPass &&
		(!strict || len(res.Warnings) == 0) {
		res.OverallStatus = StatusPass
	} else {
		res.OverallStatus = StatusFail
	}
	return res
}

// ValidateCBOMFile reads and validates an existing CBOM file without modifying it.
func ValidateCBOMFile(path, schemaDir string, expected *ExpectedCounts, strict, checkCLI bool) (ValidationResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ValidationResult{
			OverallStatus:      StatusFail,
			SyntaxStatus:       StatusFail,
			SchemaStatus:       StatusUnavailable,
			SemanticStatus:     StatusFail,
			CycloneDXCLIStatus: StatusSkipped,
			SchemaVersion:      CycloneDXSpecVersion,
			SemanticErrors: []ValidationIssue{{
				Category: "input",
				Severity: "error",
				Code:     "CBOM_READ_ERROR",
				Path:     path,
				Message:  fmt.Sprintf("failed to read CBOM file %q: %v", path, err),
			}},
		}, err
	}
	return ValidateCBOM(data, schemaDir, expected, strict, checkCLI), nil
}

func resolveSchemaDir(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		info, err := os.Stat(explicit)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("specified schema directory %q does not exist or is not a directory", explicit)
		}
		return explicit, nil
	}
	candidates := []string{"schemas"}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "schemas"))
	}
	// Also walk up from working directory to support `go test ./...` inside subpackages.
	if wd, err := os.Getwd(); err == nil {
		dir := wd
		for i := 0; i < 4; i++ {
			candidates = append(candidates, filepath.Join(dir, "schemas"))
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	for _, c := range candidates {
		if info, err := os.Stat(filepath.Join(c, bomSchemaFile)); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("bundled CycloneDX 1.6 schema directory not found (expected %s in schemas/)", bomSchemaFile)
}

func compileLocalCycloneDXSchema(schemaDir string) (*jsonschema.Schema, []SchemaChecksum, error) {
	files := []struct {
		name string
		uri  string
	}{
		{bomSchemaFile, bomSchemaURI},
		{spdxSchemaFile, spdxSchemaURI},
		{jsfSchemaFile, jsfSchemaURI},
	}

	rawMap := make(map[string][]byte, len(files))
	checksums := make([]SchemaChecksum, 0, len(files))
	for _, f := range files {
		fullPath := filepath.Join(schemaDir, f.name)
		content, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, checksums, fmt.Errorf("missing required bundled schema %q (%s): %w", f.name, fullPath, err)
		}
		sum := sha256.Sum256(content)
		rawMap[f.uri] = content
		checksums = append(checksums, SchemaChecksum{
			Name:   f.name,
			ID:     f.uri,
			Path:   filepath.ToSlash(fullPath),
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	compiler := jsonschema.NewCompiler()
	compiler.Draft = jsonschema.Draft7
	// Block all remote network access: only allow pre-bundled local CycloneDX URIs.
	compiler.LoadURL = func(rawURL string) (io.ReadCloser, error) {
		normalized := normalizeSchemaURI(rawURL)
		if content, ok := rawMap[normalized]; ok {
			return io.NopCloser(bytes.NewReader(content)), nil
		}
		return nil, fmt.Errorf("remote or unbundled schema reference blocked: %q", rawURL)
	}

	for uri, content := range rawMap {
		if err := compiler.AddResource(uri, bytes.NewReader(content)); err != nil {
			return nil, checksums, fmt.Errorf("register schema resource %q: %w", uri, err)
		}
	}
	schema, err := compiler.Compile(bomSchemaURI)
	if err != nil {
		return nil, checksums, fmt.Errorf("compile CycloneDX 1.6 schema: %w", err)
	}
	return schema, checksums, nil
}

func normalizeSchemaURI(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.Fragment = ""
	if u.Scheme == "https" && u.Host == "cyclonedx.org" {
		u.Scheme = "http"
	}
	return u.String()
}

func extractSchemaIssues(err error) []ValidationIssue {
	var issues []ValidationIssue
	ve, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return []ValidationIssue{{
			Category: "schema",
			Severity: "error",
			Code:     "SCHEMA_VALIDATION_ERROR",
			Path:     "$",
			Message:  err.Error(),
		}}
	}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			path := "$"
			if e.InstanceLocation != "" {
				path = "$" + strings.ReplaceAll(e.InstanceLocation, "/", ".")
			}
			issues = append(issues, ValidationIssue{
				Category: "schema",
				Severity: "error",
				Code:     "SCHEMA_VIOLATION",
				Path:     path,
				Message:  e.Message,
			})
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	if len(issues) == 0 {
		issues = append(issues, ValidationIssue{
			Category: "schema",
			Severity: "error",
			Code:     "SCHEMA_VIOLATION",
			Path:     "$",
			Message:  ve.Error(),
		})
	}
	return issues
}

func validateSemantics(doc CBOM, rawDoc interface{}, expected *ExpectedCounts, res *ValidationResult) {
	// G. Required project metadata checks.
	if doc.BOMFormat != "CycloneDX" {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "INVALID_BOM_FORMAT",
			Path:     "$.bomFormat",
			Message:  fmt.Sprintf("bomFormat must be \"CycloneDX\", got %q", doc.BOMFormat),
		})
	}
	if doc.SpecVersion != CycloneDXSpecVersion {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "INVALID_SPEC_VERSION",
			Path:     "$.specVersion",
			Message:  fmt.Sprintf("specVersion must be %q, got %q", CycloneDXSpecVersion, doc.SpecVersion),
		})
	}
	if doc.Version < 1 {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "INVALID_BOM_VERSION",
			Path:     "$.version",
			Message:  fmt.Sprintf("version must be >= 1, got %d", doc.Version),
		})
	}
	if !uuidURNRe.MatchString(doc.SerialNumber) {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "INVALID_SERIAL_NUMBER",
			Path:     "$.serialNumber",
			Message:  fmt.Sprintf("serialNumber must be a valid lowercase UUID URN, got %q", doc.SerialNumber),
		})
	}
	if doc.Metadata.Timestamp == "" {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "MISSING_TIMESTAMP",
			Path:     "$.metadata.timestamp",
			Message:  "metadata.timestamp is required (UTC RFC3339)",
		})
	} else {
		ts, err := time.Parse(time.RFC3339, doc.Metadata.Timestamp)
		if err != nil {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "metadata",
				Severity: "error",
				Code:     "INVALID_TIMESTAMP",
				Path:     "$.metadata.timestamp",
				Message:  fmt.Sprintf("metadata.timestamp must be RFC3339, got %q", doc.Metadata.Timestamp),
			})
		} else if _, offset := ts.Zone(); offset != 0 {
			res.Warnings = append(res.Warnings, ValidationIssue{
				Category: "metadata",
				Severity: "warning",
				Code:     "NON_UTC_TIMESTAMP",
				Path:     "$.metadata.timestamp",
				Message:  fmt.Sprintf("metadata.timestamp should be in UTC (Z), got %q", doc.Metadata.Timestamp),
			})
		}
	}
	if len(doc.Metadata.Tools.Components) == 0 {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "metadata",
			Severity: "error",
			Code:     "MISSING_GENERATOR_TOOL",
			Path:     "$.metadata.tools.components",
			Message:  "metadata.tools.components must identify the generator tool name and version",
		})
	} else {
		for i, t := range doc.Metadata.Tools.Components {
			if strings.TrimSpace(t.Name) == "" || strings.TrimSpace(t.Version) == "" {
				res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
					Category: "metadata",
					Severity: "error",
					Code:     "INCOMPLETE_GENERATOR_TOOL",
					Path:     fmt.Sprintf("$.metadata.tools.components[%d]", i),
					Message:  "generator tool component must include non-empty name and version",
				})
			}
		}
	}

	// E. Duplicate bom-ref detection across components, services, and occurrences.
	allRefs := make(map[string]string)
	registerRef := func(ref, path string) {
		if strings.TrimSpace(ref) == "" {
			return
		}
		if prev, exists := allRefs[ref]; exists {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "semantic",
				Severity: "error",
				Code:     "DUPLICATE_BOM_REF",
				Path:     path,
				Message:  fmt.Sprintf("duplicate bom-ref %q (previously defined at %s)", ref, prev),
			})
			return
		}
		allRefs[ref] = path
	}

	runIDSet := make(map[string]bool)
	for _, p := range doc.Metadata.Properties {
		if p.Name == "cryptobom:run-id" && strings.TrimSpace(p.Value) != "" {
			runIDSet[strings.TrimSpace(p.Value)] = true
		}
	}

	cryptoCount := 0
	unmappedCount := 0
	for i, c := range doc.Components {
		cPath := fmt.Sprintf("$.components[%d]", i)
		registerRef(c.BOMRef, cPath+".bom-ref")
		if c.Type == "cryptographic-asset" {
			cryptoCount++
			if c.CryptoProperties == nil {
				res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
					Category: "semantic",
					Severity: "error",
					Code:     "MISSING_CRYPTO_PROPERTIES",
					Path:     cPath + ".cryptoProperties",
					Message:  fmt.Sprintf("cryptographic-asset component %q is missing cryptoProperties", c.BOMRef),
				})
			}
			// Warn on unmapped ownership.
			for _, p := range c.Properties {
				if p.Name == "cryptobom:ownership-status" && p.Value == OwnerUnmapped {
					unmappedCount++
				}
				if p.Name == "cryptobom:run-id" && strings.TrimSpace(p.Value) != "" {
					runIDSet[strings.TrimSpace(p.Value)] = true
				}
			}
		}
		if c.Evidence != nil {
			for j, occ := range c.Evidence.Occurrences {
				if occ.BOMRef != "" {
					registerRef(occ.BOMRef, fmt.Sprintf("%s.evidence.occurrences[%d].bom-ref", cPath, j))
				}
			}
		}
	}

	for i, s := range doc.Services {
		registerRef(s.BOMRef, fmt.Sprintf("$.services[%d].bom-ref", i))
	}

	res.ComponentCount = len(doc.Components)
	res.CryptoAssetCount = cryptoCount
	res.ServiceCount = len(doc.Services)
	res.DependencyCount = len(doc.Dependencies)
	res.UniqueBOMRefCount = len(allRefs)
	res.UnmappedAssetCount = unmappedCount
	res.DetectedRunIDs = sortedKeys(runIDSet)

	// D. Dependency reference integrity.
	seenDepRef := make(map[string]bool)
	for i, d := range doc.Dependencies {
		dPath := fmt.Sprintf("$.dependencies[%d]", i)
		if seenDepRef[d.Ref] {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "dependency",
				Severity: "error",
				Code:     "DUPLICATE_DEPENDENCY_REF",
				Path:     dPath + ".ref",
				Message:  fmt.Sprintf("duplicate dependency entry for ref %q", d.Ref),
			})
		}
		seenDepRef[d.Ref] = true
		if _, ok := allRefs[d.Ref]; !ok {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "dependency",
				Severity: "error",
				Code:     "DANGLING_DEPENDENCY_REF",
				Path:     dPath + ".ref",
				Message:  fmt.Sprintf("dependency ref %q does not match any component or service bom-ref", d.Ref),
			})
		}
		seenTarget := make(map[string]bool)
		for j, target := range d.DependsOn {
			tPath := fmt.Sprintf("%s.dependsOn[%d]", dPath, j)
			if target == d.Ref {
				res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
					Category: "dependency",
					Severity: "error",
					Code:     "SELF_DEPENDENCY",
					Path:     tPath,
					Message:  fmt.Sprintf("component/service %q depends on itself", d.Ref),
				})
			}
			if _, ok := allRefs[target]; !ok {
				res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
					Category: "dependency",
					Severity: "error",
					Code:     "DANGLING_DEPENDENCY_TARGET",
					Path:     tPath,
					Message:  fmt.Sprintf("dependency target %q referenced by %q does not exist", target, d.Ref),
				})
			}
			if seenTarget[target] {
				res.Warnings = append(res.Warnings, ValidationIssue{
					Category: "dependency",
					Severity: "warning",
					Code:     "DUPLICATE_DEPENDENCY_TARGET",
					Path:     tPath,
					Message:  fmt.Sprintf("duplicate dependency target %q under ref %q", target, d.Ref),
				})
			}
			seenTarget[target] = true
		}
	}

	// Verify cryptoProperties ref fields don't dangle when set.
	for i, c := range doc.Components {
		if c.CryptoProperties == nil {
			continue
		}
		cPath := fmt.Sprintf("$.components[%d].cryptoProperties", i)
		if cp := c.CryptoProperties.CertificateProperties; cp != nil {
			if cp.SignatureAlgorithmRef != "" {
				if _, ok := allRefs[cp.SignatureAlgorithmRef]; !ok {
					res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
						Category: "dependency",
						Severity: "error",
						Code:     "DANGLING_CERT_SIG_REF",
						Path:     cPath + ".certificateProperties.signatureAlgorithmRef",
						Message:  fmt.Sprintf("signatureAlgorithmRef %q does not exist", cp.SignatureAlgorithmRef),
					})
				}
			}
			if cp.SubjectPublicKeyRef != "" {
				if _, ok := allRefs[cp.SubjectPublicKeyRef]; !ok {
					res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
						Category: "dependency",
						Severity: "error",
						Code:     "DANGLING_CERT_KEY_REF",
						Path:     cPath + ".certificateProperties.subjectPublicKeyRef",
						Message:  fmt.Sprintf("subjectPublicKeyRef %q does not exist", cp.SubjectPublicKeyRef),
					})
				}
			}
		}
		if rm := c.CryptoProperties.RelatedCryptoMaterialProperties; rm != nil {
			if rm.AlgorithmRef != "" {
				if _, ok := allRefs[rm.AlgorithmRef]; !ok {
					res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
						Category: "dependency",
						Severity: "error",
						Code:     "DANGLING_MATERIAL_ALG_REF",
						Path:     cPath + ".relatedCryptoMaterialProperties.algorithmRef",
						Message:  fmt.Sprintf("algorithmRef %q does not exist", rm.AlgorithmRef),
					})
				}
			}
		}
	}

	// F. Run ID consistency check.
	if len(res.DetectedRunIDs) > 1 {
		res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
			Category: "semantic",
			Severity: "error",
			Code:     "MIXED_RUN_IDS",
			Path:     "$.components",
			Message:  fmt.Sprintf("multiple conflicting run IDs found in CBOM: %s", strings.Join(res.DetectedRunIDs, ", ")),
		})
	}
	if expected != nil && expected.ExpectedRunID != "" {
		if len(res.DetectedRunIDs) == 0 {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "metadata",
				Severity: "error",
				Code:     "MISSING_EXPECTED_RUN_ID",
				Path:     "$.metadata.properties",
				Message:  fmt.Sprintf("expected run_id %q not found in CBOM metadata", expected.ExpectedRunID),
			})
		} else if len(res.DetectedRunIDs) == 1 && res.DetectedRunIDs[0] != expected.ExpectedRunID {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "metadata",
				Severity: "error",
				Code:     "RUN_ID_MISMATCH",
				Path:     "$.metadata.properties",
				Message:  fmt.Sprintf("CBOM run_id %q does not match expected %q", res.DetectedRunIDs[0], expected.ExpectedRunID),
			})
		}
	}

	// H. Finding and export count reconciliation.
	if expected != nil {
		if expected.CryptoAssets > 0 && cryptoCount != expected.CryptoAssets {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "reconciliation",
				Severity: "error",
				Code:     "CRYPTO_ASSET_COUNT_MISMATCH",
				Path:     "$.components",
				Message:  fmt.Sprintf("exported cryptographic-asset count (%d) != expected (%d)", cryptoCount, expected.CryptoAssets),
			})
		}
		if expected.Components > 0 && len(doc.Components) != expected.Components {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "reconciliation",
				Severity: "error",
				Code:     "COMPONENT_COUNT_MISMATCH",
				Path:     "$.components",
				Message:  fmt.Sprintf("exported component count (%d) != expected (%d)", len(doc.Components), expected.Components),
			})
		}
		if expected.Services > 0 && len(doc.Services) != expected.Services {
			res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
				Category: "reconciliation",
				Severity: "error",
				Code:     "SERVICE_COUNT_MISMATCH",
				Path:     "$.services",
				Message:  fmt.Sprintf("exported service count (%d) != expected (%d)", len(doc.Services), expected.Services),
			})
		}
	}

	// Check for forbidden exported secret values inside relatedCryptoMaterialProperties.
	if rootMap, ok := rawDoc.(map[string]interface{}); ok {
		if comps, ok := rootMap["components"].([]interface{}); ok {
			for i, item := range comps {
				cm, ok := item.(map[string]interface{})
				if !ok {
					continue
				}
				cp, ok := cm["cryptoProperties"].(map[string]interface{})
				if !ok {
					continue
				}
				rm, ok := cp["relatedCryptoMaterialProperties"].(map[string]interface{})
				if !ok {
					continue
				}
				if val, hasVal := rm["value"]; hasVal && val != nil {
					if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
						res.SemanticErrors = append(res.SemanticErrors, ValidationIssue{
							Category: "semantic",
							Severity: "error",
							Code:     "FORBIDDEN_SECRET_VALUE",
							Path:     fmt.Sprintf("$.components[%d].cryptoProperties.relatedCryptoMaterialProperties.value", i),
							Message:  "secret/key material value must not be exported in CBOM",
						})
					}
				}
			}
		}
	}

	sort.Strings(res.DetectedRunIDs)
}

func crossCheckCycloneDXCLI(data []byte) (string, string) {
	cliPath, err := exec.LookPath("cyclonedx")
	if err != nil {
		cliPath, err = exec.LookPath("cyclonedx-cli")
		if err != nil {
			return StatusUnavailable, "cyclonedx / cyclonedx-cli not installed on PATH"
		}
	}
	tmp, err := os.CreateTemp("", "cbom-cli-check-*.json")
	if err != nil {
		return StatusUnavailable, fmt.Sprintf("create temp file for cyclonedx-cli: %v", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return StatusUnavailable, fmt.Sprintf("write temp file for cyclonedx-cli: %v", err)
	}
	tmp.Close()

	cmd := exec.Command(cliPath, "validate", "--input-file", tmpPath, "--input-format", "json", "--input-version", "v1_6")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return StatusFail, fmt.Sprintf("cyclonedx-cli validate failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return StatusPass, strings.TrimSpace(string(out))
}
