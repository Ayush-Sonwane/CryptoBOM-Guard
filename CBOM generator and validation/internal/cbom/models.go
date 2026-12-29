package cbom

import "time"

const (
	// CycloneDXSchemaURL is the canonical CycloneDX 1.6 JSON schema identifier.
	CycloneDXSchemaURL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
	// CycloneDXSpecVersion is the target specification version.
	CycloneDXSpecVersion = "1.6"
	// GeneratorName identifies this tool in CycloneDX metadata.tools.
	GeneratorName = "CryptoBOM-Guard"
	// GeneratorVersion identifies the CBOM exporter version.
	GeneratorVersion = "1.0.0"

	// StatusPass indicates all required checks succeeded.
	StatusPass = "PASS"
	// StatusFail indicates one or more checks failed.
	StatusFail = "FAIL"
	// StatusSkipped indicates validation was explicitly disabled and NOT verified.
	StatusSkipped = "SKIPPED"
	// StatusUnavailable indicates required validation resources were unavailable.
	StatusUnavailable = "UNAVAILABLE"

	// OwnerUnmapped is the documented value recorded when ownership information is missing.
	OwnerUnmapped = "unmapped"
)

// Finding is the canonical internal representation of a single cryptographic observation.
// It supports the frozen 6-field team schema plus optional enriched metadata from
// scanners, Member 2's Risk Engine/API, and asset correlation.
type Finding struct {
	// Frozen 6-field team schema.
	Source     string  `json:"source"`
	Algorithm  string  `json:"algorithm"`
	KeySize    *int    `json:"key_size"`
	Location   string  `json:"location"`
	Service    *string `json:"service"`
	Confidence string  `json:"confidence"`

	// Optional enriched / provenance fields.
	ID                string   `json:"id,omitempty"`
	FindingID         string   `json:"finding_id,omitempty"`
	RunID             string   `json:"run_id,omitempty"`
	AssetID           string   `json:"asset_id,omitempty"`
	AssetName         string   `json:"asset_name,omitempty"`
	Application       string   `json:"application,omitempty"`
	Environment       string   `json:"environment,omitempty"`
	Owner             string   `json:"owner,omitempty"`
	Risk              string   `json:"risk,omitempty"`
	RiskScore         *float64 `json:"risk_score,omitempty"`
	ReadinessScore    *float64 `json:"readiness_score,omitempty"`
	Reason            string   `json:"reason,omitempty"`
	Replacement       string   `json:"replacement,omitempty"`
	RemediationStatus string   `json:"remediation_status,omitempty"`
	Criticality       string   `json:"criticality,omitempty"`
	Tier0             *bool    `json:"tier0,omitempty"`
	Dependencies      []string `json:"dependencies,omitempty"`

	// Optional cryptographic detail / evidence metadata.
	AssetType      string                 `json:"asset_type,omitempty"`
	Mode           string                 `json:"mode,omitempty"`
	Padding        string                 `json:"padding,omitempty"`
	Parameters     string                 `json:"parameters,omitempty"`
	Curve          string                 `json:"curve,omitempty"`
	OID            string                 `json:"oid,omitempty"`
	ProtocolType   string                 `json:"protocol_type,omitempty"`
	ProtocolVer    string                 `json:"protocol_version,omitempty"`
	Line           *int                   `json:"line,omitempty"`
	Offset         *int                   `json:"offset,omitempty"`
	Symbol         string                 `json:"symbol,omitempty"`
	Context        string                 `json:"context,omitempty"`
	Certificate    *CertificateMeta       `json:"certificate,omitempty"`
	CryptoMaterial *CryptoMaterialMeta    `json:"crypto_material,omitempty"`
	Synthetic      bool                   `json:"synthetic,omitempty"`
	ExtraMetadata  map[string]interface{} `json:"-"`

	// Provenance populated during normalization and merging.
	OriginalAlgorithm  string       `json:"-"`
	OriginalIDs        []string     `json:"-"`
	Sources            []string     `json:"-"`
	EvidenceLocations  []string     `json:"-"`
	EvidenceOccs       []Occurrence `json:"-"`
	OwnershipStatus    string       `json:"-"`
	MappedAssetRef     string       `json:"-"`
	NormalizedLocation string       `json:"-"`
	NormalizedService  string       `json:"-"`
	NormalizedKeySize  *int         `json:"-"`
	NormalizedMode     string       `json:"-"`
	NormalizedPadding  string       `json:"-"`
	NormalizedAsset    string       `json:"-"`
	ComponentBOMRef    string       `json:"-"`
	RiskSource         string       `json:"-"`
	MergedFromScored   bool         `json:"-"`
	MergeKeyHash       string       `json:"-"`
}

// CertificateMeta holds safe certificate metadata extracted from scanner evidence.
type CertificateMeta struct {
	SubjectName           string `json:"subject_name,omitempty"`
	IssuerName            string `json:"issuer_name,omitempty"`
	NotValidBefore        string `json:"not_valid_before,omitempty"`
	NotValidAfter         string `json:"not_valid_after,omitempty"`
	CertificateFormat     string `json:"certificate_format,omitempty"`
	CertificateExtension  string `json:"certificate_extension,omitempty"`
	SignatureAlgorithmRef string `json:"signature_algorithm_ref,omitempty"`
	SubjectPublicKeyRef   string `json:"subject_public_key_ref,omitempty"`
}

// CryptoMaterialMeta holds safe metadata for related cryptographic material.
// Secret values (private keys, passwords, tokens) are intentionally never exported.
type CryptoMaterialMeta struct {
	Type           string `json:"type,omitempty"`
	ID             string `json:"id,omitempty"`
	State          string `json:"state,omitempty"`
	Size           *int   `json:"size,omitempty"`
	Format         string `json:"format,omitempty"`
	CreationDate   string `json:"creation_date,omitempty"`
	ActivationDate string `json:"activation_date,omitempty"`
	UpdateDate     string `json:"update_date,omitempty"`
	ExpirationDate string `json:"expiration_date,omitempty"`
}

// SourceLoadResult tracks the outcome of loading a single input file.
type SourceLoadResult struct {
	SourceName string
	Path       string
	Format     string
	Count      int
	RunIDs     []string
	Warnings   []ValidationIssue
}

// AssetInventory represents the optional assets.json file mapping assets to owners
// and dependency relationships.
type AssetInventory struct {
	RunID    string       `json:"run_id,omitempty"`
	Assets   []AssetEntry `json:"assets"`
	Metadata string       `json:"metadata,omitempty"`
}

// AssetEntry defines a single software/service/library asset and its ownership metadata.
type AssetEntry struct {
	AssetID          string   `json:"asset_id"`
	AssetName        string   `json:"asset_name"`
	Type             string   `json:"type,omitempty"` // application, service, library, container, firmware, file
	Application      string   `json:"application,omitempty"`
	Service          string   `json:"service,omitempty"`
	Services         []string `json:"services,omitempty"`
	Locations        []string `json:"locations,omitempty"`
	LocationPrefixes []string `json:"location_prefixes,omitempty"`
	Endpoints        []string `json:"endpoints,omitempty"`
	Owner            string   `json:"owner,omitempty"`
	Environment      string   `json:"environment,omitempty"`
	Criticality      string   `json:"criticality,omitempty"`
	Tier0            bool     `json:"tier0,omitempty"`
	Version          string   `json:"version,omitempty"`
	Description      string   `json:"description,omitempty"`
	Dependencies     []string `json:"dependencies,omitempty"`
}

// MergeConflict documents conflicting metadata discovered while deduplicating equivalent findings.
type MergeConflict struct {
	FindingID string `json:"finding_id"`
	Field     string `json:"field"`
	Existing  string `json:"existing"`
	Incoming  string `json:"incoming"`
	Kept      string `json:"kept"`
	Reason    string `json:"reason"`
}

// MergeResult captures the output and statistics of finding deduplication.
type MergeResult struct {
	Findings          []Finding
	InputCount        int
	DuplicatesRemoved int
	ScoredMergedCount int
	Conflicts         []MergeConflict
	Warnings          []ValidationIssue
	RunIDs            []string
	ResolvedRunID     string
}

// OwnershipResult captures asset mapping results and unmapped warnings.
type OwnershipResult struct {
	Inventory            *AssetInventory
	MappedAssetCount     int
	UnmappedAssetCount   int
	MappedFindingCount   int
	UnmappedFindingCount int
	Tier0Refs            []string
	Warnings             []ValidationIssue
	OwnerByAssetRef      map[string]string
}

// CBOM is a CycloneDX 1.6 JSON Bill of Materials document.
type CBOM struct {
	Schema       string       `json:"$schema,omitempty"`
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     Metadata     `json:"metadata"`
	Components   []Component  `json:"components"`
	Services     []Service    `json:"services,omitempty"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

// Metadata describes when and by what tool the CBOM was generated.
type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      ToolInfo   `json:"tools"`
	Properties []Property `json:"properties,omitempty"`
}

// ToolInfo uses the CycloneDX 1.6 tools.components representation.
type ToolInfo struct {
	Components []ToolComponent `json:"components"`
}

// ToolComponent identifies the generator tool in metadata.tools.components.
type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Component represents a CycloneDX component (application, library, container, or cryptographic-asset).
type Component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

// Service represents a CycloneDX service entry (e.g., TLS endpoint or mapped inventory service).
type Service struct {
	BOMRef      string     `json:"bom-ref"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Description string     `json:"description,omitempty"`
	Endpoints   []string   `json:"endpoints,omitempty"`
	Properties  []Property `json:"properties,omitempty"`
}

// Dependency represents a directed dependency relationship between BOM references.
type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// CryptoProperties holds CycloneDX 1.6 cryptographic-asset properties.
type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

// AlgorithmProperties maps algorithm details to CycloneDX 1.6 schema fields.
type AlgorithmProperties struct {
	Primitive              string   `json:"primitive,omitempty"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	Curve                  string   `json:"curve,omitempty"`
	Mode                   string   `json:"mode,omitempty"`
	Padding                string   `json:"padding,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
}

// CertificateProperties maps X.509 certificate metadata to CycloneDX 1.6 schema fields.
type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

// RelatedCryptoMaterialProperties maps non-secret metadata for keys/tokens/credentials.
type RelatedCryptoMaterialProperties struct {
	Type           string `json:"type,omitempty"`
	ID             string `json:"id,omitempty"`
	State          string `json:"state,omitempty"`
	AlgorithmRef   string `json:"algorithmRef,omitempty"`
	CreationDate   string `json:"creationDate,omitempty"`
	ActivationDate string `json:"activationDate,omitempty"`
	UpdateDate     string `json:"updateDate,omitempty"`
	ExpirationDate string `json:"expirationDate,omitempty"`
	Size           *int   `json:"size,omitempty"`
	Format         string `json:"format,omitempty"`
}

// ProtocolProperties maps TLS/SSH/protocol details to CycloneDX 1.6 schema fields.
type ProtocolProperties struct {
	Type    string `json:"type,omitempty"`
	Version string `json:"version,omitempty"`
}

// Evidence records where a component was observed.
type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

// Occurrence records a single evidence location conforming to CycloneDX 1.6.
type Occurrence struct {
	BOMRef            string `json:"bom-ref,omitempty"`
	Location          string `json:"location"`
	Line              *int   `json:"line,omitempty"`
	Offset            *int   `json:"offset,omitempty"`
	Symbol            string `json:"symbol,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

// Property is a CycloneDX name/value metadata pair.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ValidationIssue describes a single error or warning produced during loading, merging,
// schema validation, or semantic validation.
type ValidationIssue struct {
	Category string `json:"category"` // syntax, schema, semantic, dependency, reconciliation, metadata, ownership, merge, input
	Severity string `json:"severity"` // error, warning
	Code     string `json:"code"`
	Path     string `json:"path"`
	Message  string `json:"message"`
}

// SchemaChecksum captures the local file path, URL ID, and SHA-256 checksum of a bundled schema.
type SchemaChecksum struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ValidationResult holds the structured output of validating a CBOM document.
type ValidationResult struct {
	OverallStatus      string            `json:"overall_status"`
	SyntaxStatus       string            `json:"syntax_status"`
	SchemaStatus       string            `json:"schema_status"`
	SemanticStatus     string            `json:"semantic_status"`
	CycloneDXCLIStatus string            `json:"cyclonedx_cli_status"`
	CycloneDXCLIDetail string            `json:"cyclonedx_cli_detail,omitempty"`
	SchemaVersion      string            `json:"schema_version"`
	SchemaChecksums    []SchemaChecksum  `json:"schema_checksums,omitempty"`
	SchemaErrors       []ValidationIssue `json:"schema_errors"`
	SemanticErrors     []ValidationIssue `json:"semantic_errors"`
	Warnings           []ValidationIssue `json:"warnings"`
	ComponentCount     int               `json:"component_count"`
	CryptoAssetCount   int               `json:"crypto_asset_count"`
	ServiceCount       int               `json:"service_count"`
	DependencyCount    int               `json:"dependency_count"`
	UniqueBOMRefCount  int               `json:"unique_bom_ref_count"`
	UnmappedAssetCount int               `json:"unmapped_asset_count"`
	DetectedRunIDs     []string          `json:"detected_run_ids,omitempty"`
}

// ExpectedCounts is passed to validation to reconcile exported counts against pipeline inputs.
type ExpectedCounts struct {
	ExpectedRunID  string
	UniqueFindings int
	CryptoAssets   int
	Components     int
	Services       int
	UnmappedAssets int
}

// ValidationReport is the persisted JSON artifact (validation_report.json).
type ValidationReport struct {
	RunID                    string            `json:"run_id"`
	ValidationTimestamp      string            `json:"validation_timestamp"`
	Mode                     string            `json:"mode"` // generate | validate-only
	TargetFile               string            `json:"target_file"`
	CycloneDXVersion         string            `json:"cyclonedx_version"`
	SchemaVersion            string            `json:"schema_version"`
	SchemaChecksum           string            `json:"schema_checksum"`
	SchemaChecksums          []SchemaChecksum  `json:"schema_checksums,omitempty"`
	OverallStatus            string            `json:"overall_status"`
	SyntaxStatus             string            `json:"syntax_status"`
	SchemaValidationStatus   string            `json:"schema_validation_status"`
	SemanticValidationStatus string            `json:"semantic_validation_status"`
	CycloneDXCLIStatus       string            `json:"cyclonedx_cli_status"`
	CycloneDXCLIDetail       string            `json:"cyclonedx_cli_detail,omitempty"`
	InputCountsByScanner     map[string]int    `json:"input_counts_by_scanner"`
	TotalInputFindings       int               `json:"total_input_findings"`
	DuplicatesRemoved        int               `json:"duplicates_removed"`
	UniqueFindings           int               `json:"unique_findings"`
	ExportedComponentCount   int               `json:"exported_component_count"`
	CryptographicAssetCount  int               `json:"cryptographic_asset_count"`
	ServiceCount             int               `json:"service_count"`
	DependencyCount          int               `json:"dependency_count"`
	UnmappedAssetCount       int               `json:"unmapped_asset_count"`
	MergeConflictCount       int               `json:"merge_conflict_count"`
	MergeConflicts           []MergeConflict   `json:"merge_conflicts,omitempty"`
	WarningCount             int               `json:"warning_count"`
	ErrorCount               int               `json:"error_count"`
	SchemaErrors             []ValidationIssue `json:"schema_errors"`
	SemanticErrors           []ValidationIssue `json:"semantic_errors"`
	Warnings                 []ValidationIssue `json:"warnings"`
	Errors                   []ValidationIssue `json:"errors"`
	ExecutionDurationMS      int64             `json:"execution_duration_ms"`
}

// Summary is the dashboard-consumable summary.json artifact.
type Summary struct {
	RunID                string                    `json:"run_id"`
	GeneratedAt          string                    `json:"generated_at"`
	CycloneDXVersion     string                    `json:"cyclonedx_version"`
	CBOMPath             string                    `json:"cbom_path"`
	ValidationStatus     string                    `json:"validation_status"`
	SchemaStatus         string                    `json:"schema_status"`
	SemanticStatus       string                    `json:"semantic_status"`
	TotalInputFindings   int                       `json:"total_input_findings"`
	DuplicatesRemoved    int                       `json:"duplicates_removed"`
	UniqueFindings       int                       `json:"unique_findings"`
	UniqueCryptoAssets   int                       `json:"unique_crypto_assets"`
	ExportedComponents   int                       `json:"exported_components"`
	ServiceCount         int                       `json:"service_count"`
	DependencyCount      int                       `json:"dependency_count"`
	FindingsBySource     map[string]int            `json:"findings_by_source"`
	AlgorithmsByCategory map[string]map[string]int `json:"algorithms_by_category"`
	RiskDistribution     map[string]int            `json:"risk_distribution,omitempty"`
	OwnerMapping         map[string]int            `json:"owner_mapping"`
	UnmappedAssetCount   int                       `json:"unmapped_asset_count"`
	Tier0AssetRefs       []string                  `json:"tier0_asset_refs"`
	Dependencies         []Dependency              `json:"dependencies"`
	RemediationStatus    map[string]int            `json:"remediation_status"`
	WarningCount         int                       `json:"warning_count"`
	ErrorCount           int                       `json:"error_count"`
	SyntheticDataPresent bool                      `json:"synthetic_data_present"`
	RiskEngineNote       string                    `json:"risk_engine_note"`
}

// GenerateOptions configures a full CBOM generation and validation run.
type GenerateOptions struct {
	ASTPath           string
	BinaryPath        string
	TLSPath           string
	ScoredPath        string
	AssetsPath        string
	RunID             string
	OutputPath        string
	ReportPath        string
	LogPath           string
	SummaryPath       string
	SchemaDir         string
	Validate          bool
	Strict            bool
	RequireAllSources bool
	CheckCycloneDXCLI bool
	Now               func() time.Time
}

// ValidateOptions configures standalone validation of an existing CBOM document.
type ValidateOptions struct {
	CBOMPath          string
	ReportPath        string
	LogPath           string
	SchemaDir         string
	ExpectedRunID     string
	Strict            bool
	CheckCycloneDXCLI bool
	Now               func() time.Time
}

// PipelineResult is returned by RunGenerate and RunValidateOnly.
type PipelineResult struct {
	CBOM    *CBOM
	Report  ValidationReport
	Summary *Summary
}
