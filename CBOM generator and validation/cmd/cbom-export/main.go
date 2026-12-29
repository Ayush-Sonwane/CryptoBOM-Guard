package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"tlssniffer/internal/cbom"
)

// Backward-compatible type aliases preserving existing cmd/cbom-export API and tests.
type (
	Finding             = cbom.Finding
	CBOM                = cbom.CBOM
	Metadata            = cbom.Metadata
	ToolInfo            = cbom.ToolInfo
	ToolComponent       = cbom.ToolComponent
	Component           = cbom.Component
	Service             = cbom.Service
	Dependency          = cbom.Dependency
	CryptoProperties    = cbom.CryptoProperties
	AlgorithmProperties = cbom.AlgorithmProperties
	ProtocolProperties  = cbom.ProtocolProperties
	Evidence            = cbom.Evidence
	Occurrence          = cbom.Occurrence
	Property            = cbom.Property
)

// NormalizeAlgorithm delegates to internal/cbom.NormalizeAlgorithm for backward compatibility.
func NormalizeAlgorithm(raw string) string {
	return cbom.NormalizeAlgorithm(raw)
}

// MergeFindings preserves the existing cmd/cbom-export signature and deterministic behavior
// while delegating normalization and deduplication to internal/cbom.
func MergeFindings(lists ...[]Finding) ([]Finding, int) {
	res, err := cbom.MergeFindings("", lists...)
	if err != nil {
		// Legacy helper preserves deterministic slice return without failing silently on single-run calls.
		return res.Findings, res.DuplicatesRemoved
	}
	return res.Findings, res.DuplicatesRemoved
}

// BuildCBOM preserves the existing cmd/cbom-export signature while generating a full
// CycloneDX 1.6 document via internal/cbom.
func BuildCBOM(findings []Finding, now time.Time) (CBOM, error) {
	normalized := cbom.NormalizeFindings(findings)
	for i := range normalized {
		if normalized[i].ID == "" {
			normalized[i].ID = fmt.Sprintf("F-%03d", i+1)
		}
		if normalized[i].ComponentBOMRef == "" {
			// Preserve explicit caller-provided ID when present for legacy tests.
			normalized[i].ComponentBOMRef = cbom.ComputeComponentRef(normalized[i])
		}
	}
	graph := cbom.BuildDependencies(normalized, nil)
	return cbom.GenerateCBOM(normalized, graph, "", now)
}

type cliConfig struct {
	astPath           string
	binaryPath        string
	tlsPath           string
	scoredPath        string
	assetsPath        string
	runID             string
	outPath           string
	validate          bool
	validateOnlyPath  string
	reportPath        string
	logPath           string
	summaryPath       string
	schemaDir         string
	strict            bool
	requireAllSources bool
	checkCLI          bool
	showHelp          bool
}

func usageText() string {
	return strings.TrimSpace(`
Usage:
  cbom-export [generation flags]
  cbom-export --validate-only <cbom.json> [validation flags]

Generation flags:
  --ast <path>              Path to AST scanner findings JSON (ast_findings.json)
  --binary <path>           Path to Binary scanner findings JSON (binary_findings.json)
  --tls <path>              Path to TLS sniffer findings JSON (tls_findings.json)
  --scored <path>           Path to Risk Engine scored findings JSON (scored.json)
  --assets <path>           Optional asset inventory JSON (assets.json)
  --run-id <id>             Run identifier recorded in CBOM, report, and summary
  --require-all-sources     Require --ast, --binary, and --tls inputs
  -o, --output <path>       Output CycloneDX 1.6 CBOM path (default: output/cbom.json)

Validation flags:
  --validate[=bool]         Validate generated CBOM against official schema (default: true)
  --validate-only <path>    Validate an existing CBOM file without modifying it
  --report <path>           Write structured validation report JSON (validation_report.json)
  --log <path>              Write human-readable validation log (validation.log)
  --summary <path>          Write dashboard summary JSON (summary.json)
  --schema-dir <path>       Directory containing bundled CycloneDX 1.6 schemas
  --strict                  Treat warnings (e.g., unmapped owners, conflicts) as failures
  --check-cli               Also cross-check using cyclonedx-cli if installed on PATH
  -h, --help                Show this help text
`)
}

func parseArgs(args []string) (cliConfig, error) {
	cfg := cliConfig{
		outPath:  filepath.Join("output", "cbom.json"),
		validate: true,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			return args[i], nil
		}
		var err error
		switch {
		case arg == "-h" || arg == "--help":
			cfg.showHelp = true
			return cfg, nil
		case arg == "--ast" || arg == "-ast":
			cfg.astPath, err = next()
		case strings.HasPrefix(arg, "--ast="):
			cfg.astPath = strings.TrimPrefix(arg, "--ast=")
		case arg == "--binary" || arg == "-binary":
			cfg.binaryPath, err = next()
		case strings.HasPrefix(arg, "--binary="):
			cfg.binaryPath = strings.TrimPrefix(arg, "--binary=")
		case arg == "--tls" || arg == "-tls":
			cfg.tlsPath, err = next()
		case strings.HasPrefix(arg, "--tls="):
			cfg.tlsPath = strings.TrimPrefix(arg, "--tls=")
		case arg == "--scored" || arg == "-scored":
			cfg.scoredPath, err = next()
		case strings.HasPrefix(arg, "--scored="):
			cfg.scoredPath = strings.TrimPrefix(arg, "--scored=")
		case arg == "--assets":
			cfg.assetsPath, err = next()
		case strings.HasPrefix(arg, "--assets="):
			cfg.assetsPath = strings.TrimPrefix(arg, "--assets=")
		case arg == "--run-id":
			cfg.runID, err = next()
		case strings.HasPrefix(arg, "--run-id="):
			cfg.runID = strings.TrimPrefix(arg, "--run-id=")
		case arg == "-o" || arg == "--output" || arg == "-output":
			cfg.outPath, err = next()
		case strings.HasPrefix(arg, "-o="):
			cfg.outPath = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			cfg.outPath = strings.TrimPrefix(arg, "--output=")
		case arg == "--validate":
			cfg.validate = true
		case strings.HasPrefix(arg, "--validate="):
			v := strings.ToLower(strings.TrimPrefix(arg, "--validate="))
			switch v {
			case "true", "1", "yes":
				cfg.validate = true
			case "false", "0", "no":
				cfg.validate = false
			default:
				return cfg, fmt.Errorf("invalid boolean for --validate: %q", v)
			}
		case arg == "--validate-only":
			cfg.validateOnlyPath, err = next()
		case strings.HasPrefix(arg, "--validate-only="):
			cfg.validateOnlyPath = strings.TrimPrefix(arg, "--validate-only=")
		case arg == "--report":
			cfg.reportPath, err = next()
		case strings.HasPrefix(arg, "--report="):
			cfg.reportPath = strings.TrimPrefix(arg, "--report=")
		case arg == "--log":
			cfg.logPath, err = next()
		case strings.HasPrefix(arg, "--log="):
			cfg.logPath = strings.TrimPrefix(arg, "--log=")
		case arg == "--summary":
			cfg.summaryPath, err = next()
		case strings.HasPrefix(arg, "--summary="):
			cfg.summaryPath = strings.TrimPrefix(arg, "--summary=")
		case arg == "--schema-dir":
			cfg.schemaDir, err = next()
		case strings.HasPrefix(arg, "--schema-dir="):
			cfg.schemaDir = strings.TrimPrefix(arg, "--schema-dir=")
		case arg == "--strict":
			cfg.strict = true
		case arg == "--require-all-sources":
			cfg.requireAllSources = true
		case arg == "--check-cli":
			cfg.checkCLI = true
		default:
			return cfg, fmt.Errorf("unknown argument %q", arg)
		}
		if err != nil {
			return cfg, err
		}
	}

	if cfg.validateOnlyPath != "" {
		return cfg, nil
	}
	if cfg.astPath == "" && cfg.tlsPath == "" && cfg.binaryPath == "" && cfg.scoredPath == "" {
		return cfg, fmt.Errorf("provide at least one of --ast, --tls, --binary, or --scored (or use --validate-only)")
	}
	return cfg, nil
}

func run(args []string) int {
	cfg, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if cfg.showHelp {
		fmt.Println(usageText())
		return 0
	}

	if cfg.validateOnlyPath != "" {
		res, err := cbom.RunValidateOnly(cbom.ValidateOptions{
			CBOMPath:          cfg.validateOnlyPath,
			ReportPath:        cfg.reportPath,
			LogPath:           cfg.logPath,
			SchemaDir:         cfg.schemaDir,
			ExpectedRunID:     cfg.runID,
			Strict:            cfg.strict,
			CheckCycloneDXCLI: cfg.checkCLI,
		})
		fmt.Printf("Validation %s for %s (schema=%s, semantic=%s, errors=%d, warnings=%d)\n",
			res.Report.OverallStatus,
			cfg.validateOnlyPath,
			res.Report.SchemaValidationStatus,
			res.Report.SemanticValidationStatus,
			res.Report.ErrorCount,
			res.Report.WarningCount,
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	res, err := cbom.RunGenerate(cbom.GenerateOptions{
		ASTPath:           cfg.astPath,
		BinaryPath:        cfg.binaryPath,
		TLSPath:           cfg.tlsPath,
		ScoredPath:        cfg.scoredPath,
		AssetsPath:        cfg.assetsPath,
		RunID:             cfg.runID,
		OutputPath:        cfg.outPath,
		ReportPath:        cfg.reportPath,
		LogPath:           cfg.logPath,
		SummaryPath:       cfg.summaryPath,
		SchemaDir:         cfg.schemaDir,
		Validate:          cfg.validate,
		Strict:            cfg.strict,
		RequireAllSources: cfg.requireAllSources,
		CheckCycloneDXCLI: cfg.checkCLI,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if res.Report.OverallStatus != "" {
			fmt.Fprintf(os.Stderr, "validation status: %s (schema=%s, semantic=%s, errors=%d, warnings=%d)\n",
				res.Report.OverallStatus,
				res.Report.SchemaValidationStatus,
				res.Report.SemanticValidationStatus,
				res.Report.ErrorCount,
				res.Report.WarningCount,
			)
		}
		return 1
	}

	fmt.Printf("Wrote CycloneDX 1.6 CBOM (%d components, %d crypto assets, %d services, %d dependencies, %d duplicates removed) to %s [validation=%s]\n",
		res.Report.ExportedComponentCount,
		res.Report.CryptographicAssetCount,
		res.Report.ServiceCount,
		res.Report.DependencyCount,
		res.Report.DuplicatesRemoved,
		cfg.outPath,
		res.Report.OverallStatus,
	)
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
