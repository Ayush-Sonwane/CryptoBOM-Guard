package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// InputFinding accepts findings from any scanner (ast, binary, tls).
// Unknown extra JSON fields are ignored automatically; id/risk fields may already exist.
type InputFinding struct {
	ID         string  `json:"id"`
	Source     string  `json:"source"`
	Algorithm  string  `json:"algorithm"`
	KeySize    *int    `json:"key_size"`
	Location   string  `json:"location"`
	Service    *string `json:"service"`
	Confidence string  `json:"confidence"`
}

// ScoredFinding keeps the frozen team field order.
// id is preserved if present and omitted if absent.
type ScoredFinding struct {
	ID          string  `json:"id,omitempty"`
	Source      string  `json:"source"`
	Algorithm   string  `json:"algorithm"`
	KeySize     *int    `json:"key_size"`
	Location    string  `json:"location"`
	Service     *string `json:"service"`
	Confidence  string  `json:"confidence"`
	Risk        string  `json:"risk"`
	Reason      string  `json:"reason"`
	Replacement string  `json:"replacement"`
}

// PatternAlias maps composite algorithm strings (e.g. AES-128-GCM, AES-256-CBC)
// to a canonical algorithm name and optional key size capture group.
type PatternAlias struct {
	Regex        string `yaml:"regex"`
	Algorithm    string `yaml:"algorithm"`
	KeySizeGroup int    `yaml:"key_size_group"`

	re *regexp.Regexp
}

// Policy defines the YAML-driven risk scoring configuration.
type Policy struct {
	RiskLevels     []string          `yaml:"risk_levels"`
	Default        Outcome           `yaml:"default"`
	Aliases        map[string]string `yaml:"aliases"`
	PatternAliases []PatternAlias    `yaml:"pattern_aliases"`
	Rules          []Rule            `yaml:"rules"`

	levelSet map[string]bool
	aliasMap map[string]string
}

// Outcome is the score applied when a rule (or default) matches.
type Outcome struct {
	Risk        string `yaml:"risk"`
	Reason      string `yaml:"reason"`
	Replacement string `yaml:"replacement"`
}

// Rule is a single top-to-bottom policy rule (first match wins).
type Rule struct {
	Name        string `yaml:"name"`
	Match       Match  `yaml:"match"`
	Risk        string `yaml:"risk"`
	Reason      string `yaml:"reason"`
	Replacement string `yaml:"replacement"`

	algSet       map[string]bool
	algRegex     *regexp.Regexp
	locRegex     *regexp.Regexp
	serviceRegex *regexp.Regexp
}

// Match holds optional ANDed conditions for a rule.
type Match struct {
	Algorithm      []string `yaml:"algorithm"`
	AlgorithmRegex string   `yaml:"algorithm_regex"`
	KeySizeLt      *int     `yaml:"key_size_lt"`
	KeySizeGte     *int     `yaml:"key_size_gte"`
	KeySizeNull    *bool    `yaml:"key_size_null"`
	Source         string   `yaml:"source"`
	LocationRegex  string   `yaml:"location_regex"`
	ServiceRegex   string   `yaml:"service_regex"`
}

// normalizeKey lowercases s and removes spaces and underscores so aliases
// and algorithm names match consistently (e.g. "SHA1", "sha_1", "Triple DES").
func normalizeKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "\t", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

// LoadPolicy reads and validates a policy YAML file.
func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	return ParsePolicy(data)
}

// ParsePolicy parses and validates raw policy YAML bytes.
func ParsePolicy(data []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("invalid policy YAML: %w", err)
	}
	if err := p.compile(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) compile() error {
	if len(p.RiskLevels) == 0 {
		return fmt.Errorf("policy must define at least one entry in risk_levels")
	}

	p.levelSet = make(map[string]bool, len(p.RiskLevels))
	for _, lvl := range p.RiskLevels {
		if lvl == "" {
			return fmt.Errorf("policy risk_levels contains an empty level name")
		}
		p.levelSet[lvl] = true
	}

	if !p.levelSet[p.Default.Risk] {
		return fmt.Errorf("policy default.risk %q is not in risk_levels %v", p.Default.Risk, p.RiskLevels)
	}

	p.aliasMap = make(map[string]string, len(p.Aliases))
	for k, v := range p.Aliases {
		p.aliasMap[normalizeKey(k)] = v
	}

	for i := range p.PatternAliases {
		pa := &p.PatternAliases[i]
		if strings.TrimSpace(pa.Regex) == "" {
			return fmt.Errorf("pattern_aliases[%d] has an empty regex", i)
		}
		if strings.TrimSpace(pa.Algorithm) == "" {
			return fmt.Errorf("pattern_aliases[%d] has an empty algorithm", i)
		}
		re, err := regexp.Compile(pa.Regex)
		if err != nil {
			return fmt.Errorf("pattern_aliases[%d] has invalid regex %q: %w", i, pa.Regex, err)
		}
		if pa.KeySizeGroup < 0 || pa.KeySizeGroup > re.NumSubexp() {
			return fmt.Errorf("pattern_aliases[%d] key_size_group %d out of range (regex has %d groups)", i, pa.KeySizeGroup, re.NumSubexp())
		}
		pa.re = re
	}

	for i := range p.Rules {
		r := &p.Rules[i]
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("rules[%d]", i)
		}
		if !p.levelSet[r.Risk] {
			return fmt.Errorf("rule %q has unknown risk level %q (allowed: %v)", label, r.Risk, p.RiskLevels)
		}

		if r.Match.Algorithm != nil && len(r.Match.Algorithm) == 0 {
			return fmt.Errorf("rule %q has an empty algorithm list", label)
		}

		if len(r.Match.Algorithm) > 0 {
			r.algSet = make(map[string]bool, len(r.Match.Algorithm))
			for _, a := range r.Match.Algorithm {
				if strings.TrimSpace(a) == "" {
					return fmt.Errorf("rule %q has an empty algorithm entry (if you meant NULL, quote it as \"NULL\")", label)
				}
				r.algSet[normalizeKey(p.CanonicalAlgorithm(a))] = true
			}
		}

		if r.Match.Source != "" && strings.TrimSpace(r.Match.Source) == "" {
			return fmt.Errorf("rule %q has a whitespace-only source condition", label)
		}

		hasMatchCondition := len(r.Match.Algorithm) > 0 ||
			r.Match.AlgorithmRegex != "" ||
			r.Match.KeySizeLt != nil ||
			r.Match.KeySizeGte != nil ||
			r.Match.KeySizeNull != nil ||
			strings.TrimSpace(r.Match.Source) != "" ||
			r.Match.LocationRegex != "" ||
			r.Match.ServiceRegex != ""
		if !hasMatchCondition {
			return fmt.Errorf("rule %q has no effective match condition", label)
		}

		var err error
		if r.Match.AlgorithmRegex != "" {
			r.algRegex, err = regexp.Compile(r.Match.AlgorithmRegex)
			if err != nil {
				return fmt.Errorf("rule %q has invalid algorithm_regex %q: %w", label, r.Match.AlgorithmRegex, err)
			}
		}
		if r.Match.LocationRegex != "" {
			r.locRegex, err = regexp.Compile(r.Match.LocationRegex)
			if err != nil {
				return fmt.Errorf("rule %q has invalid location_regex %q: %w", label, r.Match.LocationRegex, err)
			}
		}
		if r.Match.ServiceRegex != "" {
			r.serviceRegex, err = regexp.Compile(r.Match.ServiceRegex)
			if err != nil {
				return fmt.Errorf("rule %q has invalid service_regex %q: %w", label, r.Match.ServiceRegex, err)
			}
		}
	}

	return nil
}

// CanonicalAlgorithm resolves aliases case-insensitively (ignoring spaces and underscores).
func (p *Policy) CanonicalAlgorithm(raw string) string {
	alg, _ := p.resolveAlgorithm(raw)
	return alg
}

// resolveAlgorithm maps raw algorithm strings through aliases and pattern_aliases,
// returning the canonical name and an optional key size inferred from the name.
func (p *Policy) resolveAlgorithm(raw string) (string, *int) {
	norm := normalizeKey(raw)
	if canonical, ok := p.aliasMap[norm]; ok {
		return canonical, nil
	}
	trimmed := strings.TrimSpace(raw)
	for i := range p.PatternAliases {
		pa := &p.PatternAliases[i]
		matches := pa.re.FindStringSubmatch(trimmed)
		if matches == nil {
			continue
		}
		var inferred *int
		if pa.KeySizeGroup > 0 && matches[pa.KeySizeGroup] != "" {
			if bits, err := strconv.Atoi(matches[pa.KeySizeGroup]); err == nil && bits > 0 {
				inferred = &bits
			}
		}
		return pa.Algorithm, inferred
	}
	return trimmed, nil
}

func (r *Rule) matches(f InputFinding, canonicalAlg string, effectiveKeySize *int) bool {
	if r.algSet != nil && !r.algSet[normalizeKey(canonicalAlg)] {
		return false
	}
	if r.algRegex != nil && !r.algRegex.MatchString(canonicalAlg) {
		return false
	}
	if r.Match.KeySizeNull != nil {
		isNull := effectiveKeySize == nil
		if isNull != *r.Match.KeySizeNull {
			return false
		}
	}
	if r.Match.KeySizeLt != nil {
		if effectiveKeySize == nil || *effectiveKeySize >= *r.Match.KeySizeLt {
			return false
		}
	}
	if r.Match.KeySizeGte != nil {
		if effectiveKeySize == nil || *effectiveKeySize < *r.Match.KeySizeGte {
			return false
		}
	}
	if r.Match.Source != "" && !strings.EqualFold(f.Source, r.Match.Source) {
		return false
	}
	if r.locRegex != nil && !r.locRegex.MatchString(f.Location) {
		return false
	}
	if r.serviceRegex != nil {
		svc := ""
		if f.Service != nil {
			svc = *f.Service
		}
		if !r.serviceRegex.MatchString(svc) {
			return false
		}
	}
	return true
}

// Score evaluates a single finding against the policy (first matching rule wins).
func (p *Policy) Score(f InputFinding) ScoredFinding {
	canonical, inferredSize := p.resolveAlgorithm(f.Algorithm)
	effectiveKeySize := f.KeySize
	if effectiveKeySize == nil {
		effectiveKeySize = inferredSize
	}
	outcome := p.Default

	for i := range p.Rules {
		if p.Rules[i].matches(f, canonical, effectiveKeySize) {
			outcome = Outcome{
				Risk:        p.Rules[i].Risk,
				Reason:      p.Rules[i].Reason,
				Replacement: p.Rules[i].Replacement,
			}
			break
		}
	}

	return ScoredFinding{
		ID:          f.ID,
		Source:      f.Source,
		Algorithm:   f.Algorithm,
		KeySize:     f.KeySize,
		Location:    f.Location,
		Service:     f.Service,
		Confidence:  f.Confidence,
		Risk:        outcome.Risk,
		Reason:      outcome.Reason,
		Replacement: outcome.Replacement,
	}
}

// ScoreAll scores every finding in order.
func (p *Policy) ScoreAll(findings []InputFinding) []ScoredFinding {
	out := make([]ScoredFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, p.Score(f))
	}
	return out
}

// parseArgs parses CLI arguments in ANY order so both
// `risk-engine findings.json --policy policy.yaml -o scored.json` and
// `risk-engine --policy policy.yaml -o scored.json findings.json` work.
func parseArgs(args []string) (inputPath, policyPath, outputPath string, err error) {
	policyPath = "policy.yaml"
	outputPath = "scored.json"

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			return "", "", "", fmt.Errorf("usage: risk-engine <findings.json> [--policy policy.yaml] [-o scored.json]")
		case arg == "--policy" || arg == "-policy":
			if i+1 >= len(args) {
				return "", "", "", fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			policyPath = args[i]
		case strings.HasPrefix(arg, "--policy="):
			policyPath = strings.TrimPrefix(arg, "--policy=")
		case strings.HasPrefix(arg, "-policy="):
			policyPath = strings.TrimPrefix(arg, "-policy=")
		case arg == "-o" || arg == "--output" || arg == "-output":
			if i+1 >= len(args) {
				return "", "", "", fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			outputPath = args[i]
		case strings.HasPrefix(arg, "-o="):
			outputPath = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			outputPath = strings.TrimPrefix(arg, "--output=")
		case strings.HasPrefix(arg, "-"):
			return "", "", "", fmt.Errorf("unknown flag %q", arg)
		default:
			if inputPath != "" {
				return "", "", "", fmt.Errorf("unexpected extra argument %q", arg)
			}
			inputPath = arg
		}
	}

	if inputPath == "" {
		return "", "", "", fmt.Errorf("missing input file; usage: risk-engine <findings.json> [--policy policy.yaml] [-o scored.json]")
	}
	return inputPath, policyPath, outputPath, nil
}

func main() {
	inputPath, policyPath, outputPath, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	policy, err := LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy error: %v\n", err)
		os.Exit(1)
	}

	rawInput, err := os.ReadFile(inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}

	var inputs []InputFinding
	if err := json.Unmarshal(rawInput, &inputs); err != nil {
		fmt.Fprintf(os.Stderr, "invalid input JSON %q: %v\n", inputPath, err)
		os.Exit(1)
	}

	scored := policy.ScoreAll(inputs)

	outBytes, err := json.MarshalIndent(scored, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error marshaling output JSON: %v\n", err)
		os.Exit(1)
	}
	outBytes = append(outBytes, '\n')

	dir := filepath.Dir(outputPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "error creating output directory %q: %v\n", dir, err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(outputPath, outBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing output file %q: %v\n", outputPath, err)
		os.Exit(1)
	}

	counts := make(map[string]int, len(policy.RiskLevels))
	for _, s := range scored {
		counts[s.Risk]++
	}

	fmt.Printf("Risk summary (%d findings written to %s):\n", len(scored), outputPath)
	for _, lvl := range policy.RiskLevels {
		fmt.Printf("  %-8s: %d\n", lvl, counts[lvl])
	}
}
