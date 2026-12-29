package cbom

import (
	"fmt"
	"sort"
	"strings"
)

// GraphResult holds the CycloneDX inventory components, services, and dependency graph.
type GraphResult struct {
	AssetComponents []Component
	Services        []Service
	Dependencies    []Dependency
	Warnings        []ValidationIssue
}

// BuildDependencies creates schema-valid CycloneDX components (applications, libraries,
// containers, etc.), services, and a strictly validated dependency graph connecting
// inventory assets -> services -> cryptographic assets without duplicate bom-refs,
// dangling references, self-dependencies, or fabricated relationships.
func BuildDependencies(findings []Finding, inventory *AssetInventory) GraphResult {
	res := GraphResult{}

	validRefs := make(map[string]bool)
	depMap := make(map[string]map[string]bool)

	addEdge := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		if _, ok := depMap[from]; !ok {
			depMap[from] = make(map[string]bool)
		}
		depMap[from][to] = true
	}

	// Register all cryptographic-asset component refs from findings.
	for _, f := range findings {
		if f.ComponentBOMRef != "" {
			validRefs[f.ComponentBOMRef] = true
		}
	}

	// Build components and services from optional asset inventory.
	assetIDToRef := make(map[string]string)
	serviceRefSet := make(map[string]*Service)

	if inventory != nil {
		// Sort inventory deterministically.
		assets := make([]AssetEntry, len(inventory.Assets))
		copy(assets, inventory.Assets)
		sort.Slice(assets, func(i, j int) bool {
			return assets[i].AssetID < assets[j].AssetID
		})

		for _, a := range assets {
			ref := assetBOMRef(a.AssetID)
			assetIDToRef[strings.ToLower(a.AssetID)] = ref
			if a.AssetName != "" {
				assetIDToRef[strings.ToLower(a.AssetName)] = ref
			}

			aType := strings.ToLower(strings.TrimSpace(a.Type))
			if aType == "service" {
				eps := make([]string, 0, len(a.Endpoints))
				for _, ep := range a.Endpoints {
					epIRI := toEndpointIRI(ep)
					if epIRI != "" && !containsString(eps, epIRI) {
						eps = append(eps, epIRI)
					}
				}
				svc := &Service{
					BOMRef:      ref,
					Name:        a.AssetName,
					Version:     a.Version,
					Description: a.Description,
					Endpoints:   eps,
					Properties:  buildAssetProperties(a),
				}
				serviceRefSet[ref] = svc
				validRefs[ref] = true
				continue
			}

			compType := mapInventoryComponentType(aType)
			res.AssetComponents = append(res.AssetComponents, Component{
				Type:        compType,
				BOMRef:      ref,
				Name:        a.AssetName,
				Version:     a.Version,
				Description: a.Description,
				Properties:  buildAssetProperties(a),
			})
			validRefs[ref] = true
		}

		// Add explicit inventory dependencies (only if target exists in validRefs).
		for _, a := range assets {
			fromRef := assetBOMRef(a.AssetID)
			for _, depID := range a.Dependencies {
				targetRef, ok := assetIDToRef[strings.ToLower(strings.TrimSpace(depID))]
				if !ok {
					res.Warnings = append(res.Warnings, ValidationIssue{
						Category: "dependency",
						Severity: "warning",
						Code:     "UNRESOLVED_ASSET_DEPENDENCY",
						Path:     fmt.Sprintf("$.assets[%s].dependencies", a.AssetID),
						Message:  fmt.Sprintf("asset %q declares dependency %q which is not present in assets inventory or findings; skipped", a.AssetID, depID),
					})
					continue
				}
				addEdge(fromRef, targetRef)
			}
		}
	}

	// Build CycloneDX service entries for services observed in findings (e.g., TLS SNI / service field).
	for _, f := range findings {
		if f.NormalizedService != "" {
			sRef := serviceBOMRef(f.NormalizedService)
			// Avoid colliding with an inventory asset that already has this ref.
			svc, exists := serviceRefSet[sRef]
			if !exists {
				// If a service in the inventory already owns this finding via service name, link to it.
				if f.MappedAssetRef != "" {
					if invSvc, ok := serviceRefSet[f.MappedAssetRef]; ok {
						svc = invSvc
						sRef = f.MappedAssetRef
					}
				}
			}
			if svc == nil {
				svc = &Service{
					BOMRef: sRef,
					Name:   f.NormalizedService,
					Properties: []Property{
						{Name: "cryptobom:owner", Value: f.Owner},
						{Name: "cryptobom:ownership-status", Value: f.OwnershipStatus},
					},
				}
				serviceRefSet[sRef] = svc
				validRefs[sRef] = true
			}
			// Add TLS endpoint when evidence is a network endpoint, formatted as a valid IRI reference
			// required by CycloneDX 1.6 services[].endpoints[]. Raw host:port remains in evidence.occurrences[].
			pl := ParseLocation(f.NormalizedLocation, f.Source, f.Line)
			if pl.IsEndpoint {
				epIRI := toEndpointIRI(pl.Raw)
				if !containsString(svc.Endpoints, epIRI) {
					svc.Endpoints = append(svc.Endpoints, epIRI)
				}
			}
			// Link service -> crypto asset.
			addEdge(sRef, f.ComponentBOMRef)

			// If finding maps to an inventory application/library component, link asset -> service.
			if f.MappedAssetRef != "" && f.MappedAssetRef != sRef && validRefs[f.MappedAssetRef] {
				addEdge(f.MappedAssetRef, sRef)
			}
		} else if f.MappedAssetRef != "" && validRefs[f.MappedAssetRef] {
			// Direct link asset -> crypto asset when no intermediate service exists.
			addEdge(f.MappedAssetRef, f.ComponentBOMRef)
		}

		// Finding-level declared dependencies (only to known refs; no fabrication).
		for _, depRef := range f.Dependencies {
			depTrim := strings.TrimSpace(depRef)
			if depTrim == "" {
				continue
			}
			if validRefs[depTrim] {
				addEdge(f.ComponentBOMRef, depTrim)
			} else if targetRef, ok := assetIDToRef[strings.ToLower(depTrim)]; ok && validRefs[targetRef] {
				addEdge(f.ComponentBOMRef, targetRef)
			}
		}
	}

	// Materialize sorted services.
	svcRefs := make([]string, 0, len(serviceRefSet))
	for ref := range serviceRefSet {
		svcRefs = append(svcRefs, ref)
	}
	sort.Strings(svcRefs)
	for _, ref := range svcRefs {
		svc := serviceRefSet[ref]
		sort.Strings(svc.Endpoints)
		sortProperties(svc.Properties)
		res.Services = append(res.Services, *svc)
	}

	// Ensure every valid ref with edges emits a dependency entry, filtering out any invalid/self ref.
	allDepRefs := make([]string, 0, len(depMap))
	for ref := range depMap {
		if validRefs[ref] {
			allDepRefs = append(allDepRefs, ref)
		}
	}
	sort.Strings(allDepRefs)
	for _, ref := range allDepRefs {
		targets := make([]string, 0, len(depMap[ref]))
		for t := range depMap[ref] {
			if t != ref && validRefs[t] {
				targets = append(targets, t)
			}
		}
		sort.Strings(targets)
		if len(targets) > 0 {
			res.Dependencies = append(res.Dependencies, Dependency{
				Ref:       ref,
				DependsOn: targets,
			})
		}
	}

	return res
}

func mapInventoryComponentType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "application", "framework", "library", "container", "platform",
		"operating-system", "device", "device-driver", "firmware", "file",
		"machine-learning-model", "data":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "application"
	}
}

func buildAssetProperties(a AssetEntry) []Property {
	props := []Property{
		{Name: "cryptobom:asset-id", Value: a.AssetID},
	}
	owner := strings.TrimSpace(a.Owner)
	if owner == "" {
		owner = OwnerUnmapped
		props = append(props, Property{Name: "cryptobom:ownership-status", Value: OwnerUnmapped})
	} else {
		props = append(props, Property{Name: "cryptobom:ownership-status", Value: "mapped"})
	}
	props = append(props, Property{Name: "cryptobom:owner", Value: owner})
	if a.Application != "" {
		props = append(props, Property{Name: "cryptobom:application", Value: a.Application})
	}
	if a.Environment != "" {
		props = append(props, Property{Name: "cryptobom:environment", Value: a.Environment})
	}
	if a.Criticality != "" {
		props = append(props, Property{Name: "cryptobom:criticality", Value: strings.ToLower(a.Criticality)})
	}
	if a.Tier0 {
		props = append(props, Property{Name: "cryptobom:tier0", Value: "true"})
	}
	sortProperties(props)
	return props
}

func sortProperties(props []Property) {
	sort.Slice(props, func(i, j int) bool {
		if props[i].Name != props[j].Name {
			return props[i].Name < props[j].Name
		}
		return props[i].Value < props[j].Value
	})
}

// toEndpointIRI ensures service endpoints satisfy CycloneDX 1.6 iri-reference validation.
// Bare IPv4/IPv6/hostname endpoints are prefixed with "tls://" while existing URI schemes are preserved.
func toEndpointIRI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		return trimmed
	}
	if strings.Contains(trimmed, ":") && !strings.HasPrefix(trimmed, "[") && strings.Count(trimmed, ":") > 1 {
		// Bare IPv6 address without brackets or port.
		return "tls://[" + trimmed + "]"
	}
	return "tls://" + trimmed
}
