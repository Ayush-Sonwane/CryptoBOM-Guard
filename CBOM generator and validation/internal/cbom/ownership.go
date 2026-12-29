package cbom

import (
	"fmt"
	"path/filepath"
	"strings"
)

// MapAssets links normalized findings to ownership and criticality metadata from an
// optional AssetInventory (assets.json). Missing ownership is explicitly recorded as
// OwnerUnmapped ("unmapped") and reported as a warning without fabricating owners.
func MapAssets(findings []Finding, inventory *AssetInventory) OwnershipResult {
	res := OwnershipResult{
		Inventory:       inventory,
		OwnerByAssetRef: make(map[string]string),
	}

	var assets []AssetEntry
	if inventory != nil {
		assets = inventory.Assets
	}

	tier0Set := make(map[string]bool)
	mappedInventoryIDs := make(map[string]bool)
	unmappedRefs := make(map[string]bool)

	for i := range findings {
		f := &findings[i]
		matched := matchAsset(f, assets)
		if matched != nil {
			mappedInventoryIDs[matched.AssetID] = true
			f.MappedAssetRef = assetBOMRef(matched.AssetID)
			if f.AssetID == "" {
				f.AssetID = matched.AssetID
			}
			if f.AssetName == "" {
				f.AssetName = matched.AssetName
			}
			if f.Application == "" {
				f.Application = matched.Application
			}
			if f.Environment == "" {
				f.Environment = matched.Environment
			}
			if f.Criticality == "" {
				f.Criticality = strings.ToLower(strings.TrimSpace(matched.Criticality))
			}
			if f.Tier0 == nil && matched.Tier0 {
				t := true
				f.Tier0 = &t
			}
			if strings.TrimSpace(f.Owner) == "" && strings.TrimSpace(matched.Owner) != "" {
				f.Owner = strings.TrimSpace(matched.Owner)
			}
		}

		// Determine final ownership status without fabricating an owner.
		owner := strings.TrimSpace(f.Owner)
		if owner == "" || strings.EqualFold(owner, "unknown") || strings.EqualFold(owner, OwnerUnmapped) {
			f.Owner = OwnerUnmapped
			f.OwnershipStatus = OwnerUnmapped
			res.UnmappedFindingCount++
			unmappedRefs[f.ComponentBOMRef] = true
			res.Warnings = append(res.Warnings, ValidationIssue{
				Category: "ownership",
				Severity: "warning",
				Code:     "UNMAPPED_ASSET_OWNER",
				Path:     fmt.Sprintf("$.components[?(@.bom-ref=='%s')]", f.ComponentBOMRef),
				Message: fmt.Sprintf("finding %s (%s at %s) has no mapped owner; recorded as %q",
					f.ID, f.Algorithm, f.NormalizedLocation, OwnerUnmapped),
			})
		} else {
			f.Owner = owner
			f.OwnershipStatus = "mapped"
			res.MappedFindingCount++
		}

		res.OwnerByAssetRef[f.ComponentBOMRef] = f.Owner
		if f.Tier0 != nil && *f.Tier0 {
			tier0Set[f.ComponentBOMRef] = true
			if f.MappedAssetRef != "" {
				tier0Set[f.MappedAssetRef] = true
			}
		}
	}

	// Track Tier-0 inventory assets even if they had no direct finding.
	for _, a := range assets {
		if a.Tier0 {
			tier0Set[assetBOMRef(a.AssetID)] = true
		}
	}

	res.MappedAssetCount = len(mappedInventoryIDs)
	res.UnmappedAssetCount = len(unmappedRefs)
	res.Tier0Refs = sortedKeys(tier0Set)
	return res
}

func assetBOMRef(assetID string) string {
	return "asset-" + slugify(assetID)
}

func serviceBOMRef(serviceName string) string {
	return "svc-" + slugify(serviceName)
}

func matchAsset(f *Finding, assets []AssetEntry) *AssetEntry {
	if len(assets) == 0 {
		return nil
	}
	// 1. Exact AssetID match.
	if f.AssetID != "" {
		for i := range assets {
			if strings.EqualFold(assets[i].AssetID, f.AssetID) {
				return &assets[i]
			}
		}
	}
	// 2. Exact AssetName match.
	if f.AssetName != "" {
		for i := range assets {
			if strings.EqualFold(assets[i].AssetName, f.AssetName) {
				return &assets[i]
			}
		}
	}
	// 3. Exact Service match (against asset.Service, asset.Services, or asset.AssetID).
	if f.NormalizedService != "" {
		for i := range assets {
			a := &assets[i]
			if strings.EqualFold(a.Service, f.NormalizedService) {
				return a
			}
			for _, svc := range a.Services {
				if strings.EqualFold(svc, f.NormalizedService) {
					return a
				}
			}
		}
	}
	// 4. Exact Endpoint or Location match (normalizing slashes and optional URI schemes).
	normLoc := normalizePathForMatch(f.NormalizedLocation)
	normEP := stripEndpointScheme(f.NormalizedLocation)
	for i := range assets {
		a := &assets[i]
		for _, ep := range a.Endpoints {
			epTrim := strings.TrimSpace(ep)
			if strings.EqualFold(epTrim, f.NormalizedLocation) || strings.EqualFold(stripEndpointScheme(epTrim), normEP) {
				return a
			}
		}
		for _, loc := range a.Locations {
			nl := normalizePathForMatch(loc)
			if nl != "" && strings.EqualFold(nl, normLoc) {
				return a
			}
		}
	}
	// 5. Location prefix match (longest prefix wins for deterministic precision).
	var best *AssetEntry
	bestLen := 0
	for i := range assets {
		a := &assets[i]
		for _, pref := range a.LocationPrefixes {
			np := normalizePathForMatch(pref)
			if np != "" && strings.HasPrefix(strings.ToLower(normLoc), strings.ToLower(np)) {
				if len(np) > bestLen {
					bestLen = len(np)
					best = a
				}
			}
		}
	}
	return best
}

func normalizePathForMatch(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	return strings.ReplaceAll(filepath.ToSlash(trimmed), "\\", "/")
}

func stripEndpointScheme(ep string) string {
	trimmed := strings.TrimSpace(ep)
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		return trimmed[idx+3:]
	}
	return trimmed
}
