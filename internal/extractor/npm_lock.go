package extractor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Package represents a public open-source dependency extracted from a lockfile.
type Package struct {
	Ecosystem string
	Name      string // Real npm package name (e.g. "@nestjs/core")
	ImportAs  string // Name used in import statements (differs from Name only for npm aliases)
	Version   string
	PURL      string
	IsDirect  bool // True when installed at top-level node_modules/<pkg>
}

// LockfileResult holds public packages extracted from package-lock.json.
type LockfileResult struct {
	Packages   []Package            // Deduplicated by PURL, sorted deterministically
	ByPURL     map[string]Package   // PURL -> Package
	ByImportAs map[string][]Package // Import name -> matching Package(s), direct first
}

type npmLockfile struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]npmLockPackage `json:"packages"`
	Dependencies    map[string]npmLockDepV1   `json:"dependencies"`
}

type npmLockPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Link    bool   `json:"link"`
}

type npmLockDepV1 struct {
	Version      string                  `json:"version"`
	Dependencies map[string]npmLockDepV1 `json:"dependencies"`
}

// BuildNPMPURL builds a standard Package URL for an npm package.
// Per PURL spec and project rules, scoped packages encode '@' as '%40' while keeping '/'.
// Example: "@nestjs/core", "10.3.0" -> "pkg:npm/%40nestjs/core@10.3.0".
func BuildNPMPURL(name, version string) string {
	encoded := name
	if strings.HasPrefix(encoded, "@") {
		encoded = "%40" + encoded[1:]
	}
	return fmt.Sprintf("pkg:npm/%s@%s", encoded, version)
}

// ParseNPMLockfile reads <repoDir>/package-lock.json and extracts public npm packages.
func ParseNPMLockfile(repoDir string, filter *Filter) (*LockfileResult, error) {
	lockPath := filepath.Join(repoDir, "package-lock.json")
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("read package-lock.json: %w", err)
	}
	return ParseNPMLockfileBytes(data, filter)
}

// ParseNPMLockfileBytes parses package-lock.json content (v2/v3 packages map, with v1 fallback).
func ParseNPMLockfileBytes(data []byte, filter *Filter) (*LockfileResult, error) {
	if filter == nil {
		filter = NewFilter([]string{"npm"}, nil)
	}

	res := &LockfileResult{
		ByPURL:     make(map[string]Package),
		ByImportAs: make(map[string][]Package),
	}

	if !filter.IsEcosystemAllowed("npm") {
		return res, nil
	}

	var lf npmLockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}

	addPkg := func(importAs, realName, version string, isDirect bool) {
		importAs = strings.TrimSpace(importAs)
		realName = strings.TrimSpace(realName)
		version = strings.TrimSpace(version)
		if importAs == "" || realName == "" || version == "" {
			return
		}
		// Never allow internal packages (check both alias name and real package name).
		if !filter.AllowPublicPackage("npm", realName) || filter.IsInternalPackage(importAs) {
			return
		}
		// Skip file:/workspace:/link: local versions.
		if strings.HasPrefix(version, "file:") || strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "workspace:") {
			return
		}

		purl := BuildNPMPURL(realName, version)
		pkg := Package{
			Ecosystem: "npm",
			Name:      realName,
			ImportAs:  importAs,
			Version:   version,
			PURL:      purl,
			IsDirect:  isDirect,
		}

		if existing, exists := res.ByPURL[purl]; !exists {
			res.ByPURL[purl] = pkg
		} else if isDirect && !existing.IsDirect {
			existing.IsDirect = true
			res.ByPURL[purl] = existing
		}

		// Record under importAs (deduplicated per PURL).
		appendUniqueByPURL(&res.ByImportAs, importAs, pkg)
		if realName != importAs {
			appendUniqueByPURL(&res.ByImportAs, realName, pkg)
		}
	}

	if len(lf.Packages) > 0 {
		for pathKey, entry := range lf.Packages {
			if pathKey == "" || entry.Link || entry.Version == "" {
				continue
			}
			importAs, isDirect := extractPkgNameFromLockPath(pathKey)
			if importAs == "" {
				continue
			}
			realName := importAs
			if entry.Name != "" {
				realName = entry.Name
			}
			addPkg(importAs, realName, entry.Version, isDirect)
		}
	} else if len(lf.Dependencies) > 0 {
		var walkV1 func(deps map[string]npmLockDepV1, depth int)
		walkV1 = func(deps map[string]npmLockDepV1, depth int) {
			for name, dep := range deps {
				addPkg(name, name, dep.Version, depth == 0)
				if len(dep.Dependencies) > 0 {
					walkV1(dep.Dependencies, depth+1)
				}
			}
		}
		walkV1(lf.Dependencies, 0)
	}

	res.Packages = make([]Package, 0, len(res.ByPURL))
	for _, pkg := range res.ByPURL {
		res.Packages = append(res.Packages, pkg)
	}
	sort.Slice(res.Packages, func(i, j int) bool {
		return res.Packages[i].PURL < res.Packages[j].PURL
	})

	// Sort each ByImportAs slice so direct top-level packages come first, then by PURL.
	for name, list := range res.ByImportAs {
		sort.Slice(list, func(i, j int) bool {
			if list[i].IsDirect != list[j].IsDirect {
				return list[i].IsDirect
			}
			return list[i].PURL < list[j].PURL
		})
		res.ByImportAs[name] = list
	}

	return res, nil
}

// AllPURLs returns all extracted public PURLs in deterministic order.
func (r *LockfileResult) AllPURLs() []string {
	out := make([]string, 0, len(r.Packages))
	for _, p := range r.Packages {
		out = append(out, p.PURL)
	}
	return out
}

// extractPkgNameFromLockPath extracts the npm package name after the LAST "node_modules/" prefix.
// Example: "node_modules/@nestjs/core/node_modules/tslib" -> ("tslib", false)
// Example: "node_modules/@prisma/client" -> ("@prisma/client", true)
func extractPkgNameFromLockPath(pathKey string) (name string, isDirect bool) {
	const marker = "node_modules/"
	normalized := strings.ReplaceAll(pathKey, "\\", "/")
	idx := strings.LastIndex(normalized, marker)
	if idx == -1 {
		return "", false
	}
	name = strings.TrimPrefix(normalized[idx+len(marker):], "/")
	if name == "" {
		return "", false
	}
	isDirect = idx == 0
	return name, isDirect
}

func appendUniqueByPURL(m *map[string][]Package, key string, pkg Package) {
	list := (*m)[key]
	for i := range list {
		if list[i].PURL == pkg.PURL {
			if pkg.IsDirect && !list[i].IsDirect {
				list[i].IsDirect = true
			}
			return
		}
	}
	(*m)[key] = append(list, pkg)
}
