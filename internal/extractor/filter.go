package extractor

import "strings"

// Filter enforces Zero-Code-Exposure package boundaries by allowlisting ecosystems
// and excluding internal/private organization packages before any external lookup.
type Filter struct {
	allowedEcosystems map[string]struct{}
	internalPrefixes  []string
}

// NewFilter constructs a package filter from configured ecosystems and internal prefixes.
func NewFilter(allowedEcosystems, internalPrefixes []string) *Filter {
	ecos := make(map[string]struct{}, len(allowedEcosystems))
	for _, e := range allowedEcosystems {
		if trimmed := strings.ToLower(strings.TrimSpace(e)); trimmed != "" {
			ecos[trimmed] = struct{}{}
		}
	}
	if len(ecos) == 0 {
		ecos["npm"] = struct{}{}
	}

	prefixes := make([]string, 0, len(internalPrefixes))
	for _, p := range internalPrefixes {
		if trimmed := strings.ToLower(strings.TrimSpace(p)); trimmed != "" {
			prefixes = append(prefixes, trimmed)
		}
	}

	return &Filter{
		allowedEcosystems: ecos,
		internalPrefixes:  prefixes,
	}
}

// IsEcosystemAllowed reports whether the given ecosystem (e.g. "npm") is enabled.
func (f *Filter) IsEcosystemAllowed(ecosystem string) bool {
	_, ok := f.allowedEcosystems[strings.ToLower(strings.TrimSpace(ecosystem))]
	return ok
}

// IsInternalPackage reports whether pkgName matches any configured internal prefix.
func (f *Filter) IsInternalPackage(pkgName string) bool {
	lower := strings.ToLower(strings.TrimSpace(pkgName))
	if lower == "" {
		return true
	}
	for _, prefix := range f.internalPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
		// Handle prefix provided without trailing slash for a scope (e.g. "@mycompany" matches "@mycompany/foo").
		if !strings.HasSuffix(prefix, "/") && strings.HasPrefix(lower, prefix+"/") {
			return true
		}
	}
	return false
}

// AllowPublicPackage returns true only if the ecosystem is allowlisted and the
// package name is not an internal organization package.
func (f *Filter) AllowPublicPackage(ecosystem, pkgName string) bool {
	return f.IsEcosystemAllowed(ecosystem) && !f.IsInternalPackage(pkgName)
}
