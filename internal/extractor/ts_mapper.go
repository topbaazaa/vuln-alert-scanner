package extractor

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"vuln-alert-scanner/internal/storage"
)

var (
	excludedDirs = map[string]struct{}{
		"node_modules": {},
		"dist":         {},
		"build":        {},
		"coverage":     {},
		".git":         {},
		".next":        {},
	}

	// Matches ES import/export from clauses (supports both single-line and closing line of multi-line imports).
	reFromClause = regexp.MustCompile(`\bfrom\s*['"]([^'"]+)['"]`)
	// Matches side-effect imports: import 'reflect-metadata';
	reSideEffectImport = regexp.MustCompile(`^\s*import\s+['"]([^'"]+)['"]`)
	// Matches CommonJS require('pkg')
	reRequire = regexp.MustCompile(`\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)`)
	// Matches dynamic import('pkg')
	reDynamicImport = regexp.MustCompile(`\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)`)
)

// MapTypeScriptImports scans .ts files inside repoDir and records PURL -> CodeLocation mappings
// into repo. Any specifier not present in lockRes (such as NestJS tsconfig Path Aliases like
// "@app/common" or "@modules/auth") is automatically ignored.
func MapTypeScriptImports(repoDir, repoName string, lockRes *LockfileResult, repo storage.MappingRepository) error {
	if lockRes == nil || repo == nil {
		return nil
	}

	cleanRoot := filepath.Clean(repoDir)
	return filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		name := d.Name()
		if d.IsDir() {
			if path != cleanRoot {
				if _, skip := excludedDirs[name]; skip {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if !shouldScanTSFile(name) {
			return nil
		}

		relPath, err := filepath.Rel(cleanRoot, path)
		if err != nil {
			relPath = path
		}
		relPath = filepath.ToSlash(relPath)

		if err := scanTSFile(path, repoName, relPath, lockRes, repo); err != nil {
			return fmt.Errorf("scan %s: %w", relPath, err)
		}
		return nil
	})
}

func shouldScanTSFile(fileName string) bool {
	lower := strings.ToLower(fileName)
	if !strings.HasSuffix(lower, ".ts") {
		return false
	}
	if strings.HasSuffix(lower, ".spec.ts") ||
		strings.HasSuffix(lower, ".test.ts") ||
		strings.HasSuffix(lower, ".d.ts") {
		return false
	}
	return true
}

func scanTSFile(absPath, repoName, relPath string, lockRes *LockfileResult, repo storage.MappingRepository) error {
	f, err := os.Open(absPath)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow long lines (e.g., generated Prisma client helpers or minified snippets) up to 1MB.
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	lineNum := 0
	inBlockComment := false

	for scanner.Scan() {
		lineNum++
		line := stripComments(scanner.Text(), &inBlockComment)
		if strings.TrimSpace(line) == "" {
			continue
		}

		specifiers := extractSpecifiersFromLine(line)
		for _, spec := range specifiers {
			pkgName := normalizeNPMSpecifier(spec)
			if pkgName == "" {
				continue
			}

			// TypeScript Path Alias Protection:
			// Only accept packages that actually exist in the parsed public package-lock.json map.
			matchedPkgs, ok := lockRes.ByImportAs[pkgName]
			if !ok || len(matchedPkgs) == 0 {
				continue
			}

			loc := storage.CodeLocation{
				Repo:     repoName,
				FilePath: relPath,
				Line:     lineNum,
			}

			// Prefer top-level direct node_modules/<pkg> if present; otherwise associate all matched versions.
			recordedDirect := false
			for _, pkg := range matchedPkgs {
				if pkg.IsDirect {
					repo.Add(pkg.PURL, loc)
					recordedDirect = true
				}
			}
			if !recordedDirect {
				for _, pkg := range matchedPkgs {
					repo.Add(pkg.PURL, loc)
				}
			}
		}
	}

	return scanner.Err()
}

func extractSpecifiersFromLine(line string) []string {
	var specs []string
	for _, re := range []*regexp.Regexp{reFromClause, reSideEffectImport, reRequire, reDynamicImport} {
		matches := re.FindAllStringSubmatch(line, -1)
		for _, m := range matches {
			if len(m) >= 2 && m[1] != "" {
				specs = append(specs, m[1])
			}
		}
	}
	return specs
}

// normalizeNPMSpecifier converts an import specifier (possibly with a subpath) into its npm package name.
// Returns "" for relative paths, absolute paths, and node: built-in specifiers.
func normalizeNPMSpecifier(spec string) string {
	s := strings.TrimSpace(spec)
	if s == "" ||
		strings.HasPrefix(s, ".") ||
		strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "node:") {
		return ""
	}

	parts := strings.Split(s, "/")
	if strings.HasPrefix(s, "@") {
		if len(parts) < 2 || parts[0] == "@" || parts[1] == "" {
			return ""
		}
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// stripComments removes single-line (//) and block (/* ... */) comments from a line,
// while preserving string literals so URLs or scoped packages inside quotes remain intact.
func stripComments(line string, inBlockComment *bool) string {
	var b strings.Builder
	b.Grow(len(line))

	var quote byte
	escaped := false

	for i := 0; i < len(line); i++ {
		c := line[i]

		if *inBlockComment {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlockComment = false
				i++
			}
			continue
		}

		if quote != 0 {
			b.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}

		if c == '\'' || c == '"' || c == '`' {
			quote = c
			b.WriteByte(c)
			continue
		}

		if c == '/' && i+1 < len(line) {
			if line[i+1] == '/' {
				break
			}
			if line[i+1] == '*' {
				*inBlockComment = true
				i++
				continue
			}
		}

		b.WriteByte(c)
	}

	return b.String()
}
