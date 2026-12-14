package extractor

import (
	"os"
	"path/filepath"
	"testing"

	"vuln-alert-scanner/internal/storage"
)

func TestBuildNPMPURL(t *testing.T) {
	cases := []struct {
		name    string
		version string
		want    string
	}{
		{"@nestjs/core", "10.3.0", "pkg:npm/%40nestjs/core@10.3.0"},
		{"@prisma/client", "5.15.0", "pkg:npm/%40prisma/client@5.15.0"},
		{"lodash", "4.17.21", "pkg:npm/lodash@4.17.21"},
	}

	for _, tc := range cases {
		if got := BuildNPMPURL(tc.name, tc.version); got != tc.want {
			t.Errorf("BuildNPMPURL(%q, %q) = %q, want %q", tc.name, tc.version, got, tc.want)
		}
	}
}

func TestParseNPMLockfileBytes_ScopedNestedAndInternalFilter(t *testing.T) {
	lockJSON := `{
		"name": "order-service",
		"lockfileVersion": 3,
		"packages": {
			"": {
				"name": "order-service",
				"version": "1.0.0"
			},
			"node_modules/@nestjs/core": {
				"version": "10.3.0"
			},
			"node_modules/@prisma/client": {
				"version": "5.15.0"
			},
			"node_modules/@nestjs/core/node_modules/tslib": {
				"version": "2.6.2"
			},
			"node_modules/@mycompany/auth-sdk": {
				"version": "1.2.0"
			},
			"node_modules/@internal/logger": {
				"version": "0.4.0"
			},
			"node_modules/local-workspace-pkg": {
				"version": "0.1.0",
				"link": true
			},
			"node_modules/axios": {
				"version": "1.6.0"
			}
		}
	}`

	filter := NewFilter([]string{"npm"}, []string{"@mycompany/", "@internal/"})
	res, err := ParseNPMLockfileBytes([]byte(lockJSON), filter)
	if err != nil {
		t.Fatalf("ParseNPMLockfileBytes error: %v", err)
	}

	wantPURLs := map[string]bool{
		"pkg:npm/%40nestjs/core@10.3.0":   true,
		"pkg:npm/%40prisma/client@5.15.0": true,
		"pkg:npm/tslib@2.6.2":             true,
		"pkg:npm/axios@1.6.0":             true,
	}

	if len(res.Packages) != len(wantPURLs) {
		t.Fatalf("got %d packages (%v), want %d", len(res.Packages), res.AllPURLs(), len(wantPURLs))
	}

	for _, pkg := range res.Packages {
		if !wantPURLs[pkg.PURL] {
			t.Errorf("unexpected PURL in public list: %s", pkg.PURL)
		}
	}

	if _, leaked := res.ByImportAs["@mycompany/auth-sdk"]; leaked {
		t.Fatalf("internal package @mycompany/auth-sdk must not be included")
	}
	if _, leaked := res.ByImportAs["@internal/logger"]; leaked {
		t.Fatalf("internal package @internal/logger must not be included")
	}
	if _, leaked := res.ByImportAs["local-workspace-pkg"]; leaked {
		t.Fatalf("linked local package must not be included")
	}
}

func TestMapTypeScriptImports_ProtectsPathAliasesAndExcludesFiles(t *testing.T) {
	tmpDir := t.TempDir()

	lockJSON := `{
		"lockfileVersion": 3,
		"packages": {
			"": { "name": "order-service", "version": "1.0.0" },
			"node_modules/@nestjs/common": { "version": "10.3.0" },
			"node_modules/@prisma/client": { "version": "5.15.0" },
			"node_modules/lodash": { "version": "4.17.20" },
			"node_modules/@mycompany/shared": { "version": "2.0.0" }
		}
	}`
	if err := os.WriteFile(filepath.Join(tmpDir, "package-lock.json"), []byte(lockJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid NestJS service file with multiline import, subpath import, require, internal pkg, and TS path alias.
	appServiceTS := `import {
  Injectable,
  Logger,
} from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
import { AuthGuard } from '@modules/auth/guards';
import { Helper } from '@app/common';
import { secretUtil } from '@mycompany/shared';
import * as fp from 'lodash/fp';
// import { Fake } from 'lodash';
/*
import { BlockCommented } from '@prisma/client';
*/
const pkg = require('lodash');
`
	writeTestFile(t, filepath.Join(tmpDir, "src", "orders", "orders.service.ts"), appServiceTS)

	// Excluded files & directories that must be ignored.
	writeTestFile(t, filepath.Join(tmpDir, "src", "orders", "orders.service.spec.ts"), `import { Injectable } from '@nestjs/common';`)
	writeTestFile(t, filepath.Join(tmpDir, "src", "types.d.ts"), `import { PrismaClient } from '@prisma/client';`)
	writeTestFile(t, filepath.Join(tmpDir, "dist", "orders.service.ts"), `import { Injectable } from '@nestjs/common';`)
	writeTestFile(t, filepath.Join(tmpDir, "node_modules", "foo", "index.ts"), `import { Injectable } from '@nestjs/common';`)

	filter := NewFilter([]string{"npm"}, []string{"@mycompany/"})
	lockRes, err := ParseNPMLockfile(tmpDir, filter)
	if err != nil {
		t.Fatalf("ParseNPMLockfile failed: %v", err)
	}

	repo := storage.NewInMemoryMappingRepo()
	if err := MapTypeScriptImports(tmpDir, "order-service", lockRes, repo); err != nil {
		t.Fatalf("MapTypeScriptImports failed: %v", err)
	}

	// Verify expected PURLs and line numbers.
	nestLocs := repo.GetByPURL("pkg:npm/%40nestjs/common@10.3.0")
	if len(nestLocs) != 1 || nestLocs[0].FilePath != "src/orders/orders.service.ts" || nestLocs[0].Line != 4 {
		t.Errorf("unexpected @nestjs/common locations: %+v", nestLocs)
	}

	prismaLocs := repo.GetByPURL("pkg:npm/%40prisma/client@5.15.0")
	if len(prismaLocs) != 1 || prismaLocs[0].Line != 5 {
		t.Errorf("unexpected @prisma/client locations: %+v", prismaLocs)
	}

	lodashLocs := repo.GetByPURL("pkg:npm/lodash@4.17.20")
	if len(lodashLocs) != 2 || lodashLocs[0].Line != 9 || lodashLocs[1].Line != 14 {
		t.Errorf("unexpected lodash locations: %+v", lodashLocs)
	}

	// Ensure TS path aliases (@modules/auth, @app/common) and internal packages (@mycompany/shared) were never mapped.
	used := repo.UsedPURLs()
	if len(used) != 3 {
		t.Errorf("expected exactly 3 mapped public PURLs, got %d: %v", len(used), used)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
