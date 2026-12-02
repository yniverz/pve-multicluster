// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ui serves the browser side: the stock web UI files exactly as pinned (upstream/), this
// project's own files (web/mc), the index page and the console pages.
package ui

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
)

// Manifest maps every upstream file (dist-relative path) to its SHA-256 (hex).
type Manifest map[string]string

// ParseManifest reads upstream/manifest.sha256 ("<sha256>  <path>" per line).
func ParseManifest(data []byte) (Manifest, error) {
	m := Manifest{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || name == "" || !fs.ValidPath(name) {
			return nil, fmt.Errorf("manifest line %d: malformed", n)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("manifest line %d: malformed hash", n)
		}
		if _, dup := m[name]; dup {
			return nil, fmt.Errorf("manifest line %d: duplicate path %s", n, name)
		}
		m[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, errors.New("manifest is empty")
	}
	return m, nil
}

// Verify checks that dist holds exactly the files of the manifest, byte for byte (hard rule 9):
// the hub never serves upstream files other than the pinned ones.
func Verify(dist fs.FS, m Manifest) error {
	seen := make(map[string]bool, len(m))
	var problems []string
	err := fs.WalkDir(dist, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		want, ok := m[name]
		if !ok {
			problems = append(problems, "unexpected file "+name)
			return nil
		}
		seen[name] = true
		got, err := hashFile(dist, name)
		if err != nil {
			return err
		}
		if got != want {
			problems = append(problems, "changed file "+name)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("upstream files: %w", err)
	}
	for name := range m {
		if !seen[name] {
			problems = append(problems, "missing file "+name)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		if len(problems) > 10 {
			problems = append(problems[:10], fmt.Sprintf("… and %d more", len(problems)-10))
		}
		return fmt.Errorf("upstream files differ from upstream/manifest.sha256 (run scripts/upstream-fetch.py): %s",
			strings.Join(problems, "; "))
	}
	return nil
}

func hashFile(fsys fs.FS, name string) (string, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
