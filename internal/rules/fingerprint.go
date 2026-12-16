package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Fingerprint returns a SHA-256 over every file in the rules directory
// (relative path and content), skipping dot-files and dot-directories
// such as .git, in-progress "*.tmp" files and the slash-separated
// relative paths in exclude (runtime output such as the recommender
// report), plus the number of files hashed. Two directories with the
// same files and contents have the same fingerprint regardless of
// timestamps. A missing directory hashes as empty.
func Fingerprint(dir string, exclude ...string) (string, int, error) {
	skip := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		skip[filepath.ToSlash(filepath.Clean(e))] = true
	}
	h := sha256.New()
	files := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == dir && os.IsNotExist(err) {
				return filepath.SkipAll
			}
			return err
		}
		if path != dir && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if skip[filepath.ToSlash(rel)] || strings.HasSuffix(d.Name(), ".tmp") {
			return nil
		}
		sum := "unreadable"
		if b, err := os.ReadFile(path); err == nil {
			s := sha256.Sum256(b)
			sum = hex.EncodeToString(s[:])
		}
		h.Write([]byte(filepath.ToSlash(rel)))
		h.Write([]byte{0})
		h.Write([]byte(sum))
		h.Write([]byte{'\n'})
		files++
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}
