package cbom

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// WriteAtomic writes bytes safely to targetPath by writing to a temporary file in the same
// directory, syncing it to disk, closing it, and atomically replacing the destination.
// On failure, the temporary file is removed and the previous destination file remains untouched.
func WriteAtomic(targetPath string, data []byte) error {
	if targetPath == "" {
		return fmt.Errorf("target path is empty")
	}
	dir := filepath.Dir(targetPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".cbom-tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file %q: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file %q: %w", tmpPath, err)
	}
	if err := tmp.Chmod(0o644); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary file %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file %q: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		// On Windows, Rename fails if targetPath exists on some older FS / locked filesystems;
		// retry via replace sequence only after checking error.
		if runtime.GOOS == "windows" {
			backupPath := targetPath + ".bak"
			_ = os.Remove(backupPath)
			hadPrev := false
			if _, statErr := os.Stat(targetPath); statErr == nil {
				if renErr := os.Rename(targetPath, backupPath); renErr == nil {
					hadPrev = true
				}
			}
			if renErr := os.Rename(tmpPath, targetPath); renErr != nil {
				if hadPrev {
					_ = os.Rename(backupPath, targetPath)
				}
				return fmt.Errorf("replace %q atomically: %w", targetPath, renErr)
			}
			if hadPrev {
				_ = os.Remove(backupPath)
			}
			cleanup = false
			return nil
		}
		return fmt.Errorf("atomic rename %q -> %q: %w", tmpPath, targetPath, err)
	}
	cleanup = false
	return nil
}

// ExportJSON marshals v with stable indentation and writes it atomically to targetPath.
func ExportJSON(targetPath string, v interface{}) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal JSON for %q: %w", targetPath, err)
	}
	data = append(data, '\n')
	if err := WriteAtomic(targetPath, data); err != nil {
		return nil, err
	}
	return data, nil
}

// ExportCBOM writes a validated CBOM JSON document atomically to targetPath.
func ExportCBOM(targetPath string, cbomDoc CBOM) ([]byte, error) {
	return ExportJSON(targetPath, cbomDoc)
}
