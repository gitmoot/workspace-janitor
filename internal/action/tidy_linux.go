//go:build linux

package action

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/gitmoot/workspace-janitor/internal/core"
	"golang.org/x/sys/unix"
)

func validSingleComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsRune(name, '/') && !strings.ContainsRune(name, 0)
}

// receiptRelativeParts validates that item.Destination is canonical and that
// its receipt directory lies strictly below root at <root>/<CleanupID>/<ActionID>.
func receiptRelativeParts(root string, item core.CleanupItem) error {
	if !validSingleComponent(item.CleanupID) || !validSingleComponent(item.ActionID) {
		return fmt.Errorf("invalid receipt path components %q/%q", item.CleanupID, item.ActionID)
	}
	if !filepath.IsAbs(item.Destination) || filepath.Clean(item.Destination) != item.Destination {
		return fmt.Errorf("receipt destination must be absolute and canonical: %q", item.Destination)
	}
	receiptDir := filepath.Dir(item.Destination)
	wantDir := filepath.Join(root, item.CleanupID, item.ActionID)
	rel, err := filepath.Rel(root, receiptDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || receiptDir != wantDir {
		return fmt.Errorf("receipt directory %s does not lie at %s", receiptDir, wantDir)
	}
	return nil
}

// tidyDeletedReceiptDir removes the verified manifest.json and deleting
// regular files of one deleted receipt, then its receipt directory, then its
// cleanup-<id> parent if empty. Every directory component is opened with
// O_NOFOLLOW on the same filesystem as quarantineDir.
func tidyDeletedReceiptDir(quarantineDir string, item core.CleanupItem) error {
	if item.State != core.CleanupDeleted {
		return fmt.Errorf("refusing to tidy receipt in state %s", item.State)
	}
	if quarantineDir == "" {
		return errors.New("quarantine directory is not configured")
	}
	root, err := filepath.Abs(quarantineDir)
	if err != nil {
		return err
	}
	root = filepath.Clean(root)
	if err := receiptRelativeParts(root, item); err != nil {
		return err
	}
	rootFD, err := openExistingDirNoSymlinks(root)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer unix.Close(rootFD)
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		return err
	}
	cleanupFD, err := unix.Openat(rootFD, item.CleanupID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("open cleanup directory %s without symlinks: %w", item.CleanupID, err)
	}
	var cleanupStat unix.Stat_t
	if err := unix.Fstat(cleanupFD, &cleanupStat); err != nil {
		unix.Close(cleanupFD)
		return err
	}
	if cleanupStat.Dev != rootStat.Dev {
		unix.Close(cleanupFD)
		return fmt.Errorf("cleanup directory %s crossed filesystem boundary", item.CleanupID)
	}
	_, tidyErr := tidyReceiptAt(cleanupFD, uint64(cleanupStat.Dev), item.CleanupID, item.ActionID)
	unix.Close(cleanupFD)
	if tidyErr != nil {
		return tidyErr
	}
	_, err = removeEmptyDirAt(rootFD, item.CleanupID)
	return err
}

// tidyReceiptAt removes one receipt directory opened through cleanupFD with
// O_NOFOLLOW. It inspects every entry first: if anything other than regular
// files named manifest.json or deleting is present, it leaves the entire
// directory unchanged and returns an error.
func tidyReceiptAt(cleanupFD int, dev uint64, cleanupID, actionID string) (bool, error) {
	receiptFD, err := unix.Openat(cleanupFD, actionID, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("%s/%s: open receipt directory without symlinks: %w", cleanupID, actionID, err)
	}
	file := os.NewFile(uintptr(receiptFD), actionID)
	var receiptStat unix.Stat_t
	if err := unix.Fstat(receiptFD, &receiptStat); err != nil {
		file.Close()
		return false, fmt.Errorf("%s/%s: stat receipt directory: %w", cleanupID, actionID, err)
	}
	if uint64(receiptStat.Dev) != dev {
		file.Close()
		return false, fmt.Errorf("%s/%s: receipt directory crossed filesystem boundary", cleanupID, actionID)
	}

	// Phase 1: inspect every entry before unlinking anything, so a foreign
	// entry or non-regular file leaves the whole directory unchanged.
	var toRemove []string
	for {
		names, err := file.Readdirnames(128)
		if err != nil && err != io.EOF {
			file.Close()
			return false, fmt.Errorf("%s/%s: read receipt directory: %w", cleanupID, actionID, err)
		}
		for _, name := range names {
			if name != receiptManifestName && name != deletionMarkerName {
				file.Close()
				return false, fmt.Errorf("%s/%s: unexpected entry %q; receipt directory left unchanged", cleanupID, actionID, name)
			}
			var st unix.Stat_t
			if err := unix.Fstatat(receiptFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				file.Close()
				return false, fmt.Errorf("%s/%s: stat %s: %w", cleanupID, actionID, name, err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				file.Close()
				return false, fmt.Errorf("%s/%s: %s is not a regular file; receipt directory left unchanged", cleanupID, actionID, name)
			}
			if uint64(st.Dev) != dev {
				file.Close()
				return false, fmt.Errorf("%s/%s: %s crossed filesystem boundary", cleanupID, actionID, name)
			}
			toRemove = append(toRemove, name)
		}
		if err == io.EOF {
			break
		}
	}

	// Phase 2: unlink only the verified regular files, then rmdir.
	for _, name := range toRemove {
		if err := unix.Unlinkat(receiptFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			file.Close()
			return false, fmt.Errorf("%s/%s: remove %s: %w", cleanupID, actionID, name, err)
		}
	}
	if closeErr := file.Close(); closeErr != nil {
		return false, fmt.Errorf("%s/%s: close receipt directory: %w", cleanupID, actionID, closeErr)
	}
	if err := unix.Unlinkat(cleanupFD, actionID, unix.AT_REMOVEDIR); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, fmt.Errorf("%s/%s: remove receipt directory: %w", cleanupID, actionID, err)
	}
	// No fsync: a removal lost in a crash is repeated by the next pass.
	return true, nil
}

// removeEmptyDirAt removes name under parentFD only if it is an empty
// directory. Non-empty or already-absent directories are not errors.
func removeEmptyDirAt(parentFD int, name string) (bool, error) {
	err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) || errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return false, fmt.Errorf("%s: remove empty batch directory: %w", name, err)
}

func tidyDeletedReceipts(ctx context.Context, e *Engine, onlyCleanupID string, limit int) TidyReport {
	var report TidyReport
	if e.DB == nil || e.QuarantineDir == "" {
		return report
	}
	root, err := filepath.Abs(e.QuarantineDir)
	if err != nil {
		report.Failed++
		report.addWarning(fmt.Sprintf("resolve quarantine directory: %v", err))
		return report
	}
	root = filepath.Clean(root)
	rootFD, err := openExistingDirNoSymlinks(root)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist) {
			return report
		}
		report.Failed++
		report.addWarning(fmt.Sprintf("open quarantine directory without symlinks: %v", err))
		return report
	}
	rootFile := os.NewFile(uintptr(rootFD), root)
	defer rootFile.Close()
	var rootStat unix.Stat_t
	if err := unix.Fstat(rootFD, &rootStat); err != nil {
		report.Failed++
		report.addWarning(fmt.Sprintf("stat quarantine directory: %v", err))
		return report
	}

	processBatch := func(cleanupName string) bool {
		if ctx.Err() != nil {
			report.More = true
			return false
		}
		if report.Checked >= limit {
			report.More = true
			return false
		}
		if !validSingleComponent(cleanupName) {
			report.Failed++
			report.addWarning(fmt.Sprintf("invalid cleanup directory name %q", cleanupName))
			return true
		}
		// Load only this one cleanup batch from SQLite, never all rows at once.
		items, err := e.Items(ctx, cleanupName)
		if err != nil {
			report.Failed++
			report.addWarning(fmt.Sprintf("%s: read receipts: %v", cleanupName, err))
			return true
		}
		deleted := make(map[string]core.CleanupItem)
		for _, item := range items {
			if item.State == core.CleanupDeleted {
				deleted[item.ActionID] = item
			}
		}
		if len(deleted) == 0 {
			return true
		}
		cleanupFD, err := unix.Openat(rootFD, cleanupName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				return true
			}
			report.Checked++
			report.Failed++
			report.addWarning(fmt.Sprintf("%s: open cleanup directory without symlinks: %v", cleanupName, err))
			return true
		}
		cleanupFile := os.NewFile(uintptr(cleanupFD), cleanupName)
		var cleanupStat unix.Stat_t
		if err := unix.Fstat(cleanupFD, &cleanupStat); err != nil {
			cleanupFile.Close()
			report.Checked++
			report.Failed++
			report.addWarning(fmt.Sprintf("%s: stat cleanup directory: %v", cleanupName, err))
			return true
		}
		if cleanupStat.Dev != rootStat.Dev {
			cleanupFile.Close()
			report.Checked++
			report.Failed++
			report.addWarning(fmt.Sprintf("%s: cleanup directory crossed filesystem boundary", cleanupName))
			return true
		}

		hitLimit := false
		for !hitLimit {
			names, err := cleanupFile.Readdirnames(128)
			if err != nil && err != io.EOF {
				report.Failed++
				report.addWarning(fmt.Sprintf("%s: read cleanup directory: %v", cleanupName, err))
				hitLimit = true // do not attempt rmdir after a read error
				break
			}
			for _, actionName := range names {
				if ctx.Err() != nil {
					report.More = true
					hitLimit = true
					break
				}
				item, ok := deleted[actionName]
				if !ok {
					continue
				}
				if report.Checked >= limit {
					report.More = true
					hitLimit = true
					break
				}
				report.Checked++
				if err := receiptRelativeParts(root, item); err != nil {
					report.Failed++
					report.addWarning(fmt.Sprintf("%s/%s: %v", cleanupName, actionName, err))
					continue
				}
				removed, err := tidyReceiptAt(cleanupFD, uint64(cleanupStat.Dev), cleanupName, actionName)
				if err != nil {
					report.Failed++
					report.addWarning(err.Error())
					continue
				}
				if removed {
					report.Removed++
				}
			}
			if err == io.EOF {
				break
			}
		}
		cleanupFile.Close()
		if !hitLimit {
			removedBatch, err := removeEmptyDirAt(rootFD, cleanupName)
			if err != nil {
				report.Failed++
				report.addWarning(err.Error())
			} else if removedBatch {
				report.RemovedBatches++
			}
		}
		return !hitLimit
	}

	if onlyCleanupID != "" {
		processBatch(onlyCleanupID)
		return report
	}

	for {
		names, err := rootFile.Readdirnames(128)
		if err != nil && err != io.EOF {
			report.Failed++
			report.addWarning(fmt.Sprintf("read quarantine directory: %v", err))
			return report
		}
		for _, cleanupName := range names {
			if !processBatch(cleanupName) {
				return report
			}
		}
		if err == io.EOF {
			return report
		}
	}
}
