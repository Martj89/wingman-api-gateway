package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// dropPrivileges gives up root if RUN_AS_UID is set. The database directory is
// handed to that user first, so volumes created by earlier (root) versions keep
// working without any manual step.
func dropPrivileges(dbPath string, log *slog.Logger) error {
	v := os.Getenv("RUN_AS_UID")
	if os.Getuid() != 0 {
		return nil
	}
	if v == "" {
		log.Warn("running as root because RUN_AS_UID is empty; set RUN_AS_UID (e.g. 65532) to drop privileges")
		return nil
	}
	uid, err := strconv.Atoi(v)
	if err != nil || uid <= 0 {
		return fmt.Errorf("RUN_AS_UID must be a positive number: %q", v)
	}
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, p := range []string{dir, dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Lchown(p, uid, uid); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("chown %s: %w", p, err)
		}
	}
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(uid); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	return nil
}
