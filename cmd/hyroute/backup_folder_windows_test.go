package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/store"
)

func TestBackupDialogFolder(t *testing.T) {
	data := t.TempDir()
	folder := filepath.Join(data, "Backup")
	if dir, err := backupFolder(data, false); err != nil || dir != "" {
		t.Fatalf("open with no backups = %q, %v", dir, err)
	}
	if _, err := os.Lstat(folder); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected backup folder before saving: %v", err)
	}
	for _, create := range []bool{true, true, false} {
		if dir, err := backupFolder(data, create); err != nil || dir != folder {
			t.Fatalf("folder(create=%v) = %q, %v; want %q", create, dir, err, folder)
		}
	}
}

func TestBackupDialogFolderOccupied(t *testing.T) {
	data := t.TempDir()
	file := filepath.Join(data, "Backup")
	if err := os.WriteFile(file, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := backupFolder(data, true)
	if err == nil {
		t.Fatal("accepted a regular file as the backup folder")
	}
	now := time.Date(2026, 11, 19, 9, 8, 7, 123000000, time.UTC)
	options := backupSaveOptions(dir, err, now)
	if options.DefaultDirectory != "" || !strings.Contains(options.Title, "Backup недоступна") || options.DefaultFilename != "GRoute-2026-11-19_09-08-07.123.hyroute-backup" {
		t.Fatalf("cannot choose another folder with the GRoute filename: %+v", options)
	}
	alternate := filepath.Join(t.TempDir(), options.DefaultFilename)
	if err := store.WriteUserFile(alternate, []byte("test backup")); err != nil {
		t.Fatalf("saving to the alternative location: %v", err)
	}
	if b, err := store.ReadUserFile(alternate, 1024); err != nil || string(b) != "test backup" {
		t.Fatalf("reading the alternate copy: %q, %v", b, err)
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "preserve" {
		t.Fatalf("existing file damaged: %v", err)
	}
}

func TestBackupDialogFolderLink(t *testing.T) {
	data := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(data, "Backup")); err != nil {
		t.Skipf("cannot create a test directory link: %v", err)
	}
	if _, err := backupFolder(data, true); err == nil {
		t.Fatal("accepted a directory link as the backup folder")
	}
}
