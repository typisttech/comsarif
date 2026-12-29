package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"

	"github.com/typisttech/comsarif"
)

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp), errors.Is(err, errVersion):
		return 0
	case errors.Is(err, errUsage):
		return 2
	case err != nil:
		fmt.Fprintln(stderr, err)
		return 1
	}

	if err := generateReport(cfg, stdout); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func generateReport(cfg config, stdout io.Writer) error {
	auditPath, err := filepath.Abs(cfg.auditPath)
	if err != nil {
		return fmt.Errorf("normalize audit path %q to absolute: %v", cfg.auditPath, err)
	}
	rootPath, err := filepath.Abs(cfg.rootPath)
	if err != nil {
		return fmt.Errorf("normalize root path %q to absolute: %v", cfg.rootPath, err)
	}
	lockPath, err := filepath.Abs(cfg.lockPath)
	if err != nil {
		return fmt.Errorf("normalize composer.lock path %q to absolute: %v", cfg.lockPath, err)
	}
	lockRelPath, err := filepath.Rel(rootPath, lockPath)
	if err != nil {
		return fmt.Errorf("normalize composer.lock path %q relative to root %q: %v", lockPath, rootPath, err)
	}

	//gosec:disable G304 -- We want to open users' audit files.
	audit, err := os.Open(auditPath)
	if err != nil {
		return fmt.Errorf("open audit path %q: %w", auditPath, err)
	}
	defer audit.Close()

	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return fmt.Errorf("open root path %q: %v", rootPath, err)
	}
	defer root.Close()

	lock, err := root.Open(lockRelPath)
	if err != nil {
		return fmt.Errorf("open lock path %q: %v", lockRelPath, err)
	}
	defer lock.Close()

	rootURI := (&url.URL{Scheme: "file", Path: rootPath}).String()
	lockURI := (&url.URL{Path: filepath.ToSlash(lockRelPath)}).String()

	report, err := comsarif.NewReport(audit, lock, rootURI, lockURI)
	if err != nil {
		return err
	}

	if err := report.Write(stdout); err != nil {
		return fmt.Errorf("render report: %v", err)
	}

	fmt.Fprintln(stdout, "")

	return nil
}
