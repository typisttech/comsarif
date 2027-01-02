package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/typisttech/comsarif"
)

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	var cfg config
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = flagUsage(flags)
	flags.StringVar(&cfg.auditPath, "audit", "", "path to Composer audit JSON")
	flags.StringVar(&cfg.lockPath, "lock", "", "path to composer.lock")
	flags.StringVar(&cfg.rootPath, "root", "", "path to repository root. Default to current directory")
	showVersion := flags.Bool("version", false, "Print version")
	flags.BoolVar(showVersion, "v", false, "Print version")

	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *showVersion {
		printVersion(stderr)
		return 0
	}

	if flags.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected arguments: %s", strings.Join(flags.Args(), " "))
		flags.Usage()
		return 2
	}
	if cfg.auditPath == "" {
		fmt.Fprint(stderr, "missing required --audit flag")
		flags.Usage()
		return 2
	}
	if cfg.lockPath == "" {
		fmt.Fprint(stderr, "missing required --lock flag")
		flags.Usage()
		return 2
	}
	if cfg.rootPath == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "error getting current working directory: %v", err)
			return 1
		}
		cfg.rootPath = wd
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
