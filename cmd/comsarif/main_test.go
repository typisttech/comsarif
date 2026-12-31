package main

import (
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
	"github.com/rogpeppe/go-internal/testscript"
)

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"comsarif": main,
	})
}

func TestScripts(t *testing.T) {
	var updateScripts bool
	if slices.Contains([]string{"1", "true"}, os.Getenv("UPDATE_SCRIPTS")) {
		t.Log("Updating test scripts")
		updateScripts = true
	}

	testscript.Run(t, testscript.Params{
		Cmds: map[string]func(*testscript.TestScript, bool, []string){
			"findings": findings,
		},
		Dir:                 "testdata/script",
		UpdateScripts:       updateScripts,
		RequireExplicitExec: true,
		RequireUniqueNames:  true,
	})
}

// findings sorts complete SARIF finding lines for golden comparisons and
// prints them, including duplicates.
func findings(ts *testscript.TestScript, neg bool, args []string) {
	if neg || len(args) != 0 {
		ts.Fatalf("usage: findings")
	}
	report, err := sarif.FromString(ts.ReadFile("stdout"), sarif.WithStrictValidation())
	ts.Check(err)

	if len(report.Runs) != 1 {
		ts.Fatalf("got %d runs, want 1", len(report.Runs))
	}
	if report.Runs[0] == nil {
		ts.Fatalf("missing runs[0]")
	}
	if kind := report.Runs[0].ColumnKind; kind == nil || *kind != "utf16CodeUnits" {
		ts.Fatalf("missing or invalid runs[0].columnKind; want utf16CodeUnits")
	}
	if report.Runs[0].Results == nil {
		ts.Fatalf("missing SARIF results array")
	}

	lines := make([]string, 0, len(report.Runs[0].Results))
	for i, result := range report.Runs[0].Results {
		if field := missingFindingField(result); field != "" {
			ts.Fatalf("missing or invalid runs[0].results[%d]%s", i, field)
		}

		loc := result.Locations[0].PhysicalLocation
		r := loc.Region
		lines = append(lines, fmt.Sprintf(
			"%s %s:%d:%d-%d:%d %s",
			*result.RuleID,
			*loc.ArtifactLocation.URI,
			*r.StartLine,
			*r.StartColumn,
			*r.EndLine,
			*r.EndColumn,
			result.PartialFingerprints["primaryLocationLineHash"],
		))
	}

	slices.Sort(lines)
	out := ts.Stdout()
	for _, line := range lines {
		fmt.Fprintln(out, line)
	}
}

func missingFindingField(result *sarif.Result) string {
	switch {
	case result == nil:
		return " (null)"
	case result.RuleID == nil || *result.RuleID == "":
		return ".ruleId"
	case len(result.Locations) != 1:
		return ".locations (want exactly one)"
	case result.Locations[0] == nil:
		return ".locations[0]"
	case result.PartialFingerprints["primaryLocationLineHash"] == "":
		return ".partialFingerprints.primaryLocationLineHash"
	}
	return missingPhysicalField(result.Locations[0].PhysicalLocation)
}

func missingPhysicalField(loc *sarif.PhysicalLocation) string {
	const phy = ".locations[0].physicalLocation"
	switch {
	case loc == nil:
		return phy
	case loc.ArtifactLocation == nil:
		return phy + ".artifactLocation"
	case loc.ArtifactLocation.URI == nil || *loc.ArtifactLocation.URI == "":
		return phy + ".artifactLocation.uri"
	case loc.Region == nil:
		return phy + ".region"
	case loc.Region.StartLine == nil:
		return phy + ".region.startLine"
	case loc.Region.StartColumn == nil:
		return phy + ".region.startColumn"
	case loc.Region.EndLine == nil:
		return phy + ".region.endLine"
	case loc.Region.EndColumn == nil:
		return phy + ".region.endColumn"
	}
	return ""
}
