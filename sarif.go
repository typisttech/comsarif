package comsarif

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
)

func NewReport(auditJSON, composerLockJSON io.Reader, rootURI, lockURI string) (*sarif.Report, error) {
	aud, err := newAudit(auditJSON)
	if err != nil {
		return nil, fmt.Errorf("generate new report: %v", err)
	}

	wanted := make(map[string]bool, len(aud.advisories)+len(aud.abandonments))
	for _, adv := range aud.advisories {
		wanted[adv.packageName] = true
	}
	for _, ab := range aud.abandonments {
		wanted[ab.packageName] = true
	}
	regs, err := newRegions(composerLockJSON, wanted)
	if err != nil {
		return nil, fmt.Errorf("generate new report: %v", err)
	}

	aLoc := sarif.NewSimpleArtifactLocation(lockURI)

	rules, results, err := build(aud, regs, aLoc)
	if err != nil {
		return nil, fmt.Errorf("generate new report: %v", err)
	}

	inv := sarif.NewInvocation().
		WithWorkingDirectory(sarif.NewSimpleArtifactLocation(rootURI)).
		WithExecutionSuccessful(true)

	run := sarif.NewRunWithInformationURI("composer", "https://getcomposer.org/doc/03-cli.md#audit").
		AddInvocation(inv).
		WithColumnKind("utf16CodeUnits").
		WithResults(results)
	run.Tool.Driver.WithRules(rules)

	report := sarif.NewReport().
		AddRun(run)

	// The builders fix the report shape and produce one-based locations.
	// Of the variable fields, only URI references and rule uniqueness
	// constrain validity. Avoid recompiling the full schema on every run.
	if !validURIReference(rootURI) || (len(results) > 0 && !validURIReference(lockURI)) || !distinctRuleIDs(rules) {
		// Keep the schema's diagnostics and compare entire descriptors when
		// distinct package/ID pairs happen to render the same rule ID.
		if err := report.Validate(); err != nil {
			return nil, fmt.Errorf("generate new report: %v", err)
		}
	}

	return report, nil
}

// Match gojsonschema's uri-reference format checker.
func validURIReference(s string) bool {
	_, err := url.Parse(s)
	return err == nil && !strings.Contains(s, `\`)
}

func distinctRuleIDs(rules []*sarif.ReportingDescriptor) bool {
	seen := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if _, ok := seen[*rule.ID]; ok {
			return false
		}
		seen[*rule.ID] = struct{}{}
	}
	return true
}

func build(
	aud audit,
	regs regions,
	aLoc *sarif.ArtifactLocation,
) ([]*sarif.ReportingDescriptor, []*sarif.Result, error) {
	rules := make([]*sarif.ReportingDescriptor, 0, len(aud.advisories)+1)
	results := make([]*sarif.Result, 0, len(aud.advisories)+len(aud.abandonments))

	advRules, advResults, err := advisoryFindings(regs, aLoc, aud.advisories...)
	if err != nil {
		return nil, nil, err
	}
	rules = append(rules, advRules...)
	results = append(results, advResults...)

	if len(aud.abandonments) > 0 {
		abRule, abResults, err := abandonedFindings(regs, aLoc, aud.abandonments)
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, abRule)
		results = append(results, abResults...)
	}

	return rules, results, nil
}

func advisoryFindings(
	regions regions,
	aLoc *sarif.ArtifactLocation,
	advisories ...advisory,
) ([]*sarif.ReportingDescriptor, []*sarif.Result, error) {
	type advisoryKey struct{ packageName, id string }
	groups := make(map[advisoryKey][]advisory)
	results := make([]*sarif.Result, 0, len(advisories))

	for _, adv := range advisories {
		reg, ok := regions[adv.packageName]
		if !ok {
			return nil, nil, fmt.Errorf("package %q not found in composer.lock", adv.packageName)
		}

		key := advisoryKey{packageName: adv.packageName, id: adv.id}
		groups[key] = append(groups[key], adv)

		result := sarif.NewRuleResult(adv.ruleID()).
			WithMessage(sarif.NewTextMessage(adv.message())).
			AddLocation(newLocation(reg, aLoc)).
			WithPartialFingerprints(map[string]string{
				"primaryLocationLineHash": reg.hash,
			})
		results = append(results, result)
	}

	rules := make([]*sarif.ReportingDescriptor, 0, len(groups))
	for _, records := range groups {
		rules = append(rules, newAdvisoryRule(records))
	}

	return rules, results, nil
}

func newAdvisoryRule(records []advisory) *sarif.ReportingDescriptor {
	first := records[0]
	var titledRecord advisory
	var conflictingTitles bool
	var score string
	help := make(map[string]struct{}, len(records))
	for _, record := range records {
		// Positive scores have one digit before the decimal, so text order matches numeric order.
		score = max(score, record.severity.score())
		help[record.help()] = struct{}{}

		if strings.TrimSpace(record.title) == "" {
			continue
		}
		if titledRecord.title == "" {
			titledRecord = record
		}
		conflictingTitles = conflictingTitles || titledRecord.title != record.title
	}

	description := titledRecord.description()
	if description == "" || conflictingTitles {
		description = fmt.Sprintf("Security advisory %s for %s", first.id, first.packageName)
	}
	pb := sarif.NewPropertyBag().
		WithTags([]string{"dependency", "security"}).
		Add("precision", "very-high")
	if score != "" {
		pb.Add("security-severity", score)
	}

	rule := sarif.NewRule(first.ruleID()).
		WithDescription(truncate(description, 1024)).
		WithMarkdownHelp(strings.Join(slices.Sorted(maps.Keys(help)), "\n---\n\n")).
		WithProperties(pb)
	return rule.WithFullDescription(rule.ShortDescription)
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen])
}

func newLocation(region region, aLoc *sarif.ArtifactLocation) *sarif.Location {
	r := sarif.NewSimpleRegion(region.line, region.line).
		WithStartColumn(region.startColumn).
		WithEndColumn(region.endColumn)

	l := sarif.NewPhysicalLocation().
		WithArtifactLocation(aLoc).
		WithRegion(r)

	return sarif.NewLocationWithPhysicalLocation(l)
}

func abandonedFindings(
	regions regions,
	aLoc *sarif.ArtifactLocation,
	abandonments []abandonment,
) (*sarif.ReportingDescriptor, []*sarif.Result, error) {
	pb := sarif.NewPropertyBag().
		AddTag("dependency").
		Add("precision", "very-high")
	rule := sarif.NewRule("abandoned").
		WithDescription("Abandoned Composer package").
		WithMarkdownHelp("This package has been abandoned, you should avoid using it.").
		WithProperties(pb)
	rule.WithFullDescription(rule.ShortDescription)

	results := make([]*sarif.Result, 0, len(abandonments))

	for _, ab := range abandonments {
		reg, ok := regions[ab.packageName]
		if !ok {
			return nil, nil, fmt.Errorf("package %q not found in composer.lock", ab.packageName)
		}

		result := sarif.NewRuleResult("abandoned").
			WithMessage(sarif.NewTextMessage(ab.message())).
			AddLocation(newLocation(reg, aLoc)).
			WithPartialFingerprints(map[string]string{
				"primaryLocationLineHash": reg.hash,
			})
		results = append(results, result)
	}

	return rule, results, nil
}
