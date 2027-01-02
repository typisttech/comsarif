package comsarif

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

type audit struct {
	advisories   []advisory
	abandonments []abandonment
}

func newAudit(r io.Reader) (audit, error) {
	var raw *rawAudit
	if err := json.UnmarshalRead(&inputReader{src: r}, &raw); err != nil {
		return audit{}, fmt.Errorf("parse audit JSON: %v", err)
	}

	if raw == nil {
		return audit{}, errors.New("parse audit JSON: expected object")
	}
	if raw.Abandoned == nil {
		return audit{}, errors.New("missing audit JSON field abandoned")
	}

	advisories, err := raw.Advisories.normalize()
	if err != nil {
		return audit{}, fmt.Errorf("normalize audit JSON advisories: %v", err)
	}

	ignoredAdvisories, err := raw.IgnoredAdvisories.normalize()
	if err != nil {
		return audit{}, fmt.Errorf("normalize audit JSON ignored-advisories: %v", err)
	}

	abandonments, err := raw.Abandoned.normalize()
	if err != nil {
		return audit{}, fmt.Errorf("normalize audit JSON abandoned: %w", err)
	}

	return audit{
		advisories:   append(advisories, ignoredAdvisories...),
		abandonments: abandonments,
	}, nil
}

type advisory struct {
	id                 string
	packageName        string
	affectedVersions   string
	title              string
	cve                string
	link               string
	reportedAt         string
	severity           advisorySeverity
	composerRepository string
	sources            []advisorySource
}

func (a advisory) help() string {
	var sb strings.Builder

	title := a.title
	if strings.HasPrefix(a.id, "WPSECADV/WF/") {
		title = strings.ReplaceAll(title, "\n### ", "\n\n")
	}
	sb.Grow(len(title) + len(a.packageName) + len(a.id) + len(a.affectedVersions) + 160)
	sb.WriteString(title)
	sb.WriteByte('\n')

	sb.WriteString(`
| Field | Value |
| --- | --- |
`)

	sb.WriteString(markdownRow("Advisory ID", a.id))
	sb.WriteString(markdownRow("Package Name", a.packageName))
	sb.WriteString(markdownRow("Affected Versions", a.affectedVersions))

	if a.cve != "" {
		sb.WriteString(markdownRow("CVE", a.cve))
	}
	sev := a.severity.String()
	if sev != "" {
		sb.WriteString(markdownRow("Severity", sev))
	}
	if a.link != "" {
		sb.WriteString(markdownRow("Link", a.link))
	}
	if a.reportedAt != "" {
		sb.WriteString(markdownRow("Reported At", a.reportedAt))
	}
	if a.composerRepository != "" {
		sb.WriteString(markdownRow("Composer Repository", a.composerRepository))
	}
	for _, source := range a.sources {
		sb.WriteString(markdownRow("Source", source.String()))
	}

	return sb.String()
}

func markdownRow(field, value string) string {
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\n", "")
	return "| " + field + " | " + value + " |\n"
}

func (a advisory) ruleID() string {
	return "advisory/" + a.packageName + "/" + a.id
}

var ghsaRe = regexp.MustCompile(`^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$`)

func (a advisory) externalID() string {
	if a.cve != "" {
		return a.cve
	}
	for _, s := range a.sources {
		if ghsaRe.MatchString(s.remoteID) {
			return s.remoteID
		}
	}
	return a.id
}

func (a advisory) description() string {
	for line := range strings.Lines(a.title) {
		if l := strings.TrimSpace(line); l != "" {
			return l
		}
	}
	return ""
}

func (a advisory) message() string {
	return fmt.Sprintf(
		"Package %s (%s) is vulnerable to %s",
		a.packageName,
		a.affectedVersions,
		a.externalID(),
	)
}

type advisorySeverity string

const (
	severityCritical advisorySeverity = "critical"
	severityHigh     advisorySeverity = "high"
	severityMedium   advisorySeverity = "medium"
	severityLow      advisorySeverity = "low"
	severityNone     advisorySeverity = "none"
	severityUnknown  advisorySeverity = ""
)

func newAdvisorySeverity(severity string) advisorySeverity {
	s := advisorySeverity(strings.ToLower(strings.TrimSpace(severity)))
	switch s {
	case severityCritical, severityHigh, severityMedium, severityLow, severityNone:
		return s
	default:
		return severityUnknown
	}
}

func (s advisorySeverity) String() string {
	return string(s)
}

func (s advisorySeverity) score() string {
	switch s {
	case severityCritical:
		return "9.0"
	case severityHigh:
		return "7.0"
	case severityMedium:
		return "4.0"
	case severityLow:
		return "0.1"
	default:
		return ""
	}
}

type advisorySource struct {
	name     string
	remoteID string
}

func (s advisorySource) String() string {
	switch {
	case s.remoteID == "" && s.name == "":
		return ""
	case s.name == "":
		return s.remoteID
	case s.remoteID == "":
		return s.name
	default:
		return fmt.Sprintf("%s (%s)", s.remoteID, s.name)
	}
}

type abandonment struct {
	packageName string
	replacement string
}

func (a abandonment) message() string {
	var sb strings.Builder

	sb.WriteString("Package ")
	sb.WriteString(a.packageName)
	sb.WriteString(" is abandoned, you should avoid using it.")

	if a.replacement == "" {
		sb.WriteString(" No replacement was suggested.")
	} else {
		sb.WriteString(" Use ")
		sb.WriteString(a.replacement)
		sb.WriteString(" instead.")
	}

	return sb.String()
}

type rawAudit struct {
	Advisories        rawAdvisories   `json:"advisories"`
	IgnoredAdvisories rawAdvisories   `json:"ignored-advisories"`
	Abandoned         rawAbandonments `json:"abandoned"`
}

// rawAdvisories is a custom type that accepts either a JSON object
// mapping package -> []rawAdvisory or an empty array ([]) which will
// be treated as an empty map.
type rawAdvisories map[string][]rawAdvisory

func (as *rawAdvisories) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var m map[string][]rawAdvisory
	if err := unmarshalJSONObjectOrEmptyArray(dec, &m); err != nil {
		return err
	}
	*as = m
	return nil
}

func (as *rawAdvisories) normalize() ([]advisory, error) {
	if as == nil {
		return nil, nil
	}
	m := *as

	var count int
	for _, raws := range m {
		count += len(raws)
	}
	advs := slices.Grow([]advisory(nil), count)
	for pkg, raws := range m {
		if err := validatePackageName(pkg); err != nil {
			return nil, fmt.Errorf("package name %q: %w", pkg, err)
		}
		if raws == nil {
			return nil, fmt.Errorf("package %q: expected array of advisory records", pkg)
		}

		identity := packageIdentity(pkg)
		for i, raw := range raws {
			adv, err := raw.normalize()
			if err != nil {
				return nil, fmt.Errorf("package %q record[%d]: %w", pkg, i, err)
			}
			if adv.packageName != identity {
				return nil, fmt.Errorf(
					"package %q record[%d]: packageName %q does not match package name",
					pkg, i, adv.packageName,
				)
			}
			advs = append(advs, adv)
		}
	}

	return advs, nil
}

type rawAdvisory struct {
	AdvisoryID         *string             `json:"advisoryId"`
	PackageName        *string             `json:"packageName"`
	AffectedVersions   *string             `json:"affectedVersions"`
	Title              *string             `json:"title"`
	CVE                *string             `json:"cve"`
	Link               *string             `json:"link"`
	ReportedAt         *string             `json:"reportedAt"`
	Severity           *string             `json:"severity"`
	ComposerRepository *string             `json:"composerRepository"`
	Sources            []rawAdvisorySource `json:"sources"`
}

func (a *rawAdvisory) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != jsontext.KindBeginObject {
		return errors.New("expected advisory record object")
	}
	type record rawAdvisory
	return json.UnmarshalDecode(dec, (*record)(a))
}

func (a rawAdvisory) normalize() (advisory, error) {
	id := normalizeString(a.AdvisoryID)
	if id == "" {
		return advisory{}, errors.New("missing advisoryId")
	}

	if a.PackageName == nil {
		return advisory{}, errors.New("missing packageName")
	}
	pkg := *a.PackageName
	if err := validatePackageName(pkg); err != nil {
		return advisory{}, fmt.Errorf("packageName: %w", err)
	}

	avs := normalizeString(a.AffectedVersions)
	if avs == "" {
		return advisory{}, errors.New("missing affectedVersions")
	}

	srcs := make([]advisorySource, 0, len(a.Sources))
	for i := range a.Sources {
		src := a.Sources[i].normalize()
		if src.name == "" && src.remoteID == "" {
			continue
		}
		srcs = append(srcs, src)
	}

	return advisory{
		id:                 id,
		packageName:        packageIdentity(pkg),
		affectedVersions:   avs,
		title:              normalizeString(a.Title),
		cve:                normalizeString(a.CVE),
		link:               normalizeString(a.Link),
		reportedAt:         normalizeString(a.ReportedAt),
		severity:           newAdvisorySeverity(normalizeString(a.Severity)),
		composerRepository: normalizeString(a.ComposerRepository),
		sources:            srcs,
	}, nil
}

type rawAdvisorySource struct {
	Name     *string `json:"name"`
	RemoteID *string `json:"remoteId"`
}

func (s *rawAdvisorySource) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	switch dec.PeekKind() {
	case jsontext.KindBeginObject:
		type src rawAdvisorySource
		return json.UnmarshalDecode(dec, (*src)(s))
	case jsontext.KindBeginArray:
		b, err := dec.ReadValue()
		if err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(b[1:]), []byte("]")) {
			*s = rawAdvisorySource{}
			return nil
		}
		return errors.New("expected advisory source object or empty array")
	default:
		return errors.New("expected advisory source object or empty array")
	}
}

func (s rawAdvisorySource) normalize() advisorySource {
	return advisorySource{
		name:     normalizeString(s.Name),
		remoteID: normalizeString(s.RemoteID),
	}
}

// rawAbandonments accepts either an object mapping package -> *string or
// an empty array.
type rawAbandonments map[string]*string

func (as *rawAbandonments) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var m map[string]*string
	if err := unmarshalJSONObjectOrEmptyArray(dec, &m); err != nil {
		return err
	}
	*as = m
	return nil
}

func (as rawAbandonments) normalize() ([]abandonment, error) {
	norms := make([]abandonment, 0, len(as))
	for pkg, re := range as {
		if err := validatePackageName(pkg); err != nil {
			return nil, fmt.Errorf("package name %q: %w", pkg, err)
		}

		norms = append(norms, abandonment{
			packageName: packageIdentity(pkg),
			replacement: packageIdentity(normalizeString(re)),
		})
	}

	return norms, nil
}

func unmarshalJSONObjectOrEmptyArray[T any](dec *jsontext.Decoder, dst *map[string]T) error {
	switch dec.PeekKind() {
	case jsontext.KindBeginArray:
		if err := expectDelim(dec, '['); err != nil {
			return err
		}
		if dec.PeekKind() != jsontext.KindEndArray {
			return errors.New("expected empty array")
		}
		if err := expectDelim(dec, ']'); err != nil {
			return err
		}
		*dst = map[string]T{}
		return nil
	case jsontext.KindBeginObject:
		return json.UnmarshalDecode(dec, dst)
	default:
		return errors.New("expected object or empty array")
	}
}

func normalizeString(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}
