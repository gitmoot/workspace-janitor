package collect

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// EvidenceGap reports the first collector whose evidence is too incomplete
// to establish that nothing references or uses the observed paths, or nil.
// The filesystem, process and service collectors must have run; Git may be
// partial (an entry's own unknown Git state is blocked by the safety
// engine); Gitmoot must have run or found no Gitmoot home; herdr must have
// run or been skipped (not configured, or no session root reached);
// registered-agent evidence counts only when agentSources are configured.
func EvidenceGap(reports []core.CollectorReport, agentSources bool) error {
	for _, report := range reports {
		switch report.Name {
		case CollectorFilesystem, CollectorProcesses, CollectorServices:
			if report.Status != core.CollectorRan {
				return fmt.Errorf("evidence incomplete: %s: %s", report.Name, report.Detail)
			}
		case CollectorGit:
			if report.Status != core.CollectorRan && report.Status != core.CollectorPartial {
				return fmt.Errorf("Git evidence incomplete: %s", report.Detail)
			}
		case CollectorGitmoot:
			if report.Status != core.CollectorRan && report.Status != core.CollectorSkipped {
				return fmt.Errorf("Gitmoot evidence incomplete: %s", report.Detail)
			}
		case CollectorHerdr:
			if err := HerdrGap([]core.CollectorReport{report}); err != nil {
				return err
			}
		case CollectorAgents:
			if agentSources && report.Status != core.CollectorRan {
				return fmt.Errorf("agent evidence incomplete: %s", report.Detail)
			}
		}
	}
	return nil
}

// EntryEvidenceGap is EvidenceGap for one observed path. A partial
// filesystem walk counts against path only when path's own entry is missing
// or carries unknown evidence: every per-entry failure (lstat, readlink or an
// unresolvable symlink, a truncated listing) is recorded on its own entry, so
// a sibling that could not be read, such as a dangling symlink beside the
// path, says nothing about it. Every other collector counts as in
// EvidenceGap.
func EntryEvidenceGap(result Result, path string, agentSources bool) error {
	reports := result.Reports
	for i, report := range reports {
		if report.Name == CollectorFilesystem && report.Status == core.CollectorPartial && entryComplete(result.Entries, path) {
			reports = slices.Clone(reports)
			reports[i].Status = core.CollectorRan
			break
		}
	}
	return EvidenceGap(reports, agentSources)
}

// entryComplete reports whether path was observed without unknown evidence.
func entryComplete(entries []core.Entry, path string) bool {
	for _, entry := range entries {
		if entry.Path == path {
			return !slices.ContainsFunc(entry.Evidence, func(evidence core.Evidence) bool {
				return strings.HasPrefix(evidence.Signal, "unknown:")
			})
		}
	}
	return false
}

// HerdrGap reports a herdr collector that was needed (collectors.herdr set,
// a session root reached) but gave no complete answer, or nil.
func HerdrGap(reports []core.CollectorReport) error {
	for _, report := range reports {
		if report.Name == CollectorHerdr && report.Status != core.CollectorRan && report.Status != core.CollectorSkipped {
			return fmt.Errorf("herdr agent session evidence incomplete, so no OMP session is touched: %s", report.Detail)
		}
	}
	return nil
}
