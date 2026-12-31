package collect

import (
	"fmt"
	"slices"

	"github.com/gitmoot/workspace-janitor/internal/config"
	"github.com/gitmoot/workspace-janitor/internal/core"
)

// EvidenceGap reports the first collector whose evidence is too incomplete
// to establish that nothing references or uses the observed paths, or nil.
// The filesystem, process and service collectors must have run; Git may be
// partial (an entry's own unknown Git state is blocked by the safety
// engine); Gitmoot must have run or found no Gitmoot home; herdr must have
// run or been skipped (not configured); registered-agent evidence counts
// only when agentSources are configured.
func EvidenceGap(reports []core.CollectorReport, agentSources bool) error {
	return evidenceGap(reports, agentSources, true, nil)
}

// ObservedEvidenceGap is EvidenceGap for one path observed by walking its
// directory. When the walk listed every root in full (Result.ListingComplete)
// but could not fully observe some entries, the partial filesystem report
// counts against path only through path's own entry: a sibling that could
// not be read, such as a dangling symlink beside it, says nothing about it,
// and with the listing complete, path's absence is observed too. An
// unanswered herdr counts unless neither the object at path nor the one
// recorded there (recorded, empty when none is) needs its answer
// (config.HerdrCollector.NeedsAnswer). Every other gap counts as in
// EvidenceGap.
func ObservedEvidenceGap(result Result, path string, recorded core.EntryKind, herdr *config.HerdrCollector, agentSources bool) error {
	known, needsHerdr := recorded != "", recorded != "" && herdr.NeedsAnswer(path, recorded)
	for _, entry := range result.Entries {
		if entry.Path == path {
			known, needsHerdr = true, needsHerdr || herdr.NeedsAnswer(path, entry.Kind)
		}
	}
	var scoped func(core.CollectorReport) error
	if result.ListingComplete {
		scoped = func(report core.CollectorReport) error {
			for _, entry := range result.Entries {
				if entry.Path != path {
					continue
				}
				if i := slices.IndexFunc(entry.Evidence, core.Evidence.Unknown); i >= 0 {
					return fmt.Errorf("evidence incomplete: %s: %s is not fully observed: %s", report.Name, path, entry.Evidence[i].Detail)
				}
			}
			return nil
		}
	}
	return evidenceGap(result.Reports, agentSources, needsHerdr || !known, scoped)
}

// evidenceGap is EvidenceGap; without needsHerdr, herdr's report does not
// count, and partialFilesystem, when set, decides a partial filesystem report
// instead of refusing it.
func evidenceGap(reports []core.CollectorReport, agentSources, needsHerdr bool, partialFilesystem func(core.CollectorReport) error) error {
	for _, report := range reports {
		switch report.Name {
		case CollectorFilesystem, CollectorProcesses, CollectorServices:
			if report.Name == CollectorFilesystem && report.Status == core.CollectorPartial && partialFilesystem != nil {
				if err := partialFilesystem(report); err != nil {
					return err
				}
				continue
			}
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
			if err := HerdrGap([]core.CollectorReport{report}); needsHerdr && err != nil {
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

// HerdrGap reports a herdr collector that ran (collectors.herdr set) but
// gave no complete answer, or nil.
func HerdrGap(reports []core.CollectorReport) error {
	for _, report := range reports {
		if report.Name == CollectorHerdr && report.Status != core.CollectorRan && report.Status != core.CollectorSkipped {
			return fmt.Errorf("herdr agent evidence incomplete: %s", report.Detail)
		}
	}
	return nil
}
