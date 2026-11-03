package main

import (
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"time"
)

type Detection struct {
	Engine   string
	Category string
	Result   string
}

// Report is the one shape the printer needs, whichever endpoint it came from.
type Report struct {
	Path       string
	SHA256     string
	Name       string
	Source     string
	AnalyzedAt time.Time
	Stats      Stats
	Detections []Detection
	URL        string
}

func guiURL(sha string) string { return "https://www.virustotal.com/gui/file/" + sha }

func unixTime(sec int64) time.Time {
	if sec <= 0 {
		return time.Time{}
	}
	return time.Unix(sec, 0)
}

// detections keeps only engines that flagged the file, sorted by engine name.
func detections(results map[string]EngineResult) []Detection {
	var out []Detection
	for engine, r := range results {
		if r.Category != "malicious" && r.Category != "suspicious" {
			continue
		}
		d := Detection{Engine: engine, Category: r.Category}
		if r.Result != nil {
			d.Result = *r.Result
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Engine < out[j].Engine })
	return out
}

func reportFromFile(path, sha string, fr *FileResponse) *Report {
	a := fr.Data.Attributes
	name := a.MeaningfulName
	if name == "" {
		name = filepath.Base(path)
	}
	return &Report{
		Path:       path,
		SHA256:     sha,
		Name:       name,
		Source:     "existing VirusTotal report",
		AnalyzedAt: unixTime(a.LastAnalysisDate),
		Stats:      a.LastAnalysisStats,
		Detections: detections(a.LastAnalysisResults),
		URL:        guiURL(sha),
	}
}

func reportFromAnalysis(path, sha string, an *AnalysisResponse) *Report {
	a := an.Data.Attributes
	return &Report{
		Path:       path,
		SHA256:     sha,
		Name:       filepath.Base(path),
		Source:     "new analysis (file was uploaded)",
		AnalyzedAt: unixTime(a.Date),
		Stats:      a.Stats,
		Detections: detections(a.Results),
		URL:        guiURL(sha),
	}
}

func (r *Report) Print(w io.Writer) {
	s := r.Stats
	fmt.Fprintf(w, "%-12s %s\n", "File:", r.Path)
	fmt.Fprintf(w, "%-12s %s\n", "Name:", r.Name)
	fmt.Fprintf(w, "%-12s %s\n", "SHA-256:", r.SHA256)
	fmt.Fprintf(w, "%-12s %s\n", "Source:", r.Source)
	if !r.AnalyzedAt.IsZero() {
		fmt.Fprintf(w, "%-12s %s\n", "Analyzed:", r.AnalyzedAt.Local().Format(time.RFC1123))
	}
	fmt.Fprintf(w, "%-12s %d malicious, %d suspicious, %d harmless, %d undetected\n",
		"Verdict:", s.Malicious, s.Suspicious, s.Harmless, s.Undetected)
	if skipped := s.Timeout + s.Failure + s.TypeUnsupported; skipped > 0 {
		fmt.Fprintf(w, "%-12s %d engines timed out, failed or don't support this file type\n", "Skipped:", skipped)
	}
	if len(r.Detections) > 0 {
		fmt.Fprintln(w, "Flagged by:")
		for _, d := range r.Detections {
			label := d.Result
			if label == "" {
				label = d.Category
			}
			fmt.Fprintf(w, "  %-24s %s\n", d.Engine, label)
		}
	}
	fmt.Fprintf(w, "%-12s %s\n", "URL:", r.URL)
}
