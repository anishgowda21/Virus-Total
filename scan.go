package main

import (
	"context"
	"fmt"
	"os"
)

// scanFile: hash -> lookup -> (optionally) upload and wait -> Report.
func scanFile(ctx context.Context, c *Client, path string, allowUpload bool) (*Report, error) {
	if err := checkRegular(path); err != nil {
		return nil, err
	}
	sha, err := HashFile(path)
	if err != nil {
		return nil, err
	}

	fr, err := c.FileReport(ctx, sha)
	switch {
	case err == nil:
		return reportFromFile(path, sha, fr), nil
	case !IsNotFound(err):
		return nil, err
	case !allowUpload:
		return nil, &NotKnownError{Path: path, SHA256: sha}
	}

	fmt.Fprintf(os.Stderr, "%s: not known to VirusTotal, uploading...\n", path)
	id, err := c.Upload(ctx, path)
	if err != nil {
		return nil, err
	}

	analysis, err := c.WaitForAnalysis(ctx, id, func(status string) {
		fmt.Fprintf(os.Stderr, "%s: analysis %s...\n", path, status)
	})
	if err != nil {
		return nil, err
	}
	return reportFromAnalysis(path, sha, analysis), nil
}
