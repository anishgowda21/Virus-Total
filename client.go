package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	apiBase           = "https://www.virustotal.com/api/v3"
	DirectUploadLimit = 32_000_000 // bytes
	MaxUploadSize     = 650_000_000
	pollEvery         = 15 * time.Second
	maxWait           = 5 * time.Minute
)

type Client struct {
	apiKey      string
	baseURL     string
	http        *http.Client
	minInterval time.Duration // spacing between requests (free tier is ~4/min)
	lastCall    time.Time
}

func NewClient(apiKey string, minInterval time.Duration) *Client {
	return &Client{
		apiKey:      apiKey,
		baseURL:     apiBase,
		http:        &http.Client{},
		minInterval: minInterval,
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// throttle waits so requests are at least minInterval apart.
func (c *Client) throttle(ctx context.Context) error {
	if !c.lastCall.IsZero() {
		if wait := c.minInterval - time.Since(c.lastCall); wait > 0 {
			if err := sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	c.lastCall = time.Now()
	return nil
}

// do sends the request. Non-200 answers become *APIError; 200 bodies are decoded into out.
func (c *Client) do(ctx context.Context, req *http.Request, out any) error {

	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Minute)
		req = req.WithContext(ctx)
		defer cancel()
	}

	if err := c.throttle(ctx); err != nil {
		return err
	}
	req.Header.Set("accept", "application/json")
	req.Header.Set("x-apikey", c.apiKey)

	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connecting to VirusTotal: %w", err)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return fmt.Errorf("reading VirusTotal response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return newAPIError(res.StatusCode, body)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("parsing VirusTotal response: %w", err)
	}
	return nil
}

// FileReport looks a file up by SHA-256.
func (c *Client) FileReport(ctx context.Context, sha256 string) (*FileResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/files/"+sha256, nil)
	if err != nil {
		return nil, err
	}
	var out FileResponse
	if err := c.do(ctx, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Get the upload URL for large files
func (c *Client) largeUploadURL(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/files/upload_url", nil)

	if err != nil {
		return "", err
	}
	var out UploadUrlResponse

	if err := c.do(ctx, req, &out); err != nil {
		return "", err
	}

	return out.Data, nil
}

// Upload submits the file and returns the analysis id.
func (c *Client) Upload(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", newFileError(path, "open", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", newFileError(path, "stat", err)
	}

	if info.Size() > MaxUploadSize {
		return "", &FileTooLargeError{Path: path, Size: info.Size(), Max: MaxUploadSize}
	}

	uploadUrl := c.baseURL + "/files"

	if info.Size() > DirectUploadLimit {
		uploadUrl, err = c.largeUploadURL(ctx)
		if err != nil {
			return "", err
		}
	}

	return c.postFile(ctx, uploadUrl, path, f, 5*time.Minute)
}

// Common function to post the file
func (c *Client) postFile(ctx context.Context, url, path string, f *os.File, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	// Base name only, so local folder names are not sent to VirusTotal.
	part, err := w.CreateFormFile("file", filepath.Base(path))
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(part, f); err != nil {
		return "", newFileError(path, "read", err)
	}
	if err := w.Close(); err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	var out UploadResponse
	if err := c.do(ctx, req, &out); err != nil {
		return "", err
	}
	return out.Data.ID, nil
}

// Analysis fetches the current state of an analysis.
func (c *Client) Analysis(ctx context.Context, id string) (*AnalysisResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/analyses/"+url.PathEscape(id), nil)
	if err != nil {
		return nil, err
	}
	var out AnalysisResponse
	if err := c.do(ctx, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WaitForAnalysis polls until the analysis is completed or maxWait passes.
// progress (optional) is called with the status after each poll that isn't done.
func (c *Client) WaitForAnalysis(ctx context.Context, id string, progress func(status string)) (*AnalysisResponse, error) {
	deadline := time.Now().Add(maxWait)
	for {
		a, err := c.Analysis(ctx, id)
		if err != nil {
			return nil, err
		}
		status := a.Data.Attributes.Status
		if status == "completed" {
			return a, nil
		}
		if time.Now().Add(pollEvery).After(deadline) {
			return nil, &AnalysisTimeoutError{ID: id, Status: status, Waited: maxWait}
		}
		if progress != nil {
			progress(status)
		}
		if err := sleep(ctx, pollEvery); err != nil {
			return nil, err
		}
	}
}
