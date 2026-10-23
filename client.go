package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	apiBase = "https://www.virustotal.com/api/v3"
	MaxUploadSize = 32_000_000 // bytes
	pollEvery     = 15 * time.Second
	maxWait       = 5 * time.Minute
)

type Client struct {
	apiKey      string
	baseURL     string
	http        *http.Client
	minInterval time.Duration // spacing between requests 
	lastCall    time.Time
}

func NewClient(apiKey string, minInterval time.Duration) *Client {
	return &Client{
		apiKey:      apiKey,
		baseURL:     apiBase,
		http:        &http.Client{Timeout: 2 * time.Minute},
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

func (c *Client) do(ctx context.Context, req *http.Request, out any) error {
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

func (c *Client) FileReport (ctx context.Context,sha256 string) (*FileResponse,error){
	req,err := http.NewRequestWithContext(ctx,http.MethodGet,c.baseURL+"/files/"+sha256,nil)
	
	if err != nil {
			return nil, err
	}

	var out FileResponse
	if err := c.do(ctx, req, &out); err != nil {
			return nil, err
	}
	
	return &out, nil
}

