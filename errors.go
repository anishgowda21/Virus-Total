package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"time"
)

// ErrNoToken is returned when the API key environment variable is missing.
var ErrNoToken = errors.New("VIRUS_TOTAL_API_TOKEN is not set")

// APIError is any non-200 answer from VirusTotal.
type APIError struct {
	Status  int
	Code    string // e.g. "NotFoundError"
	Message string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("VirusTotal returned HTTP %d", e.Status)
	if e.Code != "" {
		msg += " (" + e.Code + ")"
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	switch e.Status {
	case http.StatusUnauthorized:
		msg += " - check VIRUS_TOTAL_API_TOKEN"
	case http.StatusTooManyRequests:
		msg += " - rate limit hit, wait a minute or raise -interval"
	}
	return msg
}

func newAPIError(status int, body []byte) *APIError {
	e := &APIError{Status: status}
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	// Body may not be JSON (proxy page, etc.); then Code/Message stay empty.
	if json.Unmarshal(body, &payload) == nil {
		e.Code = payload.Error.Code
		e.Message = payload.Error.Message
	}
	return e
}

func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound
}

func IsAuthError(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusUnauthorized
}

// FileError is a problem with a local file (open, read, hash...).
type FileError struct {
	Path string
	Op   string
	Err  error
}

func (e *FileError) Error() string { return fmt.Sprintf("%s: cannot %s: %v", e.Path, e.Op, e.Err) }
func (e *FileError) Unwrap() error { return e.Err }

func newFileError(path, op string, err error) *FileError {
	// os errors already repeat the path ("open x: no such file"); keep only the cause.
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return &FileError{Path: path, Op: op, Err: err}
}

// FileTooLargeError: the file exceeds the upload limit.
type FileTooLargeError struct {
	Path string
	Size int64
	Max  int64
}

func (e *FileTooLargeError) Error() string {
	return fmt.Sprintf("%s: %d bytes exceeds the %d byte upload limit", e.Path, e.Size, e.Max)
}

// NotKnownError: VirusTotal has never seen this hash and uploading is off.
type NotKnownError struct {
	Path   string
	SHA256 string
}

func (e *NotKnownError) Error() string {
	return fmt.Sprintf("%s: not known to VirusTotal (SHA-256 %s); rerun with -upload to submit it "+
		"(uploaded files become visible to other VirusTotal users)", e.Path, e.SHA256)
}

// AnalysisTimeoutError: the analysis did not finish in time.
type AnalysisTimeoutError struct {
	ID     string
	Status string
	Waited time.Duration
}

func (e *AnalysisTimeoutError) Error() string {
	return fmt.Sprintf("analysis %s still %q after %s; try again later", e.ID, e.Status, e.Waited)
}
