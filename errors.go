package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
)

var ErrNoToken = errors.New("VIRUS_TOTAL_API_TOKEN is not set")

var errNotRegular = errors.New("not a regular file (directories are not supported)")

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



// Error with local files
type FileError struct {
	Path string
	Op   string
	Err  error
}

func (e *FileError) Error() string {
	return fmt.Sprintf("%s: cannot %s: %v", e.Path, e.Op, e.Err)
}
func (e *FileError) Unwrap() error { return e.Err }

func newFileError(path, op string, err error) *FileError {
	var pe *fs.PathError
	if errors.As(err, &pe) { // "if err is a PathError, put it in pe and say true"
		err = pe.Err 
	}
	return &FileError{Path: path, Op: op, Err: err}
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