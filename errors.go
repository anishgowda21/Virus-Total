package main

import (
	"errors"
	"fmt"
	"io/fs"
)

var ErrNoToken = errors.New("VIRUS_TOTAL_API_TOKEN is not set")

var errNotRegular = errors.New("not a regular file (directories are not supported)")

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