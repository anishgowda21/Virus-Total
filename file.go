package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// checkRegular fails early for missing files, directories and special files.
func checkRegular(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return newFileError(path, "stat", err)
	}
	if !info.Mode().IsRegular() {
		return &FileError{Path: path, Op: "scan", Err: errNotRegular}
	}
	return nil
}

// Hashes a file and return the Hex digit
func HashFile(path string) (string,error){
	f, err := os.Open(path)
	if err != nil {
		return "", newFileError(path, "open", err)
	}
	defer f.Close()

	h := sha256.New()
	if _,err := io.Copy(h,f); err != nil {
		return "", newFileError(path, "hash", err)
	}

	return hex.EncodeToString(h.Sum(nil)),nil
}