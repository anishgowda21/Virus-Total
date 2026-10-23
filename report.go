package main

import "time"

type Detection struct {
	Engine   string
	Category string
	Result   string
}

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
