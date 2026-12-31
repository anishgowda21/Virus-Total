package main

type Stats struct {
	Malicious       int `json:"malicious"`
	Suspicious      int `json:"suspicious"`
	Harmless        int `json:"harmless"`
	Undetected      int `json:"undetected"`
	Timeout         int `json:"timeout"`
	Failure         int `json:"failure"`
	TypeUnsupported int `json:"type-unsupported"`
}

type EngineResult struct {
	Method        string  `json:"method"`
	EngineName    string  `json:"engine_name"`
	EngineVersion string  `json:"engine_version"`
	EngineUpdate  string  `json:"engine_update"`
	Category      string  `json:"category"`
	Result        *string `json:"result"` // null when nothing was found
}

// FileResponse is GET /files/{sha256}.
type FileResponse struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			MeaningfulName      string                  `json:"meaningful_name"`
			LastAnalysisDate    int64                   `json:"last_analysis_date"`
			LastAnalysisStats   Stats                   `json:"last_analysis_stats"`
			LastAnalysisResults map[string]EngineResult `json:"last_analysis_results"`
		} `json:"attributes"`
	} `json:"data"`
}

// AnalysisResponse is GET /analyses/{id}.
type AnalysisResponse struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Status  string                  `json:"status"`
			Date    int64                   `json:"date"`
			Stats   Stats                   `json:"stats"`
			Results map[string]EngineResult `json:"results"`
		} `json:"attributes"`
	} `json:"data"`
}

// UploadResponse is POST /files: just the analysis id to poll.
type UploadResponse struct {
	Data struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"data"`
}

// UploadResponse is GET /files/upload_url: get the url for large file uploads
type UploadUrlResponse struct {
	Data string `json:"data"`
}
