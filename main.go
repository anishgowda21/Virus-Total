package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"time"
)

var VT_UPLOAD_URL string = "https://www.virustotal.com/api/v3/files"
var VT_API_TOKEN, TOKEN_PRESENT = os.LookupEnv("VIRUS_TOTAL_API_TOKEN")

type VTResponse struct {
	Data struct {
		Id         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Status              string                  `json:"status"`
			LastAnalysisDate    int64                   `json:"last_analysis_date"`
			MeaningFulName      string                  `json:"meaningful_name"`
			LastAnalysisStats   Stats                   `json:"last_analysis_stats"`
			AnalysisStats       Stats                   `json:"stats"`
			LastAnalysisResults map[string]EngineResult `json:"last_analysis_results"`
			AnalysisResults     map[string]EngineResult `json:"results"`
		} `json:"attributes"`
		Links struct {
			Self string `json:"self"`
		} `json:"links"`
	} `json:"data"`
}

type Stats struct {
	Malicious       int32 `json:"malicious"`
	Suspicious      int32 `json:"suspicious"`
	Undetected      int32 `json:"undetected"`
	Harmless        int32 `json:"harmless"`
	Timeout         int32 `json:"Timeout"`
	Failure         int32 `json:"failure"`
	TypeUnsupported int32 `json:"type-unsupported"`
}

type EngineResult struct {
	Method        string  `json:"method"`
	EngineName    string  `json:"engine_name"`
	EngineVersion string  `json:"engine_version"`
	EngineUpdate  string  `json:"engine_update"`
	Category      string  `json:"category"`
	Result        *string `json:"result"`
}

type APIError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func getFileContents(fileName string) (f *os.File, err error) {
	fileInfo, err := os.Stat(fileName)

	if err != nil {
		return nil, fmt.Errorf("Cannot open %v, error:%s\n", fileName, err)
	}

	if fileInfo.IsDir() {
		return nil, fmt.Errorf("Directories are not supported.\n")
	}

	if fileInfo.Size() > 32_000_000 {
		return nil, fmt.Errorf("For now this tool only supports files upto 32MB only.\n")
	}

	f, err = os.Open(fileName)
	if err != nil {
		return nil, fmt.Errorf("Cannot read %v,error: %s\n", fileName, err)
	}

	return f, err
}

func getFileHash(f *os.File) (hash string, err error) {
	h := sha256.New()

	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("Cannot extract hash of %s\n", f.Name())
	}

	digest := h.Sum(nil)
	return hex.EncodeToString(digest), err
}

func printRes(vtResp VTResponse) {
	a := vtResp.Data.Attributes

	// /files/{hash} fills last_analysis_*; /analyses/{id} fills stats/results.
	stats := a.AnalysisStats
	if len(a.LastAnalysisResults) > 0 {
		stats = a.LastAnalysisStats
	}

	name := a.MeaningFulName
	if name == "" {
		name = "(not available)"
	}

	// A file report's id is the file's sha256, so it maps to a browser-friendly page.
	url := vtResp.Data.Links.Self
	if vtResp.Data.Type == "file" {
		url = "https://www.virustotal.com/gui/file/" + vtResp.Data.Id
	}

	fmt.Printf("%-12s %s\n", "Name:", name)
	if a.Status != "" {
		fmt.Printf("%-12s %s\n", "Status:", a.Status)
	}
	fmt.Printf("%-12s %d\n", "Malicious:", stats.Malicious)
	fmt.Printf("%-12s %d\n", "Suspicious:", stats.Suspicious)
	fmt.Printf("%-12s %d\n", "Harmless:", stats.Harmless)
	fmt.Printf("%-12s %d\n", "Undetected:", stats.Undetected)
	fmt.Printf("%-12s %s\n", "URL:", url)
}

func vtScanByHash(hash string) (vtResp VTResponse, err error) {
	req, _ := http.NewRequest("GET", VT_UPLOAD_URL+"/"+hash, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return VTResponse{}, fmt.Errorf("Cannot connect to virustotal, error: %s\n", err)
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusOK:
		var vtResp VTResponse
		body, _ := io.ReadAll(res.Body)
		err = json.Unmarshal(body, &vtResp)
		if err != nil {
			return VTResponse{}, fmt.Errorf("Cannot parse response from VT, error: %s\n", err)
		}
		return vtResp, err
	case http.StatusNotFound:
		return VTResponse{}, fmt.Errorf("File not known to VirusTotal\n")
	case http.StatusUnauthorized:
		return VTResponse{}, fmt.Errorf("Bad API key\n")
	case http.StatusTooManyRequests:
		return VTResponse{}, fmt.Errorf("Rate limited, wait a minute\n")
	case http.StatusBadRequest:
		return VTResponse{}, fmt.Errorf("Bad Request, Please check the file\n")
	default:
		return VTResponse{}, fmt.Errorf("Unexpected Error, Please try again later. Virus total returned: %d\n", res.StatusCode)
	}

}

func vtUploadFileAnalysis(f *os.File) (vtAnalysisUrl VTResponse, err error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	filePart, err := writer.CreateFormFile("file", f.Name())
	if err != nil {
		return VTResponse{}, err
	}
	f.Seek(0, io.SeekStart)
	_, err = io.Copy(filePart, f)
	if err != nil {
		return VTResponse{}, err
	}
	writer.Close()

	req, _ := http.NewRequest("POST", VT_UPLOAD_URL, &body)

	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)
	res, err := http.DefaultClient.Do(req)

	if err != nil {
		return VTResponse{}, fmt.Errorf("Cannot connect to virustotal, error: %s\n", err)
	}

	defer res.Body.Close()

	if res.StatusCode == http.StatusOK {
		var vtAnalysisUrl VTResponse
		body, _ := io.ReadAll(res.Body)
		err = json.Unmarshal(body, &vtAnalysisUrl)
		if err != nil {
			return VTResponse{}, fmt.Errorf("Cannot parse response from VT, error: %s\n", err)
		}
		return vtAnalysisUrl, err
	}
	var vtAnalysisErr APIError
	resBody, _ := io.ReadAll(res.Body)
	err = json.Unmarshal(resBody, &vtAnalysisErr)
	fmt.Println(vtAnalysisErr)

	return VTResponse{}, fmt.Errorf("Error while uploading file for analysis got status code: %d\n", res.StatusCode)

}

func vtAnalysisReport(vtAnaysis *VTResponse) (err error) {
	analysis_url := vtAnaysis.Data.Links.Self
	retries := 0
	req, _ := http.NewRequest("GET", analysis_url, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)

	for retries <= 6 {
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("Cannot connect to virustotal for analysis reports, error: %s\n", err.Error())
		}
		defer res.Body.Close()

		if res.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(res.Body)
			err = json.Unmarshal(body, vtAnaysis)
			if err != nil {
				return fmt.Errorf("Cannot parse response from VT, error: %s\n", err.Error())
			}

			fmt.Println("Status is", vtAnaysis.Data.Attributes.Status)
			if vtAnaysis.Data.Attributes.Status != "completed" {
				retries += 1
				time.Sleep(15 * time.Second)
				continue
			}

			printRes(*vtAnaysis)
			return nil
		} else {
			return fmt.Errorf("Please try again later. Virus total returned: %d\n", res.StatusCode)
		}

	}
	return fmt.Errorf("Please try again later. Virus total did not finish file scan.\n")
}

func scanFiles() (err error) {

	if !TOKEN_PRESENT {
		return fmt.Errorf("Virus total api key is not avilable.\n")
	}

	if len(os.Args) < 2 {
		return fmt.Errorf("Usage: virus_total <file_name>\n")
	}
	fileToBeScanned := os.Args[1]

	f, err := getFileContents(fileToBeScanned)
	if err != nil {
		return err
	}
	defer f.Close()

	hash, err := getFileHash(f)
	if err != nil {
		return err
	}

	fmt.Println(hash)

	vtHashResp, err := vtScanByHash(hash)

	fmt.Println("HashResp", vtHashResp.Data.Id)
	fmt.Println("Err is", err)

	if err != nil && err.Error() != "File not known to VirusTotal\n" {
		return err
	}

	if err != nil {
		fmt.Println("File not known to VirusTotal, uploading the file and getting the analysis. This might take some time....")
		vtAnalysisUrl, err := vtUploadFileAnalysis(f)

		if err != nil {
			return err
		}

		err = vtAnalysisReport(&vtAnalysisUrl)
		return err
	}

	printRes(vtHashResp)

	return err
}

func main() {
	run()
}


func run() int {
	_ = flag.Bool("upload",false, "upload files VirusTotal does not know yet (they become visible to other VirusTotal users)")
	_ = flag.Duration("interval",15*time.Second, "minimum time between API requests (free tier allows about 4 per minute)")

	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: virus_total [flags] <file> [file...]")
		flag.PrintDefaults()
	}

	flag.Parse()

	paths := flag.Args()
	if len(paths) == 0 {
		flag.Usage()
		return  23
	}

	token := os.Getenv("VIRUS_TOTAL_API_TOKEN")
	if token == "" {
			fmt.Fprintln(os.Stderr, "error: VIRUS_TOTAL_API_TOKEN is not set")
			return 57
		}

		err := scanFiles()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v", err)
			return  45
		}
	return  0
}