package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/signal"
	"time"
)

var VT_UPLOAD_URL string = "https://www.virustotal.com/api/v3/files"
var VT_API_TOKEN, TOKEN_PRESENT = os.LookupEnv("VIRUS_TOTAL_API_TOKEN")

type VtRes struct{
	FR FileResponse
	AR AnalysisResponse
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



func printRes(vtResp VtRes) {
	if vtResp.FR.Data.ID == "" {
		fmt.Println(vtResp.AR)
	}else{
		fmt.Println(vtResp.FR)
	}

	
}

func vtScanByHash(hash string) (vtResp FileResponse, err error) {
	req, _ := http.NewRequest("GET", VT_UPLOAD_URL+"/"+hash, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)

	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return FileResponse{}, fmt.Errorf("Cannot connect to virustotal, error: %s\n", err)
	}
	defer res.Body.Close()

	switch res.StatusCode {
	case http.StatusOK:
		var vtResp FileResponse
		body, _ := io.ReadAll(res.Body)
		err = json.Unmarshal(body, &vtResp)
		if err != nil {
			return FileResponse{}, fmt.Errorf("Cannot parse response from VT, error: %s\n", err)
		}
		return vtResp, err
	case http.StatusNotFound:
		return FileResponse{}, fmt.Errorf("File not known to VirusTotal\n")
	case http.StatusUnauthorized:
		return FileResponse{}, fmt.Errorf("Bad API key\n")
	case http.StatusTooManyRequests:
		return FileResponse{}, fmt.Errorf("Rate limited, wait a minute\n")
	case http.StatusBadRequest:
		return FileResponse{}, fmt.Errorf("Bad Request, Please check the file\n")
	default:
		return FileResponse{}, fmt.Errorf("Unexpected Error, Please try again later. Virus total returned: %d\n", res.StatusCode)
	}

}

func vtUploadFileAnalysis(f *os.File) (vtAnalysisUrl UploadResponse, err error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	filePart, err := writer.CreateFormFile("file", f.Name())
	if err != nil {
		return UploadResponse{}, err
	}
	f.Seek(0, io.SeekStart)
	_, err = io.Copy(filePart, f)
	if err != nil {
		return UploadResponse{}, err
	}
	writer.Close()

	req, _ := http.NewRequest("POST", VT_UPLOAD_URL, &body)

	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)
	res, err := http.DefaultClient.Do(req)

	if err != nil {
		return UploadResponse{}, fmt.Errorf("Cannot connect to virustotal, error: %s\n", err)
	}

	defer res.Body.Close()

	if res.StatusCode == http.StatusOK {
		var vtAnalysisUrl UploadResponse
		body, _ := io.ReadAll(res.Body)
		err = json.Unmarshal(body, &vtAnalysisUrl)
		if err != nil {
			return UploadResponse{}, fmt.Errorf("Cannot parse response from VT, error: %s\n", err)
		}
		return vtAnalysisUrl, err
	}
	var vtAnalysisErr APIError
	resBody, _ := io.ReadAll(res.Body)
	err = json.Unmarshal(resBody, &vtAnalysisErr)
	fmt.Println(vtAnalysisErr)

	return UploadResponse{}, fmt.Errorf("Error while uploading file for analysis got status code: %d\n", res.StatusCode)

}

func vtAnalysisReport(vtUploadRes UploadResponse) (err error) {
	analysis_url := "https://www.virustotal.com/api/v3/analyses/"+vtUploadRes.Data.ID
	
	retries := 0
	req, _ := http.NewRequest("GET", analysis_url, nil)
	req.Header.Add("accept", "application/json")
	req.Header.Add("x-apikey", VT_API_TOKEN)
	var vtAnaysis AnalysisResponse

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
			
			printRes(VtRes{FileResponse{},vtAnaysis})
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

	err = checkRegular(fileToBeScanned)
	if err != nil {
		return err
	}

	hash, err := HashFile(fileToBeScanned)
	if err != nil {
		return err
	}

	fmt.Println(hash)

	vtHashResp, err := vtScanByHash(hash)


	if err != nil && err.Error() != "File not known to VirusTotal\n" {
		return err
	}

	if err != nil {
		fmt.Println("File not known to VirusTotal, uploading the file and getting the analysis. This might take some time....")
		vtUploadThing, err := vtUploadFileAnalysis(f)

		if err != nil {
			return err
		}

		err = vtAnalysisReport(vtUploadThing)
		return err
	}
	
	printRes(VtRes{vtHashResp,AnalysisResponse{}})

	return err
}

func main() {
	run()
}


func run() int {
	upload := flag.Bool("upload",false, "upload files VirusTotal does not know yet (they become visible to other VirusTotal users)")
	interval := flag.Duration("interval",15*time.Second, "minimum time between API requests (free tier allows about 4 per minute)")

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
		fmt.Fprintln(os.Stderr, "error:", ErrNoToken)
		return 57
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	client:= NewClient(token,*interval)
	failed, detected := false, false

	for i, path := range paths {
		if i>0{
			fmt.Println()
		}

		_,_= scanFile(ctx,client,path,*upload)
	}
}