# Virus Total

A small Go command-line tool that checks files with VirusTotal.

## Setup

Set your VirusTotal API token:

```sh
export VIRUS_TOTAL_API_TOKEN="your-api-token"
```

## Run

```sh
go run . <file>
```

You can check multiple files:

```sh
go run . <file1> <file2>
```

To upload a file when VirusTotal has no existing report:

```sh
go run . -upload <file>
```
