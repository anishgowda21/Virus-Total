package main

import "context"

func scanFile(ctx context.Context,c *Client,path string,allowedUpload bool) (*Report,error){
	if err := checkRegular(path); err != nil {
			return nil, err
	}

	sha, err := HashFile(path)
		if err != nil {
			return nil, err
	}

	fr, err := c.FileReport(ctx, sha)
}