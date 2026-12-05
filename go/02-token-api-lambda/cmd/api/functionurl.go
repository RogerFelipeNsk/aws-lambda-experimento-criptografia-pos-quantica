package main

import (
	"cmp"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/aws/aws-lambda-go/events"
)

// functionURLHandler adapts events.LambdaFunctionURLRequest to http.Handler.
// BUFFERED Function URLs are used in this experiment so cold-start/duration
// measurements stay comparable. github.com/aws/aws-lambda-go/lambdaurl.Start
// only supports RESPONSE_STREAM invoke mode.
func functionURLHandler(h http.Handler) func(context.Context, events.LambdaFunctionURLRequest) (events.LambdaFunctionURLResponse, error) {
	return func(ctx context.Context, req events.LambdaFunctionURLRequest) (events.LambdaFunctionURLResponse, error) {
		var body io.Reader = strings.NewReader(req.Body)
		if req.IsBase64Encoded {
			body = base64.NewDecoder(base64.StdEncoding, strings.NewReader(req.Body))
		}

		host := cmp.Or(req.RequestContext.DomainName, "localhost")
		path := cmp.Or(req.RawPath, "/")
		url := "https://" + host + path
		if req.RawQueryString != "" {
			url += "?" + req.RawQueryString
		}

		method := cmp.Or(req.RequestContext.HTTP.Method, http.MethodGet)
		httpReq, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			return events.LambdaFunctionURLResponse{StatusCode: http.StatusInternalServerError}, err
		}
		httpReq.RemoteAddr = req.RequestContext.HTTP.SourceIP
		for k, v := range req.Headers {
			httpReq.Header.Add(k, v)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httpReq)
		result := rec.Result()
		defer result.Body.Close()

		respBody, err := io.ReadAll(result.Body)
		if err != nil {
			return events.LambdaFunctionURLResponse{StatusCode: http.StatusInternalServerError}, err
		}

		headers := make(map[string]string, len(result.Header))
		for k, vs := range result.Header {
			headers[k] = strings.Join(vs, ",")
		}

		return events.LambdaFunctionURLResponse{
			StatusCode: result.StatusCode,
			Headers:    headers,
			Body:       string(respBody),
		}, nil
	}
}
