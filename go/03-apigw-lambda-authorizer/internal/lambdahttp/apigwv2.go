// Package lambdahttp adapts API Gateway HTTP API v2 proxy events to http.Handler.
package lambdahttp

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

type identityKey struct{}

// Identity is the authorizer context forwarded to the protected API.
type Identity struct {
	Sub  string
	Role string
	Alg  string
}

// WithIdentity stores Identity on the request context (tests and the adapter).
func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

// IdentityFromContext returns the authorizer identity if present.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok
}

// Handler adapts events.APIGatewayV2HTTPRequest to http.Handler (payload format 2.0, BUFFERED).
func Handler(h http.Handler) func(context.Context, events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
	return func(ctx context.Context, req events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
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
		if id, ok := identityFromAuthorizer(req); ok {
			ctx = WithIdentity(ctx, id)
		}
		httpReq, err := http.NewRequestWithContext(ctx, method, url, body)
		if err != nil {
			return events.APIGatewayV2HTTPResponse{StatusCode: http.StatusInternalServerError}, err
		}
		httpReq.RemoteAddr = req.RequestContext.HTTP.SourceIP
		for k, v := range req.Headers {
			httpReq.Header.Add(k, v)
		}
		if id, ok := req.PathParameters["id"]; ok {
			httpReq.SetPathValue("id", id)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httpReq)
		result := rec.Result()
		defer result.Body.Close()
		respBody, err := io.ReadAll(result.Body)
		if err != nil {
			return events.APIGatewayV2HTTPResponse{StatusCode: http.StatusInternalServerError}, err
		}
		headers := make(map[string]string, len(result.Header))
		for k, vs := range result.Header {
			headers[k] = strings.Join(vs, ",")
		}
		return events.APIGatewayV2HTTPResponse{
			StatusCode: result.StatusCode,
			Headers:    headers,
			Body:       string(respBody),
		}, nil
	}
}

func identityFromAuthorizer(req events.APIGatewayV2HTTPRequest) (Identity, bool) {
	if req.RequestContext.Authorizer == nil || req.RequestContext.Authorizer.Lambda == nil {
		return Identity{}, false
	}
	m := req.RequestContext.Authorizer.Lambda
	id := Identity{
		Sub:  asString(m["sub"]),
		Role: asString(m["role"]),
		Alg:  asString(m["alg"]),
	}
	if id.Sub == "" || id.Alg == "" {
		return Identity{}, false
	}
	return id, true
}

func asString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}
