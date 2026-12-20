package function

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"
)

// PostReading sends one reading to endpoint's POST /ingest and returns the HTTP status code.
// When key is not empty the body is HMAC-signed (Guide 5), with a fresh timestamp per attempt.
func PostReading(client *http.Client, endpoint string, key []byte, jsonBody []byte) (int, error) {
	req, err := http.NewRequest(http.MethodPost, strings.TrimSuffix(endpoint, "/")+"/ingest", bytes.NewBuffer(jsonBody))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if len(key) > 0 {
		tsStr, sigHex := SignPayload(key, time.Now(), jsonBody)
		req.Header.Set("X-Signature-Timestamp", tsStr)
		req.Header.Set("X-Signature", sigHex)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// EndpointGone reports whether a send failed because the endpoint moved: a transport error
// (connection refused or reset, timeout), a gateway-level 502/503, or a 410 Gone from the
// decoy kept on a retired endpoint (docs/design_mtd.md section 14). Other errors, such as a
// 504 from the BFT storage, are not retried elsewhere: the reading may still commit.
func EndpointGone(code int, err error) bool {
	return err != nil || code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGone
}

// SendOutcome describes one reading sent with SendReading.
type SendOutcome struct {
	Endpoint      string // endpoint of the last attempt
	Code          int    // HTTP status of the last attempt (0 on a transport error)
	Err           error  // transport or discovery error of the last attempt
	Retried       bool   // the first attempt hit a moved endpoint and the reading was resent
	FirstEndpoint string // endpoint of the first attempt
	FirstCode     int
	FirstErr      error
}

// Accepted reports whether the reading was acknowledged with a 2xx.
func (o SendOutcome) Accepted() bool { return o.Err == nil && o.Code >= 200 && o.Code < 300 }

// SendReading is the sensors' MTD client behavior (docs/design_mtd.md section 7): it sends
// the reading to the endpoint the resolver returns and, if that endpoint has moved, resolves
// it again through the registry and retries once. endpoint must come from resolver.URL().
// A pinned resolver (Project 1 INGEST_URL) never retries.
func SendReading(resolver *EndpointResolver, client *http.Client, key []byte, endpoint string, jsonBody []byte) SendOutcome {
	code, err := PostReading(client, endpoint, key, jsonBody)
	out := SendOutcome{Endpoint: endpoint, Code: code, Err: err, FirstEndpoint: endpoint, FirstCode: code, FirstErr: err}
	if !EndpointGone(code, err) || resolver.Pinned != "" {
		return out
	}
	resolver.Invalidate()
	newURL, rerr := resolver.URL()
	if rerr != nil {
		out.Err = rerr
		return out
	}
	out.Retried = true
	out.Endpoint = newURL
	out.Code, out.Err = PostReading(client, newURL, key, jsonBody)
	return out
}
