package wire

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// readRawTestRequest reads one HTTP/1.x request using its protocol framing.
// It does not wait for the client to half-close the TCP connection.
func readRawTestRequest(conn net.Conn) ([]byte, error) {
	reader := bufio.NewReader(conn)
	var request []byte
	contentLength := 0

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return request, err
		}

		request = append(request, line...)

		if line == "\r\n" {
			break
		}

		if name, value, ok := strings.Cut(strings.TrimRight(line, "\r\n"), ":"); ok {
			if strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
				n, err := strconv.Atoi(strings.TrimSpace(value))
				if err != nil || n < 0 {
					return request, fmt.Errorf("invalid Content-Length %q", value)
				}
				contentLength = n
			}
		}
	}

	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(reader, body); err != nil {
			return request, err
		}
		request = append(request, body...)
	}

	return request, nil
}

func TestBuildRequestPreservesRawHeaders(t *testing.T) {
	req := RawHTTPRequest{
		Method: "POST",
		URL:    "http://app.example.test:8080/a/b?x=1",
		Headers: []Header{
			{Name: "content-length", Value: "5"},
			{Name: "Content-Length", Value: "7"},
			{Name: "Transfer-Encoding", Value: "chunked"},
			{Name: "X-Case", Value: "Keep"},
		},
		Body: []byte("hello"),
	}
	head, body, ti, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /a/b?x=1 HTTP/1.1\r\n" +
		"content-length: 5\r\n" +
		"Content-Length: 7\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"X-Case: Keep\r\n" +
		"Host: app.example.test:8080\r\n" +
		"\r\n"
	if string(head) != want {
		t.Fatalf("head = %q, want %q", head, want)
	}
	if string(body) != "hello" || ti.addr != "app.example.test:8080" || ti.path != "/a/b?x=1" {
		t.Fatalf("body=%q ti=%+v", body, ti)
	}
}

// Verify whether the request requires TCP EOF to delimit its body.
func TestRequestNeedsCloseWrite(t *testing.T) {
	tests := []struct {
		name string
		head string
		body string
		want bool
	}{
		{
			name: "GET without body",
			head: "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
			want: false,
		},
		{
			name: "content length body",
			head: "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\n",
			body: "data",
			want: false,
		},
		{
			name: "chunked body",
			head: "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
			body: "4\r\ndata\r\n0\r\n\r\n",
			want: false,
		},
		{
			name: "unframed body",
			head: "POST / HTTP/1.1\r\nHost: example.test\r\n\r\n",
			body: "data",
			want: true,
		},
		{
			name: "raw request without body",
			head: "GET /raw HTTP/1.1\r\nHost: example.test\r\n\r\n",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := requestNeedsCloseWrite([]byte(tt.head), []byte(tt.body))
			if got != tt.want {
				t.Fatalf("requestNeedsCloseWrite() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDoRawHTTPPreservesWireBytesAndResponseHeaders(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	received := make(chan []byte, 1)
	serverErr := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()

		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		data, err := readRawTestRequest(conn)
		if err != nil {
			serverErr <- err
			return
		}
		received <- data

		_, err = io.WriteString(conn,
			"HTTP/1.1 200 OK\r\n"+
				"Content-Type: text/plain\r\n"+
				"X-Dup: a\r\n"+
				"x-dup: b\r\n"+
				"Content-Length: 2\r\n"+
				"Connection: close\r\n"+
				"\r\n"+
				"ok")
		if err != nil {
			serverErr <- err
		}
	}()

	req := RawHTTPRequest{
		Method: "GET",
		URL:    "http://" + ln.Addr().String() + "/raw?q=1",
		Headers: []Header{
			{Name: "content-length", Value: "0"},
			{Name: "Content-Length", Value: "0"},
			{Name: "Transfer-Encoding", Value: "identity"},
			{Name: "X-Mixed-Case", Value: "yes"},
		},
	}
	res, err := DoRawHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	head, body, _, err := req.BuildRequest()
	if err != nil {
		t.Fatal(err)
	}
	wantReq := append(append([]byte(nil), head...), body...)

	select {
	case gotReq := <-received:
		if string(gotReq) != string(wantReq) {
			t.Fatalf("wire request = %q, want %q", gotReq, wantReq)
		}
	case err := <-serverErr:
		t.Fatalf("test server failed: %v", err)
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for test server request")
	}

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("test server failed: %v", err)
		}
	default:
	}

	if res.StatusCode != 200 || res.StatusLine != "HTTP/1.1 200 OK" || string(res.Body) != "ok" {
		t.Fatalf("response = %+v", res)
	}
	if string(res.ResponseHead) != "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Dup: a\r\nx-dup: b\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" {
		t.Fatalf("response head = %q", res.ResponseHead)
	}

	var gotHeaders []string
	for _, h := range res.Headers {
		gotHeaders = append(gotHeaders, h.Name+":"+h.Value)
	}
	wantHeaders := []string{"Content-Type:text/plain", "X-Dup:a", "x-dup:b", "Content-Length:2", "Connection:close"}
	if strings.Join(gotHeaders, "|") != strings.Join(wantHeaders, "|") {
		t.Fatalf("headers = %v, want %v", gotHeaders, wantHeaders)
	}
}

// rawRaceServer accepts n plaintext connections, reads each complete
// HTTP request using its declared framing, and writes a short 200 reply.
// It deliberately does not depend on client TCP half-close.
func rawRaceServer(t *testing.T, n int) (string, <-chan []byte, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan []byte, n)
	var wg sync.WaitGroup
	wg.Add(n)

	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()

			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			data, err := readRawTestRequest(conn)
			if err != nil {
				return
			}
			got <- data

			body := "ok"
			_, _ = io.WriteString(conn, fmt.Sprintf(
				"HTTP/1.1 200 OK\r\n"+
					"Content-Type: text/plain\r\n"+
					"X-Test: yes\r\n"+
					"Content-Length: %d\r\n"+
					"Connection: close\r\n"+
					"\r\n%s",
				len(body),
				body,
			))
		}()
	}

	cleanup := func() {
		_ = ln.Close()
		wg.Wait()
		close(got)
	}

	return ln.Addr().String(), got, cleanup
}

func TestRaceHTTPLastByteMixedPOSTAndGET(t *testing.T) {
	addr, got, cleanup := rawRaceServer(t, 2)
	defer cleanup()

	base := "http://" + addr
	post := RawHTTPRequest{
		Method: "POST",
		URL:    base + "/post",
		Headers: []Header{
			{Name: "Cookie", Value: "sid=abc"},
			{Name: "Content-Length", Value: "4"},
			{Name: "Content-Type", Value: "text/plain"},
		},
		Body: []byte("data"),
	}
	get := RawHTTPRequest{
		Method:  "GET",
		URL:     base + "/get",
		Headers: []Header{{Name: "Cookie", Value: "sid=abc"}},
	}

	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: []RawHTTPRequest{post, get},
		Mode:     ModeLastByteH1,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Attempts) != 2 || res.Mode != ModeLastByteH1 || res.Count != 2 {
		t.Fatalf("result = %+v", res)
	}
	for i, a := range res.Attempts {
		if a.StatusCode != 200 || string(a.Body) != "ok" || a.Error != "" {
			t.Fatalf("attempt %d = %+v", i, a)
		}
	}
	if res.StatusDistribution[200] != 2 || len(res.HeaderSignatures) != 1 {
		t.Fatalf("summary = %+v", res)
	}

	postHead, postBody, _, _ := post.BuildRequest()
	getHead, getBody, _, _ := get.BuildRequest()
	wantPost := string(append(append([]byte(nil), postHead...), postBody...))
	wantGet := string(append(append([]byte(nil), getHead...), getBody...))

	var seen []string
	for i := 0; i < 2; i++ {
		select {
		case request := <-got:
			seen = append(seen, string(request))
		case <-time.After(4 * time.Second):
			t.Fatalf("timed out waiting for race request %d", i+1)
		}
	}

	if !(contains(seen, wantPost) && contains(seen, wantGet)) {
		t.Fatalf("server received %q, want POST %q and GET %q", seen, wantPost, wantGet)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestRaceHTTPH2SinglePacket(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)

		mu.Lock()
		seen[r.Method+" "+r.URL.Path+" "+r.Header.Get("Cookie")+" "+string(b)]++
		mu.Unlock()

		w.Header().Set("X-Test", "yes")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s:%s", r.URL.Path, b)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tr := srv.Client().Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("test server client has no RootCAs")
	}

	roots := tr.TLSClientConfig.RootCAs
	base := srv.URL
	reqs := []RawHTTPRequest{
		{
			Method: "POST",
			URL:    base + "/a",
			Headers: []Header{
				{Name: "Cookie", Value: "sid=1"},
			},
			Body:       []byte("one"),
			TLSRootCAs: roots,
		},
		{
			Method: "GET",
			URL:    base + "/b",
			Headers: []Header{
				{Name: "Cookie", Value: "sid=1"},
			},
			TLSRootCAs: roots,
		},
		{
			Method: "POST",
			URL:    base + "/c",
			Headers: []Header{
				{Name: "Cookie", Value: "sid=1"},
			},
			Body:       []byte("three"),
			TLSRootCAs: roots,
		},
	}

	res, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Requests: reqs,
		Mode:     ModeH2SinglePacket,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	if res.Mode != ModeH2SinglePacket || len(res.Attempts) != 3 || res.StatusDistribution[200] != 3 {
		t.Fatalf("result = %+v", res)
	}

	wantBodies := []string{"/a:one", "/b:", "/c:three"}
	for i, a := range res.Attempts {
		if a.StatusCode != 200 || a.Error != "" {
			t.Fatalf("attempt %d = %+v", i, a)
		}
		if string(a.Body) != wantBodies[i] {
			t.Fatalf("attempt %d body = %q, want %q", i, a.Body, wantBodies[i])
		}
		if len(a.ResponseHead) == 0 || !strings.Contains(string(a.ResponseHead), "x-test: yes") {
			t.Fatalf("attempt %d response head = %q", i, a.ResponseHead)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	for _, key := range []string{
		"POST /a sid=1 one",
		"GET /b sid=1 ",
		"POST /c sid=1 three",
	} {
		if seen[key] != 1 {
			t.Fatalf("server saw %q %d times; all=%v", key, seen[key], seen)
		}
	}
}

func TestRaceH2RejectsHeterogeneousAuthority(t *testing.T) {
	req := RaceHTTPRequest{
		Mode: ModeH2SinglePacket,
		Requests: []RawHTTPRequest{
			{Method: "GET", URL: "https://a.example.test/one"},
			{Method: "GET", URL: "https://b.example.test/two"},
		},
	}

	_, err := RaceHTTP(context.Background(), req, (&net.Dialer{}).DialContext)
	if err == nil || !strings.Contains(err.Error(), "last_byte_h1") {
		t.Fatalf("err = %v, want last_byte_h1 guidance", err)
	}
}

func TestRaceLastByteRejectsInvalidShape(t *testing.T) {
	dialed := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed = true
		return nil, fmt.Errorf("unexpected dial")
	}

	if _, err := RaceHTTP(context.Background(), RaceHTTPRequest{}, dial); err == nil {
		t.Fatal("empty race request accepted")
	}

	single := RawHTTPRequest{URL: "http://127.0.0.1:1/"}
	_, err := RaceHTTP(context.Background(), RaceHTTPRequest{
		Single: &single,
		Count:  1,
	}, dial)
	if err == nil || !strings.Contains(err.Error(), "count must be 2..32") {
		t.Fatalf("count 1 error = %v", err)
	}

	if dialed {
		t.Fatal("invalid race shape reached the network")
	}
}

func TestRaceLastByteCancellationClosesStalledConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
				time.Sleep(5 * time.Second)
			}(conn)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(60 * time.Millisecond)
		cancel()
	}()

	url := "http://" + ln.Addr().String() + "/"
	start := time.Now()

	res, err := RaceHTTP(ctx, RaceHTTPRequest{
		Requests: []RawHTTPRequest{
			{Method: "GET", URL: url, TimeoutMS: 5000},
			{Method: "GET", URL: url, TimeoutMS: 5000},
		},
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	if time.Since(start) > 2*time.Second {
		t.Fatalf("race cancellation took %s", time.Since(start))
	}
	if len(res.Attempts) != 2 {
		t.Fatalf("attempts = %+v", res.Attempts)
	}
	for i, a := range res.Attempts {
		if a.Error == "" {
			t.Fatalf("attempt %d had no cancellation error: %+v", i, a)
		}
	}
}

func TestChunkedProgressAtResumesIncompleteTrailer(t *testing.T) {
	firstChunk := "4\r\ntest\r\n"
	partial := []byte(firstChunk + "0\r\nX-Trailer: v")

	complete, next := chunkedProgressAt(partial, 0)
	if complete {
		t.Fatal("partial trailer reported complete")
	}
	if next != len(firstChunk) {
		t.Fatalf("next = %d, want chunkStart %d", next, len(firstChunk))
	}

	full := append(append([]byte(nil), partial...), []byte("al\r\n\r\n")...)
	complete, _ = chunkedProgressAt(full, next)
	if !complete {
		t.Fatalf("complete trailer did not finish when resumed from %d", next)
	}
}

func TestDoRawHTTPCompletesSplitChunkedTrailerOnKeepAlive(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)

		_, _ = io.WriteString(conn,
			"HTTP/1.1 200 OK\r\n"+
				"Transfer-Encoding: chunked\r\n"+
				"\r\n"+
				"4\r\ntest\r\n"+
				"0\r\n"+
				"X-Tr")
		time.Sleep(40 * time.Millisecond)

		_, _ = io.WriteString(conn, "ail: ok\r\n\r\n")
		time.Sleep(2 * time.Second)
	}()

	start := time.Now()
	res, err := DoRawHTTP(context.Background(), RawHTTPRequest{
		Method:    "GET",
		URL:       "http://" + ln.Addr().String() + "/trailers",
		TimeoutMS: 1500,
	}, (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}

	if res.Truncated {
		t.Fatalf("split chunked trailer marked truncated: %+v", res)
	}

	wantBody := "4\r\ntest\r\n0\r\nX-Trail: ok\r\n\r\n"
	if string(res.Body) != wantBody {
		t.Fatalf("body = %q, want %q", res.Body, wantBody)
	}

	if time.Since(start) > 1*time.Second {
		t.Fatalf("split chunked trailer waited for timeout: %s", time.Since(start))
	}
}
