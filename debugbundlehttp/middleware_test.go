package debugbundlehttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	debugbundle "github.com/debugbundle/debugbundle-go/v3"
	"github.com/debugbundle/debugbundle-go/v3/transport"
)

type recordingTransport struct {
	requests []transport.Request
}

func (recorder *recordingTransport) Send(_ context.Context, request transport.Request) (transport.Response, error) {
	recorder.requests = append(recorder.requests, request)
	return transport.Response{StatusCode: http.StatusAccepted}, nil
}

func TestMiddlewareCapturesRequest(t *testing.T) {
	recorder := &recordingTransport{}
	client := debugbundle.New(debugbundle.Config{ProjectToken: "dbundle_proj_test", Transport: recorder})
	handler := Middleware(client, Options{RoutePattern: func(*http.Request) string { return "/checkout" }})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusBadGateway)
	}))
	request := httptest.NewRequest(http.MethodPost, "https://example.test/checkout", nil)
	request.Header.Set("X-DebugBundle-Trace-Id", "trace-456")
	request.Header.Set("X-Request-Id", "request-456")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if err := client.Flush(context.Background()); err != nil {
		t.Fatalf("flush middleware capture: %v", err)
	}
	if len(recorder.requests) != 1 || len(recorder.requests[0].Events) != 1 {
		t.Fatalf("expected one captured request event")
	}
	var event debugbundle.EventEnvelope
	if err := json.Unmarshal(recorder.requests[0].Events[0], &event); err != nil {
		t.Fatalf("unmarshal request event: %v", err)
	}
	if event.Correlation["trace_id"] != "trace-456" {
		t.Fatalf("expected propagated trace id, got %#v", event.Correlation["trace_id"])
	}
	if event.Payload["route_template"] != "/checkout" {
		t.Fatalf("expected route capture, got %#v", event.Payload["route_template"])
	}
	if event.Correlation["request_id"] != "request-456" {
		t.Fatalf("expected propagated request id, got %#v", event.Correlation["request_id"])
	}
	if event.Payload["response_status"].(float64) != http.StatusBadGateway {
		t.Fatalf("expected failure status capture, got %#v", event.Payload["response_status"])
	}
}

func TestMiddlewareCanRecoverPanics(t *testing.T) {
	recorder := &recordingTransport{}
	client := debugbundle.New(debugbundle.Config{ProjectToken: "dbundle_proj_test", Transport: recorder})
	handler := Middleware(client, Options{RecoverPanics: true})(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		panic("boom")
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://example.test/panic", nil))
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("expected recovery response, got %d", response.Code)
	}
	if err := client.Flush(context.Background()); err != nil {
		t.Fatalf("flush panic capture: %v", err)
	}
	if len(recorder.requests) != 1 || len(recorder.requests[0].Events) != 2 {
		t.Fatalf("expected panic and request events, got %#v", recorder.requests)
	}
}

type minimalResponseWriter struct {
	headers http.Header
	code    int
	body    bytes.Buffer
}

func (writer *minimalResponseWriter) Header() http.Header {
	if writer.headers == nil {
		writer.headers = make(http.Header)
	}
	return writer.headers
}

func (writer *minimalResponseWriter) Write(data []byte) (int, error) {
	return writer.body.Write(data)
}

func (writer *minimalResponseWriter) WriteHeader(statusCode int) {
	writer.code = statusCode
}

type streamingHijackWriter struct {
	minimalResponseWriter
	flushed  bool
	hijacked bool
	conn     net.Conn
	rw       *bufio.ReadWriter
}

func (writer *streamingHijackWriter) Flush() {
	writer.flushed = true
}

func (writer *streamingHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	writer.hijacked = true
	return writer.conn, writer.rw, nil
}

func TestStatusRecorderUnwrapFlushAndHijackDelegation(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	underlying := &streamingHijackWriter{
		conn: serverConn,
		rw:   bufio.NewReadWriter(bufio.NewReader(serverConn), bufio.NewWriter(serverConn)),
	}
	recorder := &recordingTransport{}
	client := debugbundle.New(debugbundle.Config{ProjectToken: "dbundle_proj_test", Transport: recorder})

	var unwrapped http.ResponseWriter
	var hijackedConn net.Conn
	var hijackErr error
	var controllerFlushErr error
	handler := Middleware(client, Options{})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		if unwrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter }); ok {
			unwrapped = unwrapper.Unwrap()
		}
		controller := http.NewResponseController(writer)
		controllerFlushErr = controller.Flush()
		hijackedConn, _, hijackErr = controller.Hijack()
	}))

	handler.ServeHTTP(underlying, httptest.NewRequest(http.MethodGet, "https://example.test/stream", nil))
	if unwrapped != underlying {
		t.Fatalf("expected Unwrap to return underlying writer, got %#v", unwrapped)
	}
	if controllerFlushErr != nil || !underlying.flushed {
		t.Fatalf("expected Flush delegation to succeed, err=%v flushed=%t", controllerFlushErr, underlying.flushed)
	}
	if hijackErr != nil || !underlying.hijacked || hijackedConn != serverConn {
		t.Fatalf("expected Hijack delegation to succeed, err=%v hijacked=%t", hijackErr, underlying.hijacked)
	}

	plain := &minimalResponseWriter{}
	var plainHijackErr error
	plainHandler := Middleware(client, Options{})(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.(http.Flusher).Flush()
		_, _, plainHijackErr = writer.(http.Hijacker).Hijack()
	}))
	plainHandler.ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "https://example.test/plain", nil))
	if !errors.Is(plainHijackErr, http.ErrNotSupported) {
		t.Fatalf("expected ErrNotSupported when underlying writer is not a Hijacker, got %v", plainHijackErr)
	}
}
