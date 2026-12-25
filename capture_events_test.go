package debugbundle

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/debugbundle/debugbundle-go/v3/transport"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNativeLoggedErrorKeepsCauseInsteadOfGenericLog(t *testing.T) {
	recorder := &recordingTransport{response: transport.Response{StatusCode: 202}}
	client := New(Config{ProjectToken: "synthetic", Transport: recorder, BatchSize: 1000, FlushInterval: time.Hour})
	defer func() { _ = client.Close() }()
	client.CaptureLog(context.Background(), "operation failed", LevelError,
		map[string]any{"error": fmt.Errorf("synthetic outer: %w", errors.New("synthetic inner"))})
	client.CaptureLog(context.Background(), "ordinary error", LevelError, nil)
	_ = client.Flush(context.Background())
	if len(recorder.requests) != 1 || len(recorder.requests[0].Events) != 2 {
		t.Fatal("expected one exception and one ordinary log")
	}
	if raw := string(recorder.requests[0].Events[0]); !strings.Contains(raw, `"event_type":"backend_exception"`) || !strings.Contains(raw, "synthetic inner") {
		t.Fatalf("native log lost exception evidence: %s", raw)
	}
}

func TestCaptureEntryPointsRetainContextAndHandleInvalidMetadata(t *testing.T) {
	recorder := &recordingTransport{response: transport.Response{StatusCode: 202}}
	client := New(Config{ProjectToken: "synthetic", Transport: recorder, BatchSize: 1000, FlushInterval: time.Hour})
	defer func() { _ = client.Close() }()
	client.SetContext("", "ignored")
	client.SetContext("fixture", "retain")
	client.SetContext("drop", "delete")
	client.SetContext("drop", nil)
	client.SetContext("invalid", func() {})
	client.CaptureLog(context.Background(), "", LevelWarning, nil)
	client.CaptureMessage(context.Background(), "")
	client.CaptureMessage(context.Background(), "fixture-message", WithEventContext(map[string]any{"technical": "fixture"}))
	client.CaptureLog(context.Background(), "fixture-log", LevelWarning, map[string]any{"safe": true})
	request := httptest.NewRequest("GET", "https://app.example.test/fixture", nil)
	request.Header.Set("X-DebugBundle-Trace-Id", "trace")
	request.Header.Set("X-Request-Id", "request")
	client.CaptureRequest(context.Background(), request, ResponseInfo{StatusCode: 500})
	client.CaptureRequest(context.Background(), nil, ResponseInfo{})
	client.mu.Lock()
	client.shouldCaptureRequestMetadata(500, "/fixture", "GET")
	client.mu.Unlock()
	_ = client.Flush(context.Background())
	if len(recorder.requests) != 1 || len(recorder.requests[0].Events) != 4 {
		t.Fatal("capture entrypoints lost valid data or pressure aggregate")
	}
	for _, raw := range recorder.requests[0].Events {
		if strings.Contains(string(raw), `"invalid"`) || strings.Contains(string(raw), `"drop"`) {
			t.Fatal("invalid/deleted context retained")
		}
	}
}

func TestExceptionCaptureAttachesGoroutineCountOnlyOnExceptions(t *testing.T) {
	recorder := &recordingTransport{response: transport.Response{StatusCode: 202}}
	client := New(Config{ProjectToken: "synthetic", Transport: recorder, BatchSize: 1000, FlushInterval: time.Hour})
	defer func() { _ = client.Close() }()

	client.CaptureException(context.Background(), errors.New("goroutine probe"))
	request := httptest.NewRequest("GET", "https://app.example.test/fail", nil)
	client.CaptureRequest(context.Background(), request, ResponseInfo{StatusCode: 500})
	if err := client.Flush(context.Background()); err != nil {
		t.Fatalf("flush events: %v", err)
	}
	if len(recorder.requests) != 1 || len(recorder.requests[0].Events) != 2 {
		t.Fatalf("expected exception and request events, got %#v", recorder.requests)
	}

	var exceptionEvent EventEnvelope
	if err := json.Unmarshal(recorder.requests[0].Events[0], &exceptionEvent); err != nil {
		t.Fatalf("unmarshal exception: %v", err)
	}
	runtimeMap, ok := exceptionEvent.Payload["runtime"].(map[string]any)
	if !ok {
		t.Fatalf("expected runtime map on exception, got %#v", exceptionEvent.Payload["runtime"])
	}
	extras, ok := runtimeMap["framework_extras"].(map[string]any)
	if !ok {
		t.Fatalf("expected framework_extras map on exception runtime, got %#v", runtimeMap["framework_extras"])
	}
	goroutineCount, ok := extras["goroutine_count"].(float64)
	if !ok || goroutineCount < 1 {
		t.Fatalf("expected positive goroutine_count in framework_extras, got %#v", extras)
	}
	if legacyCount, ok := extras["goroutines"].(float64); !ok || legacyCount < 1 {
		t.Fatalf("expected backwards-compatible goroutines count, got %#v", extras)
	}

	var requestEvent EventEnvelope
	if err := json.Unmarshal(recorder.requests[0].Events[1], &requestEvent); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if _, hasRuntime := requestEvent.Payload["runtime"]; hasRuntime {
		t.Fatalf("expected normal request events not to collect runtime facts, got %#v", requestEvent.Payload["runtime"])
	}
}
