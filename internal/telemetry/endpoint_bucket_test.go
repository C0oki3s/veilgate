package telemetry

import (
	"fmt"
	"testing"
	"unicode/utf8"
)

func TestObserveEndpointInvalidUTF8DoesNotPanic(t *testing.T) {
	resetEndpointBuckets()
	for _, p := range []string{"/\xc0\xae\xc0\xae/", "/\xff", "/ok/\xfe\xfe/x"} {
		if b := NormalizePath(p); !utf8.ValidString(b) {
			t.Errorf("NormalizePath(%q) = %q, not valid UTF-8", p, b)
		}
		ObserveEndpoint(p, "GET", "forward", 10, []string{"probe_path"})
	}
}

func TestEndpointBucketCardinalityCap(t *testing.T) {
	resetEndpointBuckets()
	defer resetEndpointBuckets()
	for i := 0; i < MaxEndpointBuckets; i++ {
		if b := EndpointBucket(fmt.Sprintf("/p%dx", i)); b == OtherBucket {
			t.Fatalf("bucket %d collapsed before the cap", i)
		}
	}
	if b := EndpointBucket("/brand-new-path"); b != OtherBucket {
		t.Fatalf("over cap: got %q, want %q", b, OtherBucket)
	}
	if b := EndpointBucket("/p0x"); b != "/p0x" {
		t.Fatalf("known bucket after cap: got %q", b)
	}
}
