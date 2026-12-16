package shadow

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	crsOnce sync.Once
	crsEng  *CRS
	crsErr  error
)

func testCRS(t *testing.T) *CRS {
	t.Helper()
	crsOnce.Do(func() {
		crsEng, crsErr = NewCRS(CRSOptions{ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitBytes: 4096})
	})
	if crsErr != nil {
		t.Fatal(crsErr)
	}
	return crsEng
}

func req(method, uri, body string, hdr ...string) *Request {
	h := http.Header{"Host": {"shop.example"}, "User-Agent": {"Mozilla/5.0 (X11; Linux x86_64) Chrome/131"},
		"Accept": {"text/html,*/*"}, "Accept-Language": {"en-US"}}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Set(hdr[i], hdr[i+1])
	}
	if body != "" {
		h.Set("Content-Length", "1")
	}
	return &Request{Method: method, URI: uri, Proto: "HTTP/1.1", Host: "shop.example", Header: h,
		RemoteIP: "203.0.113.9", Body: []byte(body)}
}

func TestCRSVerdicts(t *testing.T) {
	c := testCRS(t)
	cases := []struct {
		name  string
		r     *Request
		block bool
		rule  int
	}{
		{"benign page", req("GET", "/store?q=red+shoes&page=2", ""), false, 0},
		{"benign json", req("POST", "/store/carts", `{"region_id":"reg_01","items":[{"variant_id":"v1","quantity":2}]}`,
			"Content-Type", "application/json"), false, 0},
		{"sqli query", req("GET", "/products?id=1'%20OR%20'1'='1", ""), true, 942100},
		{"lfi", req("GET", "/download?file=../../../../etc/passwd", ""), true, 930120},
		{"sqli json body", req("POST", "/auth", `{"email":"a@b.c","password":"' or 1=1--"}`,
			"Content-Type", "application/json"), true, 942100},
		{"xss form body", req("POST", "/contact", "msg=<script>alert(document.cookie)</script>",
			"Content-Type", "application/x-www-form-urlencoded"), true, 941100},
	}
	for _, tc := range cases {
		v := c.Evaluate(tc.r)
		if v.Status != StatusEvaluated || v.Engine != CRSEngine || !strings.HasPrefix(v.EngineVersion, "crs/") {
			t.Fatalf("%s: %+v", tc.name, v)
		}
		if v.WouldBlock != tc.block {
			t.Errorf("%s: would_block %v (score %d, rules %v)", tc.name, v.WouldBlock, v.WouldPoints, v.RuleIDs)
		}
		if tc.rule != 0 {
			found := false
			for _, id := range v.RuleIDs {
				found = found || id == tc.rule
				if !isDetectionRule(id, "x") {
					t.Errorf("%s: non-detection rule %d reported", tc.name, id)
				}
			}
			if !found {
				t.Errorf("%s: rule %d not in %v", tc.name, tc.rule, v.RuleIDs)
			}
		}
		if !tc.block && len(v.RuleIDs) != 0 {
			t.Errorf("%s: rules %v on benign request", tc.name, v.RuleIDs)
		}
	}
}

func TestNewCRSValidates(t *testing.T) {
	for _, o := range []CRSOptions{
		{ParanoiaLevel: 0, AnomalyThreshold: 5, BodyLimitBytes: 1},
		{ParanoiaLevel: 5, AnomalyThreshold: 5, BodyLimitBytes: 1},
		{ParanoiaLevel: 1, AnomalyThreshold: 0, BodyLimitBytes: 1},
		{ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitBytes: 2 << 20},
	} {
		if _, err := NewCRS(o); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

func TestIsDetectionRule(t *testing.T) {
	for id, want := range map[int]bool{901100: false, 911100: true, 942100: true, 949110: false, 980170: false} {
		if isDetectionRule(id, "msg") != want {
			t.Errorf("%d", id)
		}
	}
	if isDetectionRule(942100, "") {
		t.Error("rule without message counted")
	}
}

func TestSnapshotRestoresHeaders(t *testing.T) {
	r := httptest.NewRequest("POST", "/cart?x=1", strings.NewReader("abc"))
	r.Host = "shop.example"
	r.Header.Set("User-Agent", "ua")
	s := Snapshot(r, "198.51.100.1")
	if s.URI != "/cart?x=1" || s.Host != "shop.example" || s.Header.Get("Host") != "shop.example" ||
		s.Header.Get("Content-Length") != "3" || s.RemoteIP != "198.51.100.1" {
		t.Fatalf("%+v", s)
	}
	r.Header.Set("User-Agent", "changed")
	if s.Header.Get("User-Agent") != "ua" {
		t.Fatal("snapshot shares the header map")
	}
	g := httptest.NewRequest("GET", "/", nil)
	if Snapshot(g, "x").Header.Get("Content-Length") != "" {
		t.Fatal("GET without body got Content-Length")
	}
}

func TestBodyTap(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader("0123456789"))
	tap := NewBodyTap(r, 4)
	if tap == nil {
		t.Fatal("no tap")
	}
	if b, tr := tap.Bytes(); len(b) != 0 || !tr {
		t.Fatalf("unread body: %q %v", b, tr)
	}
	buf := make([]byte, 3)
	_, _ = r.Body.Read(buf)
	if b, tr := tap.Bytes(); string(b) != "012" || !tr {
		t.Fatalf("partial: %q %v", b, tr)
	}
	rest, _ := io.ReadAll(r.Body)
	if string(rest) != "3456789" {
		t.Fatalf("tap altered the body: %q", rest)
	}
	if b, tr := tap.Bytes(); string(b) != "0123" || !tr {
		t.Fatalf("capped: %q %v", b, tr)
	}

	r2 := httptest.NewRequest("POST", "/", strings.NewReader("ab"))
	tap2 := NewBodyTap(r2, 4)
	_, _ = io.ReadAll(r2.Body)
	if b, tr := tap2.Bytes(); string(b) != "ab" || tr {
		t.Fatalf("complete small body: %q %v", b, tr)
	}
	if NewBodyTap(httptest.NewRequest("GET", "/", nil), 4) != nil {
		t.Fatal("tap on a request without body")
	}
	var nilTap *BodyTap
	if b, tr := nilTap.Bytes(); b != nil || tr {
		t.Fatal("nil tap")
	}
}

type fakeEngine struct {
	delay time.Duration
	panic bool
}

func (f *fakeEngine) Name() string    { return "fake" }
func (f *fakeEngine) Version() string { return "1" }
func (f *fakeEngine) Evaluate(r *Request) Verdict {
	time.Sleep(f.delay)
	if f.panic {
		panic("boom")
	}
	return Verdict{Engine: "fake", Status: StatusEvaluated, WouldBlock: true}
}

func TestPool(t *testing.T) {
	p := NewPool(&fakeEngine{delay: 50 * time.Millisecond}, 1, 1)
	var done atomic.Int64
	ok := 0
	for i := 0; i < 5; i++ {
		if p.Submit(&Request{}, func(Verdict) { done.Add(1) }) {
			ok++
		}
	}
	if ok < 1 || ok > 2 {
		t.Fatalf("accepted %d of 5 with 1 worker and queue 1", ok)
	}
	p.Close()
	if int(done.Load()) != ok {
		t.Fatalf("Close returned with %d of %d done", done.Load(), ok)
	}
	if p.Submit(&Request{}, func(Verdict) {}) {
		t.Fatal("submit after close")
	}
	p.Close() // idempotent

	pp := NewPool(&fakeEngine{panic: true}, 1, 4)
	ch := make(chan Verdict, 1)
	pp.Submit(&Request{}, func(v Verdict) { ch <- v })
	if v := <-ch; v.Status != StatusError || !strings.Contains(v.Error, "boom") {
		t.Fatalf("panicking engine: %+v", v)
	}
	pp.Close()
}
