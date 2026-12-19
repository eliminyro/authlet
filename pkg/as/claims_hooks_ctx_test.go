package as

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/eliminyro/authlet/pkg/jwt"
	"github.com/eliminyro/authlet/pkg/storage"
	"github.com/eliminyro/authlet/pkg/storage/memstore"
)

// ctxKey is a private type used to thread a sentinel into request contexts
// so the ctx-aware hooks can prove they received the right ctx.
type ctxKey struct{}

// runTokenExchange seeds an auth code and POSTs /token for the given AS,
// returning the tokenResponse. The optional reqCtx is attached to the
// request via Request.WithContext so ctx-aware hooks can observe it.
func runTokenExchange(t *testing.T, a *AS, reqCtx context.Context, scope string) tokenResponse {
	t.Helper()
	cid := registerTestClient(t, a, "https://claude/cb")
	verifier, challenge := pkcePair(t)
	code := seedAuthCodeWithScope(t, a, cid, "https://claude/cb", "https://rs/api", challenge, scope)

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", cid)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", "https://claude/cb")
	form.Set("resource", "https://rs/api")

	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if reqCtx != nil {
		req = req.WithContext(reqCtx)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", w.Code, w.Body.String())
	}
	var resp tokenResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp
}

// TestAdditionalClaimsCtx_ReceivesRequestContext asserts the ctx-aware
// AdditionalClaims hook is invoked with the request context, not a
// background or Setup-scoped one.
func TestAdditionalClaimsCtx_ReceivesRequestContext(t *testing.T) {
	a := newTestAS(t)
	var gotCtx context.Context
	a.cfg.AdditionalClaimsCtx = func(ctx context.Context, _, _, _ string) map[string]any {
		gotCtx = ctx
		return map[string]any{"hello": "world"}
	}

	reqCtx := context.WithValue(context.Background(), ctxKey{}, "sentinel")
	runTokenExchange(t, a, reqCtx, "")
	if gotCtx == nil {
		t.Fatal("AdditionalClaimsCtx was not invoked")
	}
	if v, _ := gotCtx.Value(ctxKey{}).(string); v != "sentinel" {
		t.Fatalf("ctx did not carry request sentinel; got value %q", v)
	}
}

// TestAdditionalClaimsCtx_WinsOverNonCtx asserts that when both AdditionalClaims
// and AdditionalClaimsCtx are set, only the ctx-aware variant fires.
func TestAdditionalClaimsCtx_WinsOverNonCtx(t *testing.T) {
	a := newTestAS(t)
	ctxCalled := false
	nonCtxCalled := false
	a.cfg.AdditionalClaimsCtx = func(context.Context, string, string, string) map[string]any {
		ctxCalled = true
		return nil
	}
	a.cfg.AdditionalClaims = func(string, string, string) map[string]any {
		nonCtxCalled = true
		return nil
	}
	runTokenExchange(t, a, nil, "")
	if !ctxCalled {
		t.Fatal("ctx-aware hook should have been called")
	}
	if nonCtxCalled {
		t.Fatal("non-ctx hook should not have been called when ctx variant is set")
	}
}

// TestAdditionalClaims_NonCtxStillInvokedWhenCtxNil asserts existing
// callers that only set AdditionalClaims continue to work unchanged.
func TestAdditionalClaims_NonCtxStillInvokedWhenCtxNil(t *testing.T) {
	a := newTestAS(t)
	called := false
	a.cfg.AdditionalClaims = func(string, string, string) map[string]any {
		called = true
		return nil
	}
	runTokenExchange(t, a, nil, "")
	if !called {
		t.Fatal("non-ctx hook should be called when ctx variant is nil")
	}
}

// TestIDTokenClaimsCtx_ReceivesRequestContext asserts the ctx-aware
// IDTokenClaims hook is invoked with the request context.
func TestIDTokenClaimsCtx_ReceivesRequestContext(t *testing.T) {
	a := newTestAS(t)
	var gotCtx context.Context
	a.cfg.IDTokenClaimsCtx = func(ctx context.Context, _ string) (string, bool, string, string) {
		gotCtx = ctx
		return "u@example", true, "", ""
	}

	reqCtx := context.WithValue(context.Background(), ctxKey{}, "id-sentinel")
	runTokenExchange(t, a, reqCtx, "openid")
	if gotCtx == nil {
		t.Fatal("IDTokenClaimsCtx was not invoked")
	}
	if v, _ := gotCtx.Value(ctxKey{}).(string); v != "id-sentinel" {
		t.Fatalf("ctx did not carry request sentinel; got value %q", v)
	}
}

// TestIDTokenClaimsCtx_WinsOverNonCtx asserts that when both
// IDTokenClaims and IDTokenClaimsCtx are set, only the ctx-aware
// variant fires.
func TestIDTokenClaimsCtx_WinsOverNonCtx(t *testing.T) {
	a := newTestAS(t)
	ctxCalled := false
	nonCtxCalled := false
	a.cfg.IDTokenClaimsCtx = func(context.Context, string) (string, bool, string, string) {
		ctxCalled = true
		return "", false, "", ""
	}
	a.cfg.IDTokenClaims = func(string) (string, bool, string, string) {
		nonCtxCalled = true
		return "", false, "", ""
	}
	runTokenExchange(t, a, nil, "openid")
	if !ctxCalled {
		t.Fatal("ctx-aware id-token hook should have been called")
	}
	if nonCtxCalled {
		t.Fatal("non-ctx id-token hook should not have been called when ctx variant is set")
	}
}

func postAuthCodeGrant(t *testing.T, a *AS) *httptest.ResponseRecorder {
	t.Helper()
	cid := registerTestClient(t, a, "https://claude/cb")
	verifier, challenge := pkcePair(t)
	code := seedAuthCodeWithScope(t, a, cid, "https://claude/cb", "https://rs/api", challenge, "")
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "client_id": {cid},
		"code_verifier": {verifier}, "redirect_uri": {"https://claude/cb"}, "resource": {"https://rs/api"},
	}
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, req)
	return w
}

func assertServerError(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d body=%s", w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["error"] != "server_error" || body["error_description"] == "" {
		t.Fatalf("unexpected error body: %v", body)
	}
	if strings.Contains(w.Body.String(), "secret hook failure") {
		t.Fatalf("internal error text leaked: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "access_token") {
		t.Fatalf("token issued despite hook failure: %s", w.Body.String())
	}
}

func TestAdditionalClaimsErrCtx_AuthCodeFailureIssuesNoToken(t *testing.T) {
	a := newTestAS(t)
	a.cfg.AdditionalClaimsErrCtx = func(context.Context, string, string, string) (map[string]any, error) {
		return nil, errors.New("secret hook failure")
	}
	assertServerError(t, postAuthCodeGrant(t, a))
}

func TestAdditionalClaimsErrCtx_PanicIsError(t *testing.T) {
	a := newTestAS(t)
	a.cfg.AdditionalClaimsErrCtx = func(context.Context, string, string, string) (map[string]any, error) {
		panic("boom")
	}
	assertServerError(t, postAuthCodeGrant(t, a))
}

func TestAdditionalClaimsErrCtx_RefreshFailureKeepsRefreshToken(t *testing.T) {
	a := newTestAS(t)
	cid := registerTestClient(t, a, "https://claude/cb")
	plain := seedRefresh(t, a, cid, "https://rs/api")
	fail := true
	a.cfg.AdditionalClaimsErrCtx = func(context.Context, string, string, string) (map[string]any, error) {
		if fail {
			return nil, errors.New("secret hook failure")
		}
		return map[string]any{"tenant_id": "t1"}, nil
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, refreshRequest(plain, cid))
	assertServerError(t, w)

	fail = false
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, refreshRequest(plain, cid))
	if w.Code != http.StatusOK {
		t.Fatalf("original refresh token must still work after hook recovers; got %d body=%s", w.Code, w.Body.String())
	}
}

func TestAdditionalClaimsErrCtx_PreferredOverOtherHooks(t *testing.T) {
	a := newTestAS(t)
	var errCalled, ctxCalled, plainCalled bool
	a.cfg.AdditionalClaimsErrCtx = func(context.Context, string, string, string) (map[string]any, error) {
		errCalled = true
		return map[string]any{"k": "v"}, nil
	}
	a.cfg.AdditionalClaimsCtx = func(context.Context, string, string, string) map[string]any {
		ctxCalled = true
		return nil
	}
	a.cfg.AdditionalClaims = func(string, string, string) map[string]any {
		plainCalled = true
		return nil
	}
	runTokenExchange(t, a, nil, "")
	if !errCalled || ctxCalled || plainCalled {
		t.Fatalf("err=%v ctx=%v plain=%v; want only the err hook", errCalled, ctxCalled, plainCalled)
	}
}

// flakySigningKeys fails GetSigner while fail is set, so token signing errors.
type flakySigningKeys struct {
	storage.SigningKeyStore
	fail *bool
}

func (f flakySigningKeys) GetSigner(ctx context.Context) (storage.SigningKey, error) {
	if *f.fail {
		return storage.SigningKey{}, errors.New("signer down")
	}
	return f.SigningKeyStore.GetSigner(ctx)
}

// Catches: signing after the refresh token is rotated, which burns the
// presented refresh token when signing fails.
func TestRefresh_SignFailureKeepsRefreshToken(t *testing.T) {
	a := newTestAS(t)
	cid := registerTestClient(t, a, "https://claude/cb")
	plain := seedRefresh(t, a, cid, "https://rs/api")
	fail := false
	mgr := jwt.NewManager(flakySigningKeys{memstore.New().SigningKeys(), &fail}, make([]byte, 32))
	if err := mgr.Bootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.cfg.KeyManager = mgr
	fail = true

	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, refreshRequest(plain, cid))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("want 500 while signing fails, got %d body=%s", w.Code, w.Body.String())
	}

	fail = false
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, refreshRequest(plain, cid))
	if w.Code != http.StatusOK {
		t.Fatalf("original refresh token must still work once signing recovers; got %d body=%s", w.Code, w.Body.String())
	}
}
