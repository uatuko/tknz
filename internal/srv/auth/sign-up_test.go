//go:build test

package auth

import (
	"context"
	"crypto/rand"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.tknz.dev/internal/db"
)

func TestMain(m *testing.M) {
	if err := db.Setup(); err != nil {
		log.Fatalf("failed to setup database: %v", err)
	}

	// Stub templates, the real ones are built from `tmpl/` and aren't available to tests
	errorTmpl = template.Must(template.New("error").Parse(`{{.ErrorDescription}}`))
	signUpVerifyEmailTmpl = template.Must(template.New("verify-email").Parse(
		`code={{.Code}} invalid={{.InvalidCode}} email={{.Email}} ttl={{.TtlMinutes}} action={{.VerifyAction}}`,
	))

	code := m.Run()
	db.Teardown()

	os.Exit(code)
}

func newSignUpOtp(t *testing.T, stateId string) *db.AuthOtp {
	t.Helper()

	otp, err := db.NewAuthOtp(t.Context(), otpTtl, db.AuthOtpAttrs{
		Login: testLogin(t),
		State: stateId,
	})
	require.NoError(t, err)

	return otp
}

// testLogin returns a unique, valid email address for the test.
func testLogin(t *testing.T) string {
	b := make([]byte, 4)
	rand.Read(b)

	return fmt.Sprintf("%s-%x@example.com", strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")), b)
}

func nonceCookie(otp *db.AuthOtp) *http.Cookie {
	return &http.Cookie{Name: nonceCookieName, Value: nonceCookieValue(otp)}
}

func verifyRequest(otp *db.AuthOtp, code string) *http.Request {
	form := url.Values{codeKey: {code}}
	r := httptest.NewRequest(http.MethodPost, signUpVerifyEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if otp != nil {
		r.AddCookie(nonceCookie(otp))
	}

	return r
}

func wrongCode(otp *db.AuthOtp) string {
	if otp.Code() == "00000000" {
		return "11111111"
	}

	return "00000000"
}

func TestSignUpVerifyGet(t *testing.T) {
	t.Run("method not allowed", func(t *testing.T) {
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, httptest.NewRequest(http.MethodPut, signUpVerifyEndpoint, nil))

		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
		assert.Equal(t, "GET, POST", w.Header().Get("Allow"))
	})

	t.Run("no cookie with unknown ref", func(t *testing.T) {
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint+"?"+codeKey+"=12345678&"+refKey+"=unknown", nil))

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, w.Body.String())
	})

	t.Run("pre-fills code without consuming attempts", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(), nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "code="+otp.Code())
		assert.Contains(t, w.Body.String(), "invalid=false")
		assert.Contains(t, w.Body.String(), "action="+signUpVerifyAction())

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Zero(t, actual.Attempts())
		assert.False(t, actual.Expired())
	})

	t.Run("expired otp", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		require.NoError(t, otp.Expire(t.Context()))

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(), nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, w.Body.String())
	})

	t.Run("mismatched ref returns wrong browser", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		otherOtp := newSignUpOtp(t, "")

		r := httptest.NewRequest(
			http.MethodGet,
			signUpVerifyEndpoint+"?"+codeKey+"="+otherOtp.Code()+"&"+refKey+"="+otherOtp.Id(),
			nil,
		)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpWrongBrowser.ErrorDescription, w.Body.String())
		assert.Empty(t, w.Result().Cookies())

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Zero(t, actual.Attempts())
	})

	t.Run("matching ref pre-fills code", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		r := httptest.NewRequest(
			http.MethodGet,
			signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(),
			nil,
		)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "code="+otp.Code())
	})

	t.Run("used or expired link without cookie returns expired", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		require.NoError(t, otp.Expire(t.Context()))

		r := httptest.NewRequest(
			http.MethodGet,
			signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(),
			nil,
		)
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, w.Body.String())
	})

	t.Run("active link without cookie returns wrong browser", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		r := httptest.NewRequest(
			http.MethodGet,
			signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(),
			nil,
		)
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpWrongBrowser.ErrorDescription, w.Body.String())
	})

	t.Run("no cookie without code returns expired", func(t *testing.T) {
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint, nil))

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, w.Body.String())
	})

	t.Run("mismatched nonce secret rejected", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint, nil)
		r.AddCookie(&http.Cookie{Name: nonceCookieName, Value: otp.Id() + ".wrongsecret"})
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.NotEqual(t, errSignUpWrongBrowser.ErrorDescription, w.Body.String())
	})

	t.Run("computes remaining ttl minutes", func(t *testing.T) {
		otp, err := db.NewAuthOtp(t.Context(), 3*time.Minute, db.AuthOtpAttrs{
			Login: testLogin(t),
		})
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint, nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "ttl=3")
	})

	t.Run("renders empty form without code", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint, nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "code= ")
		assert.Contains(t, w.Body.String(), "invalid=false")
		assert.Contains(t, w.Body.String(), "email="+otp.Login())

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Zero(t, actual.Attempts())
		assert.False(t, actual.Expired())
	})

	t.Run("shows invalid code error after failed attempt", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		_, err := otp.Attempt(t.Context())
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint, nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "invalid=true")
		assert.Contains(t, w.Body.String(), "code= ")

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Equal(t, 1, actual.Attempts())
	})

	t.Run("ignores invalid code error when code is pre-filled", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		_, err := otp.Attempt(t.Context())
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(), nil)
		r.AddCookie(nonceCookie(otp))
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusOK, w.Code)
		assert.Contains(t, w.Body.String(), "invalid=false")
		assert.Contains(t, w.Body.String(), "code="+otp.Code())
	})
}

func TestSignUpVerifyPost(t *testing.T) {
	// `db.TouchApp` derives a slug from the test name, which can't be a subtest name
	app := db.TouchApp(t)

	t.Run("no cookie", func(t *testing.T) {
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(nil, "12345678"))

		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, w.Body.String())
	})

	t.Run("unknown otp", func(t *testing.T) {
		r := verifyRequest(nil, "12345678")
		r.AddCookie(&http.Cookie{Name: nonceCookieName, Value: db.RandB64Url(16) + "." + db.RandB64Url(16)})
		w := httptest.NewRecorder()
		signUpVerifyHandler(w, r)

		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("malformed code does not consume attempt", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		for _, bad := range []string{"", "1234", "abcdefgh"} {
			w := httptest.NewRecorder()
			signUpVerifyHandler(w, verifyRequest(otp, bad))
			assert.Equal(t, http.StatusBadRequest, w.Code, "code=%q", bad)
		}

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Zero(t, actual.Attempts())
	})

	t.Run("invalid code", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		w := httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, wrongCode(otp)))

		assert.Equal(t, http.StatusSeeOther, w.Code)
		assert.Equal(t, "/auth/sign-up/verify", w.Header().Get("Location"))
		assert.Empty(t, w.Result().Cookies())

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Equal(t, 1, actual.Attempts())

		r := httptest.NewRequest(http.MethodGet, w.Header().Get("Location"), nil)
		r.AddCookie(nonceCookie(otp))
		gw := httptest.NewRecorder()
		signUpVerifyHandler(gw, r)

		assert.Equal(t, http.StatusOK, gw.Code)
		assert.Contains(t, gw.Body.String(), "invalid=true")
		assert.Contains(t, gw.Body.String(), "code= ")

		actual, err = db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.Equal(t, 1, actual.Attempts())
	})

	t.Run("too many attempts", func(t *testing.T) {
		otp := newSignUpOtp(t, "")

		for i := 1; i < otpMaxAttempts; i++ {
			w := httptest.NewRecorder()
			signUpVerifyHandler(w, verifyRequest(otp, wrongCode(otp)))
			require.Equal(t, http.StatusSeeOther, w.Code, "attempt %d", i)
			require.Equal(t, "/auth/sign-up/verify", w.Header().Get("Location"), "attempt %d", i)
		}

		w := httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, wrongCode(otp)))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpTooManyAttempts.ErrorDescription, w.Body.String())

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.True(t, actual.Expired())

		// Correct code is rejected once locked out
		w = httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, otp.Code()))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	})

	t.Run("correct code after max attempts", func(t *testing.T) {
		otp := newSignUpOtp(t, "")
		for i := 0; i < otpMaxAttempts; i++ {
			_, err := otp.Attempt(t.Context())
			require.NoError(t, err)
		}

		w := httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, otp.Code()))
		assert.Equal(t, http.StatusUnauthorized, w.Code)
		assert.Equal(t, errSignUpTooManyAttempts.ErrorDescription, w.Body.String())
	})

	t.Run("success", func(t *testing.T) {
		state, err := db.NewAuthState(t.Context(), stateTtl, db.AuthStateAttrs{AppId: app.Id()})
		require.NoError(t, err)

		otp := newSignUpOtp(t, state.Id())

		// Last allowed attempt still succeeds
		for i := 1; i < otpMaxAttempts; i++ {
			_, err := otp.Attempt(t.Context())
			require.NoError(t, err)
		}

		w := httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, " "+otp.Code()+" "))
		require.Equal(t, http.StatusFound, w.Code)

		loc, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		assert.Equal(t, appSignUpPasskeyPath, loc.Path)
		assert.Equal(t, state.Id(), loc.Query().Get(stateKey))
		assert.Equal(t, otp.Login(), loc.Query().Get(loginHintKey))
		assert.NotEmpty(t, loc.Query().Get(challengeKey))

		cookies := w.Result().Cookies()
		require.Len(t, cookies, 1)
		assert.Equal(t, nonceCookieName, cookies[0].Name)
		assert.Equal(t, -1, cookies[0].MaxAge)

		actual, err := db.RetrieveAuthOtp(t.Context(), otp.Id())
		require.NoError(t, err)
		assert.True(t, actual.Expired())

		// OTP can't be reused
		w = httptest.NewRecorder()
		signUpVerifyHandler(w, verifyRequest(otp, otp.Code()))
		assert.Equal(t, http.StatusUnauthorized, w.Code)

		// Re-opening the email verification link after use shows expired/already-used, not wrong-browser
		lr := httptest.NewRequest(
			http.MethodGet,
			signUpVerifyEndpoint+"?"+codeKey+"="+otp.Code()+"&"+refKey+"="+otp.Id(),
			nil,
		)
		lw := httptest.NewRecorder()
		signUpVerifyHandler(lw, lr)
		assert.Equal(t, http.StatusUnauthorized, lw.Code)
		assert.Equal(t, errSignUpOtpInvalid.ErrorDescription, lw.Body.String())
	})

	t.Run("concurrent verify", func(t *testing.T) {
		state, err := db.NewAuthState(t.Context(), stateTtl, db.AuthStateAttrs{AppId: app.Id()})
		require.NoError(t, err)

		otp := newSignUpOtp(t, state.Id())

		const n = 5
		statuses := make([]int, n)
		start := make(chan struct{})
		var wg sync.WaitGroup

		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				w := httptest.NewRecorder()
				signUpVerifyHandler(w, verifyRequest(otp, otp.Code()))
				statuses[i] = w.Code
			}()
		}

		close(start)
		wg.Wait()

		var found, unauthorized int
		for _, status := range statuses {
			assert.NotEqual(t, http.StatusServiceUnavailable, status)
			switch status {
			case http.StatusFound:
				found++
			case http.StatusUnauthorized:
				unauthorized++
			default:
				t.Fatalf("unexpected status code: %d", status)
			}
		}

		assert.Equal(t, 1, found)
		assert.Equal(t, n-1, unauthorized)
	})
}

func TestSignUpMethodNotAllowed(t *testing.T) {
	w := httptest.NewRecorder()
	signUpHandler(w, httptest.NewRequest(http.MethodGet, signUpEndpoint, nil))

	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	assert.Equal(t, http.MethodPost, w.Header().Get("Allow"))
}

func TestSignUpPost(t *testing.T) {
	app := db.TouchApp(t)

	var provider *db.Provider
	pvs, err := db.ListProviders(t.Context(), app.Id())
	require.NoError(t, err)
	for _, p := range pvs {
		if p.Slug() == db.ProviderSlugPasskey {
			provider = &p
			break
		}
	}
	if provider == nil {
		provider, err = db.NewProvider(t.Context(), app.Id(), db.ProviderSlugPasskey, db.ProviderAttrs{})
		require.NoError(t, err)
	}

	state, err := db.NewAuthState(t.Context(), stateTtl, db.AuthStateAttrs{AppId: app.Id()})
	require.NoError(t, err)

	origSend := sendSignUpVerify
	t.Cleanup(func() {
		sendSignUpVerify = origSend
	})

	var sentEmail, sentCode, sentLink string
	sendSignUpVerify = func(_ context.Context, toEmail string, code string, link string, _ time.Duration) error {
		sentEmail = toEmail
		sentCode = code
		sentLink = link
		return nil
	}

	login := testLogin(t)
	form := url.Values{
		loginHintKey:  {login},
		providerIdKey: {provider.Id()},
		stateKey:      {state.Id()},
	}
	r := httptest.NewRequest(http.MethodPost, signUpEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	signUpHandler(w, r)

	require.Equal(t, http.StatusSeeOther, w.Code)
	assert.Equal(t, "/auth/sign-up/verify", w.Header().Get("Location"))
	assert.Equal(t, login, sentEmail)
	assert.NotEmpty(t, sentCode)

	cookies := w.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, nonceCookieName, cookies[0].Name)
	assert.NotEmpty(t, cookies[0].Value)

	otpId, secret, ok := parseNonceCookie(cookies[0].Value)
	require.True(t, ok)

	linkUrl, err := url.Parse(sentLink)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(linkUrl.Path, signUpVerifyEndpoint))
	assert.Equal(t, sentCode, linkUrl.Query().Get(codeKey))
	assert.Equal(t, otpId, linkUrl.Query().Get(refKey))
	assert.NotContains(t, sentLink, secret)

	gr := httptest.NewRequest(http.MethodGet, w.Header().Get("Location"), nil)
	gr.AddCookie(cookies[0])
	gw := httptest.NewRecorder()
	signUpVerifyHandler(gw, gr)

	require.Equal(t, http.StatusOK, gw.Code)
	assert.Contains(t, gw.Body.String(), "email="+login)
	assert.Contains(t, gw.Body.String(), "code= ")
	assert.Contains(t, gw.Body.String(), "invalid=false")

	actual, err := db.RetrieveAuthOtp(t.Context(), otpId)
	require.NoError(t, err)
	assert.Zero(t, actual.Attempts())
}

func TestSignUpPostTooManyRequests(t *testing.T) {
	app := db.TouchApp(t)

	var provider *db.Provider
	pvs, err := db.ListProviders(t.Context(), app.Id())
	require.NoError(t, err)
	for _, p := range pvs {
		if p.Slug() == db.ProviderSlugPasskey {
			provider = &p
			break
		}
	}
	if provider == nil {
		provider, err = db.NewProvider(t.Context(), app.Id(), db.ProviderSlugPasskey, db.ProviderAttrs{})
		require.NoError(t, err)
	}

	state, err := db.NewAuthState(t.Context(), stateTtl, db.AuthStateAttrs{AppId: app.Id()})
	require.NoError(t, err)

	login := testLogin(t)
	for i := 0; i < otpMaxRequests; i++ {
		_, err := db.IncrAuthOtpRequests(t.Context(), login, time.Minute)
		require.NoError(t, err)
	}

	form := url.Values{
		loginHintKey:  {login},
		providerIdKey: {provider.Id()},
		stateKey:      {state.Id()},
	}
	r := httptest.NewRequest(http.MethodPost, signUpEndpoint, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	signUpHandler(w, r)

	require.Equal(t, http.StatusFound, w.Code)

	loc, err := url.Parse(w.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, appSignUpErrorPath, loc.Path)
	assert.Equal(t, ErrTooManyRequests.String(), loc.Query().Get(errorCodeKey))
	assert.Empty(t, w.Result().Cookies())
}
