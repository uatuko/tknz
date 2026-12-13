package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"go.tknz.dev/internal/db"
	"go.tknz.dev/internal/mail"
	"go.tknz.dev/internal/srv/common"
	"go.tknz.dev/internal/valid"
)

var sendSignUpVerify = mail.SendSignUpVerify

func signUpHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		signUpGetHandler(w, r)
	case http.MethodPost:
		signUpPostHandler(w, r)
	default:
		w.Header().Set("Allow", strings.Join([]string{http.MethodGet, http.MethodPost}, ", "))
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// signUpGetHandler renders the sign-up email verification form. When `code` and `ref` is present (from the email
// verification link), it pre-fills the form without consuming any verification attempts.
func signUpGetHandler(w http.ResponseWriter, r *http.Request) {
	ref := strings.TrimSpace(r.FormValue(refKey))
	code := strings.TrimSpace(r.FormValue(codeKey))

	if ref != "" {
		if code == "" {
			writeError(r.Context(), w, ErrInvalidRequest)
			return
		}

		refOtp, err := db.RetrieveAuthOtp(r.Context(), ref)
		if err != nil {
			if errors.Is(err, db.ErrNotFound) {
				writeError(r.Context(), w, errSignUpOtpInvalid)
				return
			}

			zerolog.Ctx(r.Context()).Error().Err(err).Str("otp", ref).Msg("failed to retrieve otp")
			writeError(r.Context(), w, ErrTemporarilyUnavailable)
			return
		}

		if refOtp.Expired() {
			writeError(r.Context(), w, errSignUpOtpInvalid)
			return
		}

		nonce, err := r.Cookie(nonceCookieName)
		if err != nil {
			if errors.Is(err, http.ErrNoCookie) {
				writeError(r.Context(), w, errSignUpWrongBrowser)
				return
			}

			zerolog.Ctx(r.Context()).Error().Err(err).Msg("failed to read nonce cookie")
			writeError(r.Context(), w, ErrTemporarilyUnavailable)
			return
		}

		otpId, secret, ok := parseNonceCookie(nonce.Value)
		if err = nonce.Valid(); err != nil || !ok || otpId != refOtp.Id() || subtle.ConstantTimeCompare([]byte(secret), []byte(refOtp.Nonce())) != 1 {
			writeError(r.Context(), w, errSignUpWrongBrowser)
			return
		}

		writeSignUpVerifyEmail(r.Context(), w, refOtp, code, false)
		return
	}

	otp := retrieveSignUpOtp(w, r)
	if otp == nil {
		return
	}

	writeSignUpVerifyEmail(r.Context(), w, otp, code, otp.Attempts() > 0)
}

func signUpVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	otp := retrieveSignUpOtp(w, r)
	if otp == nil {
		return
	}

	log := zerolog.Ctx(r.Context()).With().Str("otp", otp.Id()).Logger()
	code := strings.TrimSpace(r.FormValue(codeKey))
	if !isVerifyCode(code, len(otp.VerifyCode())) {
		log.Debug().Msg("invalid sign-up verify code format")
		writeError(r.Context(), w, ErrInvalidRequest)
		return
	}

	attempts, err := otp.Attempt(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("failed to record otp attempt")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	if attempts > otpMaxAttempts {
		log.Info().Int("attempts", attempts).Msg("too many otp attempts")
		deleteNonceCookie(w)
		writeError(r.Context(), w, errSignUpTooManyAttempts)
		return
	}

	if subtle.ConstantTimeCompare([]byte(code), []byte(otp.VerifyCode())) != 1 {
		if attempts >= otpMaxAttempts {
			log.Info().Int("attempts", attempts).Msg("too many otp attempts")
			if err = otp.Expire(r.Context()); err != nil {
				log.Warn().Err(err).Msg("failed to expire otp")
			}

			deleteNonceCookie(w)
			writeError(r.Context(), w, errSignUpTooManyAttempts)
			return
		}

		writeSignUpRedirect(w)
		return
	}

	deleteNonceCookie(w)

	if err = otp.Expire(r.Context()); err != nil {
		if errors.Is(err, db.ErrConflict) {
			log.Info().Msg("otp already expired")
			writeError(r.Context(), w, errSignUpOtpInvalid)
			return
		}

		log.Error().Err(err).Msg("failed to expire otp")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	state, err := db.RetrieveAuthState(r.Context(), otp.State())
	if err != nil {
		log.Error().Err(err).Msg("failed to retrieve state")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	if state.Expired() {
		writeError(r.Context(), w, ErrAccessDenied)
		return
	}

	app, err := db.RetrieveApp(r.Context(), state.AppId())
	if err != nil {
		log.Error().Err(err).Msg("failed to retrieve app")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	attrs := state.Attrs()
	attrs.Login = otp.Login()
	attrs.ProviderId = otp.ProviderId()
	attrs.RpId = app.RpId()
	attrs.RpName = app.RpName()
	attrs.WebAuthnChallenge = db.RandB64Url(webauthnChallengeSize)
	attrs.WebAuthnUserId = db.RandB64Url(webauthnUserIdSize)
	if err = state.SetAttrs(r.Context(), attrs); err != nil {
		log.Error().Err(err).Msg("failed to update state")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	u, err := url.Parse(appSignUpPasskeyPath)
	if err != nil {
		log.Error().Err(err).Msg("failed to parse sign-up passkey path")
		writeError(r.Context(), w, ErrServerError)
		return
	}

	q := u.Query()
	q.Set(challengeKey, state.WebAuthnChallenge())
	q.Set(loginHintKey, state.Login())
	q.Set(rpIdKey, app.RpId())
	q.Set(rpNameKey, app.RpName())
	q.Set(stateKey, state.Id())
	q.Set(uidKey, state.WebAuthnUserId())
	u.RawQuery = q.Encode()

	w.Header().Add("Location", u.String())
	w.WriteHeader(http.StatusFound)
}

// retrieveSignUpOtp returns the pending sign-up OTP identified by the nonce cookie. The nonce cookie binds the
// verification to the browser where sign-up started. If the OTP can't be retrieved, an error response is written and
// nil is returned.
func retrieveSignUpOtp(w http.ResponseWriter, r *http.Request) *db.AuthOtp {
	log := zerolog.Ctx(r.Context())

	nonce, err := r.Cookie(nonceCookieName)
	if err != nil {
		if errors.Is(err, http.ErrNoCookie) {
			writeError(r.Context(), w, errSignUpOtpInvalid)
			return nil
		}

		log.Error().Err(err).Msg("failed to read nonce cookie")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return nil
	}

	otpId, secret, ok := parseNonceCookie(nonce.Value)
	if err = nonce.Valid(); err != nil || !ok {
		log.Info().Err(err).Msg("invalid nonce cookie")
		deleteNonceCookie(w)
		writeError(r.Context(), w, ErrAccessDenied)
		return nil
	}

	otp, err := db.RetrieveAuthOtp(r.Context(), otpId)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			deleteNonceCookie(w)
			writeError(r.Context(), w, ErrAccessDenied)
			return nil
		}

		log.Error().Err(err).Str("otp", otpId).Msg("failed to retrieve otp")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return nil
	}

	if subtle.ConstantTimeCompare([]byte(secret), []byte(otp.Nonce())) != 1 {
		log.Info().Str("otp", otpId).Msg("nonce cookie mismatch")
		deleteNonceCookie(w)
		writeError(r.Context(), w, ErrAccessDenied)
		return nil
	}

	if otp.Expired() {
		deleteNonceCookie(w)
		writeError(r.Context(), w, errSignUpOtpInvalid)
		return nil
	}

	return otp
}

func signUpPostHandler(w http.ResponseWriter, r *http.Request) {
	stateId := r.FormValue(stateKey)
	log := zerolog.Ctx(r.Context()).With().Str(stateKey, stateId).Logger()
	if stateId == "" {
		log.Debug().Msg("empty auth state")
		writeError(r.Context(), w, ErrInvalidRequest)
		return
	}

	if r.FormValue(providerIdKey) == "" {
		log.Debug().Msg("empty provider id")
		writeError(r.Context(), w, ErrInvalidRequest)
		return
	}

	login := r.FormValue(loginHintKey)
	if !valid.Email(login) {
		writePasskeySignUpError(w, r, ErrInvalidLogin)
		return
	}

	p, err := db.RetrieveProvider(r.Context(), r.FormValue(providerIdKey))
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, ErrAccessDenied)
			return
		}

		log.Error().Err(err).Msg("failed to retrieve provider")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	if p.Slug() != db.ProviderSlugPasskey {
		log.Warn().
			Str(providerIdKey, p.Id()).
			Str(slugKey, string(p.Slug())).
			Msg("sign-up attempt blocked")

		writeError(r.Context(), w, ErrAccessDenied)
		return
	}

	state, err := db.RetrieveAuthState(r.Context(), stateId)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(r.Context(), w, ErrAccessDenied)
			return
		}

		log.Error().Err(err).Msg("failed to retrieve state")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	if state.Expired() {
		writeError(r.Context(), w, ErrAccessDenied)
		return
	}

	reqs, err := db.IncrAuthOtpRequests(r.Context(), login, otpRequestsWindow)
	if err != nil {
		log.Error().Err(err).Msg("failed to record otp send")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	if reqs > otpMaxRequests {
		log.Info().Int("count", reqs).Msg("too many otp requests")
		writePasskeySignUpError(w, r, ErrTooManyRequests)
		return
	}

	otp, err := db.NewAuthOtp(r.Context(), otpTtl, db.AuthOtpAttrs{
		Login:      login,
		ProviderId: p.Id(),
		State:      state.Id(),
	})
	if err != nil {
		log.Error().Err(err).Msg("failed to create otp")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	err = sendSignUpVerify(r.Context(), login, otp.VerifyCode(), signUpVerifyUri(otp), otpTtl)
	if err != nil {
		log.Error().Err(err).Msg("failed to send sign-up verify email")
		writeError(r.Context(), w, ErrTemporarilyUnavailable)
		return
	}

	setNonceCookie(w, nonceCookieValue(otp))
	writeSignUpRedirect(w)
}

func nonceCookieValue(otp *db.AuthOtp) string {
	return otp.Id() + "." + otp.Nonce()
}

func parseNonceCookie(val string) (otpId string, secret string, ok bool) {
	otpId, secret, ok = strings.Cut(val, ".")
	if !ok || otpId == "" || secret == "" {
		return "", "", false
	}

	return otpId, secret, true
}

func isVerifyCode(code string, wantLen int) bool {
	if wantLen == 0 || len(code) != wantLen {
		return false
	}

	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}

	return true
}

func signUpVerifyAction() string {
	u, err := url.JoinPath(common.AuthBaseUrl(), signUpVerifyEndpoint)
	if err != nil {
		panic(err)
	}

	return u
}

func signUpVerifyUri(otp *db.AuthOtp) string {
	u, err := url.JoinPath(common.AuthBaseUrl(), signUpEndpoint)
	if err != nil {
		panic(err)
	}

	q := make(url.Values)
	q.Set(codeKey, otp.VerifyCode())
	q.Set(refKey, otp.Id())

	return fmt.Sprintf("%s?%s", u, q.Encode())
}

func writePasskeySignUpError(w http.ResponseWriter, r *http.Request, code errorCode) {
	u, err := url.Parse(appSignUpErrorPath)
	if err != nil {
		log := zerolog.Ctx(r.Context())

		log.Error().Err(err).Msg("failed to parse url")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	q := u.Query()
	q.Set(providerIdKey, r.FormValue(providerIdKey))
	q.Set(stateKey, r.FormValue(stateKey))
	q.Set(errorCodeKey, code.String())
	u.RawQuery = q.Encode()

	w.Header().Add("Location", u.String())
	w.WriteHeader(http.StatusFound)
}

func writeSignUpRedirect(w http.ResponseWriter) {
	w.Header().Set("Location", path.Join(common.AuthPathPrefix(), signUpEndpoint))
	w.WriteHeader(http.StatusSeeOther)
}

func writeSignUpVerifyEmail(ctx context.Context, w http.ResponseWriter, otp *db.AuthOtp, code string, invalidCode bool) {
	ttlMinutes := max(1, int(math.Ceil(time.Until(otp.Exp()).Minutes())))

	data := struct {
		Code         string
		Email        string
		InvalidCode  bool
		TtlMinutes   int
		VerifyAction string
	}{
		Code:         code,
		Email:        otp.Login(),
		InvalidCode:  invalidCode,
		TtlMinutes:   ttlMinutes,
		VerifyAction: signUpVerifyAction(),
	}

	log := zerolog.Ctx(ctx)
	tmpl := signUpVerifyEmailTemplate()

	var buf bytes.Buffer
	err := tmpl.Execute(&buf, data)
	if err != nil {
		log.Error().
			Err(err).
			Str("name", tmpl.Name()).
			Msg("failed to execute template")

		writeError(ctx, w, ErrServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write(buf.Bytes())
}
