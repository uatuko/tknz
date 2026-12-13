package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	authOtpPrefix         = "auth.otp|"
	authOtpRequestsPrefix = "auth.otp-requests|"

	authOtpVerifyCodeLen = 8
)

type AuthOtp struct {
	token
}

// Attempt atomically increments and returns the number of verification attempts.
func (p *AuthOtp) Attempt(ctx context.Context) (int, error) {
	qry := `
		update tokens
		set
			attrs = jsonb_set(attrs, '{attempts}', to_jsonb(coalesce(attrs['attempts']::integer, 0) + 1))
		where id = $1::text
		returning attrs['attempts']::integer;
	`

	var n int
	if err := pg.QueryRow(ctx, qry, p.id).Scan(&n); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, wrapError(err, ErrNotFound)
		}

		return 0, wrapError(err, ErrUnknown)
	}

	attrs := p.Attrs()
	attrs.Attempts = n
	p.attrs = attrs

	return n, nil
}

func (p *AuthOtp) Attempts() int {
	return p.attrs.(AuthOtpAttrs).Attempts
}

func (p *AuthOtp) Attrs() AuthOtpAttrs {
	return p.attrs.(AuthOtpAttrs)
}

func (p *AuthOtp) Id() string {
	return strings.TrimPrefix(p.id, authOtpPrefix)
}

func (p *AuthOtp) Login() string {
	return p.attrs.(AuthOtpAttrs).Login
}

func (p *AuthOtp) Nonce() string {
	return p.attrs.(AuthOtpAttrs).Nonce
}

func (p *AuthOtp) State() string {
	return p.attrs.(AuthOtpAttrs).State
}

func (p *AuthOtp) ProviderId() string {
	return p.attrs.(AuthOtpAttrs).ProviderId
}

func (p *AuthOtp) VerifyCode() string {
	return p.attrs.(AuthOtpAttrs).VerifyCode
}

type AuthOtpAttrs struct {
	Attempts   int    `json:"attempts,omitempty"`
	Login      string `json:"login,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	ProviderId string `json:"provider_id,omitempty"`
	State      string `json:"state,omitempty"`
	VerifyCode string `json:"verify_code,omitempty"`
}

// NewAuthOtp creates a new OTP. If `attrs.VerifyCode` is empty, a random numeric verification code is generated.
// If `attrs.Nonce` is empty, a random nonce is generated.
func NewAuthOtp(ctx context.Context, ttl time.Duration, attrs AuthOtpAttrs) (*AuthOtp, error) {
	if attrs.Nonce == "" {
		attrs.Nonce = rands(26)
	}
	if attrs.VerifyCode == "" {
		attrs.VerifyCode = randDigits(authOtpVerifyCodeLen)
	}

	otp := &AuthOtp{
		token: token{
			attrs: attrs,
			exp:   time.Now().Add(ttl).UTC(),
			id:    authOtpPrefix + rands(26),
		},
	}

	if err := otp.insert(ctx); err != nil {
		return nil, err
	}

	return otp, nil
}

// IncrAuthOtpRequests atomically increments and returns the number of OTPs requested for `login` within a fixed time window.
// The window starts with the first call and the count resets once the window has elapsed.
func IncrAuthOtpRequests(ctx context.Context, login string, window time.Duration) (int, error) {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(login))))
	id := authOtpRequestsPrefix + base64.RawURLEncoding.EncodeToString(h[:])

	now := time.UnixMicro(time.Now().UnixMicro()).UTC()
	qry := `
		insert into tokens as t (
			id,
			exp,
			attrs
		) values (
			$1::text,
			$2::timestamp,
			'{"count": 1}'::jsonb
		)
		on conflict (id) do update
		set
			exp = case when t.exp <= $3::timestamp then excluded.exp else t.exp end,
			attrs = case
				when t.exp <= $3::timestamp then excluded.attrs
				else jsonb_set(t.attrs, '{count}', to_jsonb(coalesce(t.attrs['count']::integer, 0) + 1))
			end
		returning attrs['count']::integer;
	`

	var n int
	if err := pg.QueryRow(ctx, qry, id, now.Add(window), now).Scan(&n); err != nil {
		return 0, wrapError(err, ErrUnknown)
	}

	return n, nil
}

func RetrieveAuthOtp(ctx context.Context, id string) (*AuthOtp, error) {
	otp := &AuthOtp{}

	err := retrieveToken(ctx, authOtpPrefix+id, &otp.token)
	if err != nil {
		return nil, err
	}

	var attrs AuthOtpAttrs
	if otp.token.attrs != nil {
		if err = json.Unmarshal(otp.token.attrs.([]byte), &attrs); err != nil {
			return nil, wrapError(err, ErrUnknown)
		}
	}
	otp.attrs = attrs

	return otp, nil
}

func randDigits(n int) string {
	v, err := rand.Int(rand.Reader, new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf("%0*d", n, v)
}
