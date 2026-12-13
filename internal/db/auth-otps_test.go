package db

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAuthOtpNew(t *testing.T) {
	attrs := AuthOtpAttrs{
		Login: fmt.Sprintf("%s-%s", t.Name(), rands(4)),
	}
	now := time.Now()
	ttl := 5 * time.Second

	otp, err := NewAuthOtp(t.Context(), ttl, attrs)
	require.NoError(t, err)
	require.Equal(t, attrs.Login, otp.Login())
	require.NotEmpty(t, otp.Nonce())
	require.Regexp(t, regexp.MustCompile(`^[0-9]{8}$`), otp.VerifyCode())
	require.Zero(t, otp.Attempts())
	require.LessOrEqual(t, now.Add(ttl), otp.Exp())
	require.NotEmpty(t, otp.Id())
	require.True(t, strings.HasPrefix(otp.id, authOtpPrefix))
	require.False(t, strings.HasPrefix(otp.Id(), authOtpPrefix))

	t.Run("with verify code", func(t *testing.T) {
		attrs := AuthOtpAttrs{
			Login:      fmt.Sprintf("%s-%s", t.Name(), rands(4)),
			Nonce:      rands(26),
			VerifyCode: "012345",
		}

		otp, err := NewAuthOtp(t.Context(), ttl, attrs)
		require.NoError(t, err)
		require.Equal(t, attrs, otp.Attrs())
	})
}

func TestAuthOtpAttempt(t *testing.T) {
	otp, err := NewAuthOtp(t.Context(), 5*time.Second, AuthOtpAttrs{
		Login: fmt.Sprintf("%s-%s", t.Name(), rands(4)),
	})
	require.NoError(t, err)

	for i := 1; i <= 3; i++ {
		n, err := otp.Attempt(t.Context())
		require.NoError(t, err)
		require.Equal(t, i, n)
		require.Equal(t, i, otp.Attempts())
	}

	actual, err := RetrieveAuthOtp(t.Context(), otp.Id())
	require.NoError(t, err)
	require.Equal(t, 3, actual.Attempts())
	require.Equal(t, otp.Attrs(), actual.Attrs())

	t.Run("not found", func(t *testing.T) {
		otp := &AuthOtp{token: token{id: authOtpPrefix + rands(26), attrs: AuthOtpAttrs{}}}

		_, err := otp.Attempt(t.Context())
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestIncrAuthOtpSends(t *testing.T) {
	login := fmt.Sprintf("%s-%s@example.com", t.Name(), rands(4))

	for i := 1; i <= 3; i++ {
		n, err := IncrAuthOtpRequests(t.Context(), login, time.Minute)
		require.NoError(t, err)
		require.Equal(t, i, n)
	}

	t.Run("case insensitive", func(t *testing.T) {
		n, err := IncrAuthOtpRequests(t.Context(), strings.ToUpper(login), time.Minute)
		require.NoError(t, err)
		require.Equal(t, 4, n)
	})

	t.Run("window reset", func(t *testing.T) {
		login := fmt.Sprintf("%s-%s@example.com", t.Name(), rands(4))

		n, err := IncrAuthOtpRequests(t.Context(), login, time.Millisecond)
		require.NoError(t, err)
		require.Equal(t, 1, n)

		time.Sleep(5 * time.Millisecond)

		n, err = IncrAuthOtpRequests(t.Context(), login, time.Minute)
		require.NoError(t, err)
		require.Equal(t, 1, n)

		n, err = IncrAuthOtpRequests(t.Context(), login, time.Minute)
		require.NoError(t, err)
		require.Equal(t, 2, n)
	})
}

func TestAuthOtpRetrieve(t *testing.T) {
	id := authOtpPrefix + rands(26)
	exp := time.UnixMicro(time.Now().Add(5 * time.Second).UnixMicro()).UTC()
	attrs := AuthOtpAttrs{
		Login:      fmt.Sprintf("%s-%s", t.Name(), rands(4)),
		VerifyCode: "123456",
	}

	qry := `
	insert into tokens (
		id,
		exp,
		attrs
	) values (
		$1::text,
		$2::timestamp,
		$3::jsonb
	);
`

	_, err := pg.Exec(t.Context(), qry, id, exp, attrs)
	require.NoError(t, err)

	otp, err := RetrieveAuthOtp(t.Context(), strings.TrimPrefix(id, authOtpPrefix))
	require.NoError(t, err)
	require.Equal(t, id, authOtpPrefix+otp.Id())
	require.Equal(t, exp, otp.Exp())
	require.Equal(t, attrs, otp.Attrs())
}

func TestRandDigits(t *testing.T) {
	for _, n := range []int{1, 6, 8} {
		require.Regexp(t, regexp.MustCompile(fmt.Sprintf(`^[0-9]{%d}$`, n)), randDigits(n))
	}
}
