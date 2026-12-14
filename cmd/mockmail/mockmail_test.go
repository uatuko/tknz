package main

import (
	"context"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"go.tknz.dev/internal/klarapb"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	addr   pipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(addr string) *pipeListener {
	return &pipeListener{
		addr:   pipeAddr(addr),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) DialContext(ctx context.Context, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
}

const fallbackTestTemplate = `<!doctype html><html><body>` +
	`count={{.TotalCount}} filtered={{.FilteredCount}} q={{.Query}}` +
	`{{range .Messages}}[item:{{.ID}}:{{.DisplaySubject}}:{{.PrimaryRecipient}}]{{end}}` +
	`{{if .HasSelection}}` +
	`selected={{.Selected.ID}} from={{.Selected.FromList}} to={{.Selected.ToList}} cc={{.Selected.CcList}} bcc={{.Selected.BccList}} ` +
	`{{if .IsViewHTML}}view=html src={{.MessageHref}}{{end}}` +
	`{{if .IsViewText}}view=text body={{.Selected.Text}}{{end}}` +
	`{{if .IsViewHeaders}}view=headers count={{.Selected.HeaderCount}}{{end}}` +
	`{{if .IsViewRaw}}view=raw raw={{.Selected.Raw}}{{end}}` +
	`{{end}}</body></html>`

func newTestWebServer(t *testing.T, store *Store, addr string) *webServer {
	t.Helper()

	staticPath := filepath.Join("..", "..", ".static", "mockmail")
	if _, err := os.Stat(filepath.Join(staticPath, "index.html")); err == nil {
		ws, err := newWebServer(store, addr, staticPath)
		require.NoError(t, err)
		t.Cleanup(func() { _ = ws.Close() })
		return ws
	}

	tmpl := template.Must(template.New("index.html").Parse(fallbackTestTemplate))
	return &webServer{
		addr:  addr,
		store: store,
		tmpl:  tmpl,
	}
}

func TestBuildAndParseEML(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 15, 30, 0, time.UTC)

	t.Run("single html part with utf8 subject and name", func(t *testing.T) {
		req := &klarapb.MailSendRequest{
			From:    &klarapb.Address{Email: "no-reply@tknz.local", Name: "Felk — Auth"},
			To:      []*klarapb.Address{{Email: "alice@example.com", Name: "Alice"}},
			Subject: "Verify your email — café",
			Content: []*klarapb.Message{
				{
					Type: "text/html",
					Data: `<!doctype html><html><head><title>Verify</title></head><body><p>Code: 12345678</p><a href="http://localhost:8080/auth/sign-up?code=12345678">Verify</a></body></html>`,
				},
			},
		}

		raw, err := buildEML("test-id-1", now, req)
		require.NoError(t, err)

		msg := parseEML("test-id-1", "test-id-1.eml", now, raw)
		assert.Equal(t, "Verify your email — café", msg.Subject)
		assert.Equal(t, "<test-id-1@mockmail.local>", msg.MessageID)
		assert.True(t, msg.Date.Equal(now))
		require.Len(t, msg.From, 1)
		assert.Equal(t, "no-reply@tknz.local", msg.From[0].Email)
		assert.Equal(t, "Felk — Auth", msg.From[0].Name)
		require.Len(t, msg.To, 1)
		assert.Equal(t, "alice@example.com", msg.To[0].Email)
		assert.Equal(t, "Alice", msg.To[0].Name)
		assert.True(t, msg.HasHTML())
		assert.False(t, msg.HasText())
		assert.Contains(t, msg.HTML, "http://localhost:8080/auth/sign-up?code=12345678")
		assert.NotEmpty(t, msg.Headers)
	})

	t.Run("multipart text and html with cc and bcc in one file", func(t *testing.T) {
		req := &klarapb.MailSendRequest{
			From:    &klarapb.Address{Email: "no-reply@tknz.local", Name: "Felk"},
			To:      []*klarapb.Address{{Email: "alice@example.com"}},
			Cc:      []*klarapb.Address{{Email: "bob@example.com", Name: "Bob"}},
			Bcc:     []*klarapb.Address{{Email: "secret1@example.com"}, {Email: "secret2@example.com"}},
			Subject: "Multipart & BCC",
			Content: []*klarapb.Message{
				{Type: "text/plain", Data: "Hello plain text\nLine 2"},
				{Type: "text/html", Data: "<p>Hello <strong>HTML</strong></p>"},
			},
		}

		raw, err := buildEML("test-id-2", now, req)
		require.NoError(t, err)

		msg := parseEML("test-id-2", "test-id-2.eml", now, raw)
		assert.Equal(t, "Multipart & BCC", msg.Subject)
		assert.Equal(t, "Hello plain text\nLine 2", msg.Text)
		assert.Equal(t, "<p>Hello <strong>HTML</strong></p>", msg.HTML)
		require.Len(t, msg.Cc, 1)
		assert.Equal(t, "bob@example.com", msg.Cc[0].Email)
		require.Len(t, msg.Bcc, 2)
		assert.Equal(t, "secret1@example.com", msg.Bcc[0].Email)
		assert.Equal(t, "secret2@example.com", msg.Bcc[1].Email)
		assert.True(t, msg.HasBcc())
	})

	t.Run("empty content and header newline sanitization", func(t *testing.T) {
		req := &klarapb.MailSendRequest{
			From:    &klarapb.Address{Email: "sender@tknz.local", Name: "Bad\r\nBcc: evil@example.com"},
			Bcc:     []*klarapb.Address{{Email: "only-bcc@example.com"}},
			Subject: "Line1\r\nInjected: yes",
		}

		raw, err := buildEML("test-id-3", now, req)
		require.NoError(t, err)

		msg := parseEML("test-id-3", "test-id-3.eml", now, raw)
		assert.Equal(t, "Line1Injected: yes", msg.Subject)
		for _, h := range msg.Headers {
			assert.NotEqual(t, "Injected", h.Name)
		}
		assert.Equal(t, "only-bcc@example.com", msg.PrimaryRecipient())
	})
}

func TestInjectBaseTargetBlank(t *testing.T) {
	t.Run("with head tag", func(t *testing.T) {
		in := `<!doctype html><html><head><title>Hi</title></head><body><a href="http://localhost:8080">Go</a></body></html>`
		out := injectBaseTargetBlank(in)
		assert.Equal(t, `<!doctype html><html><head><base target="_blank"><title>Hi</title></head><body><a href="http://localhost:8080">Go</a></body></html>`, out)
	})

	t.Run("without head tag", func(t *testing.T) {
		in := `<p><a href="http://localhost:8080">Go</a></p>`
		out := injectBaseTargetBlank(in)
		assert.Equal(t, `<base target="_blank"><p><a href="http://localhost:8080">Go</a></p>`, out)
	})

	t.Run("existing base target preserved", func(t *testing.T) {
		in := `<head><base target="_top"></head>`
		assert.Equal(t, in, injectBaseTargetBlank(in))
	})
}

func TestStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	// Non-.eml files should be ignored by List and untouched by Clear
	keepFile := filepath.Join(dir, "README.txt")
	require.NoError(t, os.WriteFile(keepFile, []byte("keep"), 0o640))

	// Save two emails with lexicographically ordered UUIDv7 IDs
	t1 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 13, 10, 5, 0, 0, time.UTC)

	id1, err := store.NewID()
	require.NoError(t, err)
	require.Len(t, id1, 26)

	id2, err := store.NewID()
	require.NoError(t, err)
	require.Len(t, id2, 26)
	assert.Less(t, id1, id2)

	eml1, err := buildEML(id1, t1, &klarapb.MailSendRequest{
		From:    &klarapb.Address{Email: "a@tknz.local"},
		To:      []*klarapb.Address{{Email: "u1@example.com"}},
		Subject: "First",
	})
	require.NoError(t, err)
	require.NoError(t, store.Save(id1, eml1))

	eml2, err := buildEML(id2, t2, &klarapb.MailSendRequest{
		From:    &klarapb.Address{Email: "a@tknz.local"},
		To:      []*klarapb.Address{{Email: "u2@example.com"}},
		Subject: "Second",
	})
	require.NoError(t, err)
	require.NoError(t, store.Save(id2, eml2))

	msgs, err := store.List()
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	assert.Equal(t, id2, msgs[0].ID)
	assert.Equal(t, id1, msgs[1].ID)

	// Path traversal rejected
	_, err = store.Get("../etc/passwd")
	assert.ErrorIs(t, err, errInvalidID)
	assert.ErrorIs(t, store.Delete(".."), errInvalidID)
	assert.ErrorIs(t, store.Save(".hidden", []byte("x")), errInvalidID)

	// Delete one
	require.NoError(t, store.Delete(id1))
	_, err = store.Get(id1)
	assert.ErrorIs(t, err, errNotFound)

	// Clear remaining
	deleted, err := store.Clear()
	require.NoError(t, err)
	assert.Equal(t, 1, deleted)

	msgs, err = store.List()
	require.NoError(t, err)
	assert.Empty(t, msgs)

	// Non-.eml file still intact
	_, err = os.Stat(keepFile)
	assert.NoError(t, err)
}

func TestGRPCAndWebEndToEnd(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	require.NoError(t, err)
	defer func() { _ = store.Close() }()

	l := newPipeListener("localhost:50151")
	defer func() { _ = l.Close() }()

	addr := l.Addr().String()
	webSrv := newTestWebServer(t, store, addr)
	grpcSrv := newGrpcServer(store)

	srv := &http.Server{
		Handler: newMux(grpcSrv, webSrv.Handler()),
	}
	srv.Protocols = &http.Protocols{}
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetUnencryptedHTTP2(true)

	go func() {
		_ = srv.Serve(l)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	conn, err := grpc.NewClient(
		"passthrough:///"+addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(l.DialContext),
	)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	httpTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return l.DialContext(ctx, address)
		},
	}
	t.Cleanup(httpTransport.CloseIdleConnections)

	httpClient := &http.Client{
		Transport: httpTransport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	readVersion := func() string {
		t.Helper()
		resp, err := httpClient.Get("http://" + addr + "/messages/:version")
		require.NoError(t, err)
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		return strings.TrimSpace(string(b))
	}

	client := klarapb.NewMailClient(conn)

	// Validation error cases
	_, err = client.Send(t.Context(), &klarapb.MailSendRequest{
		To: []*klarapb.Address{{Email: "alice@example.com"}},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = client.Send(t.Context(), &klarapb.MailSendRequest{
		From: &klarapb.Address{Email: "not-an-email"},
		To:   []*klarapb.Address{{Email: "alice@example.com"}},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = client.Send(t.Context(), &klarapb.MailSendRequest{
		From: &klarapb.Address{Email: "no-reply@tknz.local"},
	})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	baseURL := "http://" + addr
	assert.Equal(t, "0", readVersion())

	// Send sign-up verification email
	_, err = client.Send(t.Context(), &klarapb.MailSendRequest{
		From:    &klarapb.Address{Email: "no-reply@tknz.local", Name: "Felk"},
		To:      []*klarapb.Address{{Email: "alice@example.com"}},
		Subject: "Verify your email for Felk",
		Content: []*klarapb.Message{
			{
				Type: "text/html",
				Data: `<!doctype html><html><head><title>Verify</title></head><body><p>12345678</p><a href="http://localhost:8080/auth/sign-up?code=12345678">Verify your email</a></body></html>`,
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "1", readVersion())

	// Send a BCC-only email with multiple BCC recipients and verify only ONE .eml file is created for it
	_, err = client.Send(t.Context(), &klarapb.MailSendRequest{
		From:    &klarapb.Address{Email: "no-reply@tknz.local"},
		Bcc:     []*klarapb.Address{{Email: "bcc1@example.com"}, {Email: "bcc2@example.com"}},
		Subject: "Secret broadcast",
		Content: []*klarapb.Message{
			{Type: "text/plain", Data: "Plain text secret"},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "2", readVersion())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "expected 2 flat .eml files (including single file for multi-BCC)")
	for _, e := range entries {
		assert.True(t, strings.HasSuffix(e.Name(), ".eml"))
	}

	msgs, err := store.List()
	require.NoError(t, err)
	require.Len(t, msgs, 2)

	var verifyMsg, bccMsg Message
	for _, m := range msgs {
		if m.Subject == "Verify your email for Felk" {
			verifyMsg = m
		} else {
			bccMsg = m
		}
	}
	require.NotEmpty(t, verifyMsg.ID)
	require.NotEmpty(t, bccMsg.ID)

	// Test inbox page and all views (HTML, text, headers, raw)
	for _, u := range []string{
		baseURL + "/",
		baseURL + "/?q=alice@example.com",
		baseURL + "/?id=" + url.QueryEscape(verifyMsg.ID) + "&view=html",
		baseURL + "/?id=" + url.QueryEscape(verifyMsg.ID) + "&view=headers",
		baseURL + "/?id=" + url.QueryEscape(verifyMsg.ID) + "&view=raw",
		baseURL + "/?id=" + url.QueryEscape(bccMsg.ID) + "&view=text",
	} {
		resp, err := httpClient.Get(u)
		require.NoError(t, err, u)
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode, u)
		assert.NotEmpty(t, body, u)
	}

	// Verify filtered inbox shows alice's mail and excludes bcc mail
	resp, err := httpClient.Get(baseURL + "/?q=alice")
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Contains(t, string(body), "Verify your email for Felk")
	assert.NotContains(t, string(body), "Secret broadcast")

	// Verify GET /messages/{id} with Accept: text/html returns sandboxed HTML preview
	htmlReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/messages/"+url.PathEscape(verifyMsg.ID), nil)
	require.NoError(t, err)
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	resp, err = httpClient.Do(htmlReq)
	require.NoError(t, err)
	htmlBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/html; charset=utf-8", resp.Header.Get("Content-Type"))
	assert.Equal(t, "Accept", resp.Header.Get("Vary"))
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "default-src 'none'")
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "form-action 'none'")
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "sandbox allow-popups")
	assert.Contains(t, string(htmlBody), `<base target="_blank">`)
	assert.Contains(t, string(htmlBody), "http://localhost:8080/auth/sign-up?code=12345678")

	// Verify strict Accept: text/html on a plain-text-only email returns 406, while browser Accept (*/* fallback) returns text/plain
	strictHTMLReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/messages/"+url.PathEscape(bccMsg.ID), nil)
	require.NoError(t, err)
	strictHTMLReq.Header.Set("Accept", "text/html")
	resp, err = httpClient.Do(strictHTMLReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotAcceptable, resp.StatusCode)

	browserPlainReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/messages/"+url.PathEscape(bccMsg.ID), nil)
	require.NoError(t, err)
	browserPlainReq.Header.Set("Accept", "text/html, */*;q=0.8")
	resp, err = httpClient.Do(browserPlainReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))

	// Verify dropped /:html endpoint returns 404
	resp, err = httpClient.Get(baseURL + "/messages/" + url.PathEscape(verifyMsg.ID) + "/:html")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Verify REST GET /messages/{id} inline vs Accept: message/rfc822 download
	resp, err = httpClient.Get(baseURL + "/messages/" + url.PathEscape(bccMsg.ID))
	require.NoError(t, err)
	inlineBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
	assert.Empty(t, resp.Header.Get("Content-Disposition"))
	assert.Equal(t, "Accept", resp.Header.Get("Vary"))
	assert.Contains(t, string(inlineBody), "bcc1@example.com")

	dlReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/messages/"+url.PathEscape(bccMsg.ID), nil)
	require.NoError(t, err)
	dlReq.Header.Set("Accept", "message/rfc822, */*;q=0.8")
	resp, err = httpClient.Do(dlReq)
	require.NoError(t, err)
	rawBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "message/rfc822", resp.Header.Get("Content-Type"))
	assert.Contains(t, resp.Header.Get("Content-Disposition"), bccMsg.Filename)
	assert.Equal(t, "Accept", resp.Header.Get("Vary"))
	assert.Contains(t, string(rawBody), "bcc1@example.com")
	assert.Contains(t, string(rawBody), "bcc2@example.com")

	qZeroReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/messages/"+url.PathEscape(bccMsg.ID), nil)
	require.NoError(t, err)
	qZeroReq.Header.Set("Accept", "message/rfc822;q=0")
	resp, err = httpClient.Do(qZeroReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotAcceptable, resp.StatusCode)

	// Verify POST delete/clear endpoints are dropped
	resp, err = httpClient.PostForm(baseURL+"/messages/"+url.PathEscape(verifyMsg.ID)+"/delete", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	resp, err = httpClient.PostForm(baseURL+"/messages/clear", nil)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)

	// Verify REST DELETE /messages/{id} bumps version
	delReq, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, baseURL+"/messages/"+url.PathEscape(verifyMsg.ID), nil)
	require.NoError(t, err)
	resp, err = httpClient.Do(delReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Equal(t, "3", readVersion())

	// Second delete returns 404
	delReq2, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, baseURL+"/messages/"+url.PathEscape(verifyMsg.ID), nil)
	require.NoError(t, err)
	resp, err = httpClient.Do(delReq2)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	msgs, err = store.List()
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	assert.Equal(t, bccMsg.ID, msgs[0].ID)

	// Verify REST DELETE /messages clears all and bumps version
	clearReq, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, baseURL+"/messages", nil)
	require.NoError(t, err)
	resp, err = httpClient.Do(clearReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Equal(t, "4", readVersion())

	msgs, err = store.List()
	require.NoError(t, err)
	assert.Empty(t, msgs)
}
