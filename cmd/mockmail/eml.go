package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"
	"unicode"

	"go.tknz.dev/internal/klarapb"
)

const (
	defaultContentType = "text/plain; charset=utf-8"
	mockMailHost       = "mockmail.local"
)

var (
	headTagRe    = regexp.MustCompile(`(?i)<head\b[^>]*>`)
	htmlTagRe    = regexp.MustCompile(`(?i)<html\b[^>]*>`)
	doctypeTagRe = regexp.MustCompile(`(?i)<!doctype\b[^>]*>`)
	baseTargetRe = regexp.MustCompile(`(?i)<base\b[^>]*\btarget\s*=`)
)

type Address struct {
	Name  string
	Email string
}

func (a Address) Display() string {
	if a.Name == "" {
		return a.Email
	}
	if a.Email == "" {
		return a.Name
	}

	return fmt.Sprintf("%s <%s>", a.Name, a.Email)
}

type Header struct {
	Name  string
	Value string
}

type Attachment struct {
	Filename    string
	ContentType string
	Size        int
}

func (a Attachment) FormattedSize() string {
	return formatBytes(a.Size)
}

type Message struct {
	ID          string
	Filename    string
	Date        time.Time
	ModTime     time.Time
	From        []Address
	To          []Address
	Cc          []Address
	Bcc         []Address
	Subject     string
	MessageID   string
	HTML        string
	Text        string
	Attachments []Attachment
	Headers     []Header
	Raw         string
	Size        int
}

func (m Message) DisplaySubject() string {
	if strings.TrimSpace(m.Subject) == "" {
		return "(no subject)"
	}

	return m.Subject
}

func (m Message) PrimarySender() string {
	if len(m.From) == 0 {
		return "(unknown sender)"
	}

	if m.From[0].Name != "" {
		return m.From[0].Name
	}

	return m.From[0].Email
}

func (m Message) PrimaryRecipient() string {
	all := m.AllRecipients()
	if len(all) == 0 {
		return "(no recipient)"
	}

	first := all[0].Email
	if first == "" {
		first = all[0].Name
	}

	if len(all) > 1 {
		return fmt.Sprintf("%s +%d", first, len(all)-1)
	}

	return first
}

func (m Message) AllRecipients() []Address {
	all := make([]Address, 0, len(m.To)+len(m.Cc)+len(m.Bcc))
	all = append(all, m.To...)
	all = append(all, m.Cc...)
	all = append(all, m.Bcc...)

	return all
}

func (m Message) FromList() string {
	return formatAddressList(m.From)
}

func (m Message) ToList() string {
	return formatAddressList(m.To)
}

func (m Message) CcList() string {
	return formatAddressList(m.Cc)
}

func (m Message) BccList() string {
	return formatAddressList(m.Bcc)
}

func (m Message) HasTo() bool          { return len(m.To) > 0 }
func (m Message) HasCc() bool          { return len(m.Cc) > 0 }
func (m Message) HasBcc() bool         { return len(m.Bcc) > 0 }
func (m Message) HasHTML() bool        { return m.HTML != "" }
func (m Message) HasText() bool        { return m.Text != "" }
func (m Message) HasAttachments() bool { return len(m.Attachments) > 0 }
func (m Message) HeaderCount() int     { return len(m.Headers) }
func (m Message) AttachmentCount() int { return len(m.Attachments) }

func (m Message) FormattedTime() string {
	t := m.EffectiveDate().Local()
	now := time.Now().Local()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04:05")
	}

	return t.Format("Jan 02 15:04")
}

func (m Message) FormattedDateFull() string {
	return m.EffectiveDate().Local().Format("Mon, 02 Jan 2006 15:04:05 MST")
}

func (m Message) FormattedSize() string {
	return formatBytes(m.Size)
}

func (m Message) EffectiveDate() time.Time {
	if !m.Date.IsZero() {
		return m.Date
	}

	return m.ModTime
}

func (m Message) MatchesQuery(q string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return true
	}

	if strings.Contains(strings.ToLower(m.Subject), q) || strings.Contains(strings.ToLower(m.ID), q) {
		return true
	}

	for _, list := range [][]Address{m.From, m.To, m.Cc, m.Bcc} {
		for _, a := range list {
			if strings.Contains(strings.ToLower(a.Email), q) || strings.Contains(strings.ToLower(a.Name), q) {
				return true
			}
		}
	}

	return false
}

func formatAddressList(addrs []Address) string {
	parts := make([]string, 0, len(addrs))
	for _, a := range addrs {
		parts = append(parts, a.Display())
	}

	return strings.Join(parts, ", ")
}

func formatBytes(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
	}
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")

	return strings.TrimSpace(s)
}

func encodeHeaderValue(s string) string {
	s = sanitizeHeaderValue(s)
	for _, r := range s {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return mime.QEncoding.Encode("utf-8", s)
		}
	}

	return s
}

func formatPBAddress(a *klarapb.Address) string {
	addr := mail.Address{
		Name:    sanitizeHeaderValue(a.GetName()),
		Address: sanitizeHeaderValue(a.GetEmail()),
	}

	return addr.String()
}

func formatPBAddressList(addrs []*klarapb.Address) string {
	parts := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == nil {
			continue
		}
		if s := formatPBAddress(a); s != "" {
			parts = append(parts, s)
		}
	}

	return strings.Join(parts, ", ")
}

func normalizeContentType(raw string) string {
	raw = sanitizeHeaderValue(raw)
	if raw == "" {
		return defaultContentType
	}

	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil {
		return raw
	}

	if strings.HasPrefix(mediaType, "text/") {
		if _, ok := params["charset"]; !ok {
			if params == nil {
				params = make(map[string]string)
			}
			params["charset"] = "utf-8"
		}
	}

	formatted := mime.FormatMediaType(mediaType, params)
	if formatted == "" {
		return raw
	}

	return formatted
}

func isTextMediaType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "text/")
	}

	return strings.HasPrefix(mediaType, "text/")
}

func writeQuotedPrintable(w io.Writer, data string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, data); err != nil {
		_ = qp.Close()
		return err
	}

	return qp.Close()
}

func buildEML(id string, now time.Time, req *klarapb.MailSendRequest) ([]byte, error) {
	var buf bytes.Buffer

	writeHeader := func(key, val string) {
		fmt.Fprintf(&buf, "%s: %s\r\n", key, val)
	}

	writeHeader("MIME-Version", "1.0")
	writeHeader("Date", now.UTC().Format(time.RFC1123Z))
	writeHeader("Message-ID", fmt.Sprintf("<%s@%s>", sanitizeHeaderValue(id), mockMailHost))
	writeHeader("From", formatPBAddress(req.GetFrom()))

	if to := formatPBAddressList(req.GetTo()); to != "" {
		writeHeader("To", to)
	}
	if cc := formatPBAddressList(req.GetCc()); cc != "" {
		writeHeader("Cc", cc)
	}
	if bcc := formatPBAddressList(req.GetBcc()); bcc != "" {
		writeHeader("Bcc", bcc)
	}
	if subj := encodeHeaderValue(req.GetSubject()); subj != "" {
		writeHeader("Subject", subj)
	}

	content := req.GetContent()
	switch len(content) {
	case 0:
		writeHeader("Content-Type", defaultContentType)
		buf.WriteString("\r\n")

	case 1:
		ct := normalizeContentType(content[0].GetType())
		writeHeader("Content-Type", ct)
		writeHeader("Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		if err := writeQuotedPrintable(&buf, content[0].GetData()); err != nil {
			return nil, err
		}

	default:
		allText := true
		for _, part := range content {
			if !isTextMediaType(normalizeContentType(part.GetType())) {
				allText = false
				break
			}
		}

		multipartSubType := "multipart/mixed"
		if allText {
			multipartSubType = "multipart/alternative"
		}

		var bodyBuf bytes.Buffer
		mw := multipart.NewWriter(&bodyBuf)
		writeHeader("Content-Type", mime.FormatMediaType(multipartSubType, map[string]string{
			"boundary": mw.Boundary(),
		}))
		buf.WriteString("\r\n")

		for _, part := range content {
			ct := normalizeContentType(part.GetType())
			h := make(textproto.MIMEHeader)
			h.Set("Content-Type", ct)
			h.Set("Content-Transfer-Encoding", "quoted-printable")

			pw, err := mw.CreatePart(h)
			if err != nil {
				return nil, err
			}
			if err := writeQuotedPrintable(pw, part.GetData()); err != nil {
				return nil, err
			}
		}

		if err := mw.Close(); err != nil {
			return nil, err
		}
		buf.Write(bodyBuf.Bytes())
	}

	return buf.Bytes(), nil
}

func parseEML(id, filename string, modTime time.Time, raw []byte) Message {
	m := Message{
		ID:       id,
		Filename: filename,
		ModTime:  modTime,
		Raw:      string(raw),
		Size:     len(raw),
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return m
	}

	m.Headers = parseOrderedHeaders(raw)
	m.Subject = decodeHeader(parsed.Header.Get("Subject"))
	m.MessageID = strings.TrimSpace(parsed.Header.Get("Message-ID"))
	if d, err := parsed.Header.Date(); err == nil {
		m.Date = d
	}

	m.From = parseAddressHeader(parsed.Header, "From")
	m.To = parseAddressHeader(parsed.Header, "To")
	m.Cc = parseAddressHeader(parsed.Header, "Cc")
	m.Bcc = parseAddressHeader(parsed.Header, "Bcc")

	extractBody(parsed.Header.Get("Content-Type"), parsed.Header.Get("Content-Transfer-Encoding"), parsed.Header.Get("Content-Disposition"), parsed.Body, &m)

	return m
}

func decodeHeader(raw string) string {
	if raw == "" {
		return ""
	}

	dec := mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			switch strings.ToLower(charset) {
			case "utf-8", "utf8", "us-ascii", "ascii", "iso-8859-1", "latin1":
				return input, nil
			default:
				return input, nil
			}
		},
	}

	decoded, err := dec.DecodeHeader(raw)
	if err != nil {
		return raw
	}

	return decoded
}

func parseAddressHeader(hdr mail.Header, key string) []Address {
	raw := hdr.Get(key)
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	list, err := hdr.AddressList(key)
	if err != nil {
		// Fall back to raw value if an external .eml has non-strict formatting
		return []Address{{Email: decodeHeader(raw)}}
	}

	out := make([]Address, 0, len(list))
	for _, a := range list {
		out = append(out, Address{
			Name:  decodeHeader(a.Name),
			Email: a.Address,
		})
	}

	return out
}

func parseOrderedHeaders(raw []byte) []Header {
	var headerBlock []byte
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		headerBlock = raw[:idx]
	} else if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		headerBlock = raw[:idx]
	} else {
		headerBlock = raw
	}

	lines := strings.Split(strings.ReplaceAll(string(headerBlock), "\r\n", "\n"), "\n")
	headers := make([]Header, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			headers[len(headers)-1].Value += " " + strings.TrimSpace(line)
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers = append(headers, Header{
			Name:  strings.TrimSpace(name),
			Value: decodeHeader(strings.TrimSpace(val)),
		})
	}

	return headers
}

func decodeTransferEncoding(encoding string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	default:
		return r
	}
}

func extractBody(contentType, transferEncoding, disposition string, body io.Reader, out *Message) {
	if strings.TrimSpace(contentType) == "" {
		contentType = defaultContentType
	}

	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		b, _ := io.ReadAll(decodeTransferEncoding(transferEncoding, body))
		if out.Text == "" {
			out.Text = string(b)
		}
		return
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}

		mr := multipart.NewReader(body, boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}

			extractBody(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				out,
			)
			_ = part.Close()
		}
		return
	}

	decoded, err := io.ReadAll(decodeTransferEncoding(transferEncoding, body))
	if err != nil {
		return
	}

	dispType, dispParams, _ := mime.ParseMediaType(disposition)
	filename := decodeHeader(dispParams["filename"])
	if filename == "" {
		filename = decodeHeader(params["name"])
	}

	isAttachment := strings.EqualFold(dispType, "attachment")
	switch {
	case !isAttachment && mediaType == "text/html" && out.HTML == "":
		out.HTML = strings.ReplaceAll(string(decoded), "\r\n", "\n")
	case !isAttachment && mediaType == "text/plain" && out.Text == "":
		out.Text = strings.ReplaceAll(string(decoded), "\r\n", "\n")
	default:
		if filename == "" {
			filename = mediaType
		}
		out.Attachments = append(out.Attachments, Attachment{
			Filename:    filename,
			ContentType: mediaType,
			Size:        len(decoded),
		})
	}
}

func injectBaseTargetBlank(html string) string {
	if baseTargetRe.MatchString(html) {
		return html
	}

	const baseTag = `<base target="_blank">`
	if loc := headTagRe.FindStringIndex(html); loc != nil {
		return html[:loc[1]] + baseTag + html[loc[1]:]
	}
	if loc := htmlTagRe.FindStringIndex(html); loc != nil {
		return html[:loc[1]] + "<head>" + baseTag + "</head>" + html[loc[1]:]
	}
	if loc := doctypeTagRe.FindStringIndex(html); loc != nil {
		return html[:loc[1]] + baseTag + html[loc[1]:]
	}

	return baseTag + html
}
