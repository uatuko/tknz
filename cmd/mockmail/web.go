package main

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rs/zerolog"
)

const (
	viewHTML    = "html"
	viewText    = "text"
	viewHeaders = "headers"
	viewRaw     = "raw"

	previewCSP = "default-src 'none'; img-src http: https: data: cid:; style-src 'unsafe-inline' http: https:; font-src http: https: data:; form-action 'none'; frame-ancestors 'self'; sandbox allow-popups allow-popups-to-escape-sandbox"
)

type inboxItemView struct {
	Message

	IsSelected bool
	Href       string
}

type pageData struct {
	Addr              string
	StorageDir        string
	StoreVersion      uint64
	Query             string
	HasQuery          bool
	TotalCount        int
	FilteredCount     int
	HasMessages       bool
	HasFiltered       bool
	Messages          []inboxItemView
	Selected          *Message
	HasSelection      bool
	ExplicitSelection bool
	BackHref          string
	TabHTMLHref       string
	TabTextHref       string
	TabHeadersHref    string
	TabRawHref        string
	MessageHref       string
	IsViewHTML        bool
	IsViewText        bool
	IsViewHeaders     bool
	IsViewRaw         bool
}

type webServer struct {
	addr       string
	store      *Store
	tmpl       *template.Template
	assetsRoot *os.Root
}

func newWebServer(store *Store, addr string, staticDir string) (*webServer, error) {
	tmplPath := filepath.Join(staticDir, "index.html")
	tmpl, err := template.ParseFiles(tmplPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse template %q (run 'npm run build:mockmail' first): %w", tmplPath, err)
	}

	var assetsRoot *os.Root
	assetsDir := filepath.Join(staticDir, "_a")
	if info, err := os.Stat(assetsDir); err == nil && info.IsDir() {
		assetsRoot, err = os.OpenRoot(assetsDir)
		if err != nil {
			return nil, fmt.Errorf("failed to open assets dir %q: %w", assetsDir, err)
		}
	}

	return &webServer{
		addr:       addr,
		store:      store,
		tmpl:       tmpl,
		assetsRoot: assetsRoot,
	}, nil
}

func (s *webServer) Close() error {
	if s.assetsRoot != nil {
		return s.assetsRoot.Close()
	}

	return nil
}

func (s *webServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /messages/:version", s.handleVersion)
	mux.HandleFunc("DELETE /messages", s.handleClear)
	mux.HandleFunc("GET /messages/{id}", s.handleMessage)
	mux.HandleFunc("DELETE /messages/{id}", s.handleDelete)
	mux.HandleFunc("GET /_a/{file}", s.handleAsset)

	return mux
}

func (s *webServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	log := zerolog.Ctx(r.Context())

	all, err := s.store.List()
	if err != nil {
		log.Error().Err(err).Msg("failed to list messages")
		http.Error(w, "failed to list messages", http.StatusInternalServerError)
		return
	}

	query := strings.TrimSpace(r.URL.Query().Get("q"))
	selectedID := strings.TrimSpace(r.URL.Query().Get("id"))
	view := strings.TrimSpace(r.URL.Query().Get("view"))

	filtered := make([]Message, 0, len(all))
	for _, msg := range all {
		if msg.MatchesQuery(query) {
			filtered = append(filtered, msg)
		}
	}

	var selected *Message
	explicitSelection := false
	if selectedID != "" {
		for i := range filtered {
			if filtered[i].ID == selectedID {
				selected = &filtered[i]
				explicitSelection = true
				break
			}
		}
		if selected == nil {
			if msg, err := s.store.Get(selectedID); err == nil {
				selected = &msg
				explicitSelection = true
			}
		}
	}
	if selected == nil && len(filtered) > 0 {
		selected = &filtered[0]
	}

	items := make([]inboxItemView, 0, len(filtered))
	for _, msg := range filtered {
		isSelected := selected != nil && selected.ID == msg.ID
		items = append(items, inboxItemView{
			Message:    msg,
			IsSelected: isSelected,
			Href:       indexURL(msg.ID, query, ""),
		})
	}

	data := pageData{
		Addr:              s.addr,
		StorageDir:        s.store.Dir(),
		StoreVersion:      s.store.Version(),
		Query:             query,
		HasQuery:          query != "",
		TotalCount:        len(all),
		FilteredCount:     len(filtered),
		HasMessages:       len(all) > 0,
		HasFiltered:       len(filtered) > 0,
		Messages:          items,
		Selected:          selected,
		HasSelection:      selected != nil,
		ExplicitSelection: explicitSelection,
		BackHref:          indexURL("", query, ""),
	}

	if selected != nil {
		activeView := resolveView(view, *selected)
		data.IsViewHTML = activeView == viewHTML
		data.IsViewText = activeView == viewText
		data.IsViewHeaders = activeView == viewHeaders
		data.IsViewRaw = activeView == viewRaw

		data.TabHTMLHref = indexURL(selected.ID, query, viewHTML)
		data.TabTextHref = indexURL(selected.ID, query, viewText)
		data.TabHeadersHref = indexURL(selected.ID, query, viewHeaders)
		data.TabRawHref = indexURL(selected.ID, query, viewRaw)

		escapedID := url.PathEscape(selected.ID)
		data.MessageHref = fmt.Sprintf("/messages/%s", escapedID)
	}

	var buf bytes.Buffer
	if err := s.tmpl.Execute(&buf, data); err != nil {
		log.Error().Err(err).Msg("failed to render inbox template")
		http.Error(w, "failed to render page", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

type messageFormat int

const (
	formatNotAcceptable messageFormat = iota
	formatPlain
	formatRFC822
	formatHTML
)

func (s *webServer) handleMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	msg, err := s.store.Get(id)
	if err != nil {
		if errors.Is(err, errNotFound) || errors.Is(err, errInvalidID) {
			http.NotFound(w, r)
			return
		}
		zerolog.Ctx(r.Context()).Error().Err(err).Str("id", id).Msg("failed to load message")
		http.Error(w, "failed to load message", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Accept")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch negotiateMessageFormat(r.Header.Get("Accept"), msg.HasHTML()) {
	case formatHTML:
		body := injectBaseTargetBlank(msg.HTML)
		w.Header().Set("Content-Security-Policy", previewCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))

	case formatRFC822:
		w.Header().Set("Content-Type", "message/rfc822")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", msg.Filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(msg.Raw))

	case formatPlain:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(msg.Raw))

	default:
		http.Error(w, http.StatusText(http.StatusNotAcceptable), http.StatusNotAcceptable)
	}
}

func (s *webServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.Delete(id); err != nil {
		if errors.Is(err, errNotFound) || errors.Is(err, errInvalidID) {
			http.NotFound(w, r)
			return
		}
		zerolog.Ctx(r.Context()).Error().Err(err).Str("id", id).Msg("failed to delete message")
		http.Error(w, "failed to delete message", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *webServer) handleClear(w http.ResponseWriter, r *http.Request) {
	if _, err := s.store.Clear(); err != nil {
		zerolog.Ctx(r.Context()).Error().Err(err).Msg("failed to clear messages")
		http.Error(w, "failed to clear messages", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func negotiateMessageFormat(accept string, hasHTML bool) messageFormat {
	accept = strings.TrimSpace(accept)
	if accept == "" {
		return formatPlain
	}

	var (
		qHTML     = -1.0
		qRFC822   = -1.0
		qPlain    = -1.0
		qWildcard = -1.0
	)

	for part := range strings.SplitSeq(accept, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}

		q := 1.0
		if qStr, ok := params["q"]; ok {
			parsed, err := strconv.ParseFloat(qStr, 64)
			if err != nil || parsed < 0 || parsed > 1 {
				continue
			}
			q = parsed
		}

		switch mediaType {
		case "text/html":
			if q > qHTML {
				qHTML = q
			}
		case "message/rfc822":
			if q > qRFC822 {
				qRFC822 = q
			}
		case "text/plain":
			if q > qPlain {
				qPlain = q
			}
		case "*/*", "text/*":
			if q > qWildcard {
				qWildcard = q
			}
		}
	}

	best := formatNotAcceptable
	bestQ := 0.0

	if qRFC822 > bestQ {
		best = formatRFC822
		bestQ = qRFC822
	}
	if hasHTML && qHTML > bestQ {
		best = formatHTML
		bestQ = qHTML
	}
	if qPlain > bestQ {
		best = formatPlain
		bestQ = qPlain
	}
	if best == formatNotAcceptable && qWildcard > 0 {
		return formatPlain
	}

	return best
}

func (s *webServer) handleVersion(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(strconv.FormatUint(s.store.Version(), 10)))
}

func (s *webServer) handleAsset(w http.ResponseWriter, r *http.Request) {
	if s.assetsRoot == nil {
		http.NotFound(w, r)
		return
	}

	name := r.PathValue("file")
	if !validID(name) {
		http.NotFound(w, r)
		return
	}

	f, err := s.assetsRoot.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func indexURL(id, query, view string) string {
	v := url.Values{}
	if id != "" {
		v.Set("id", id)
	}
	if query != "" {
		v.Set("q", query)
	}
	if view != "" {
		v.Set("view", view)
	}

	encoded := v.Encode()
	if encoded == "" {
		return "/"
	}

	return "/?" + encoded
}

func resolveView(requested string, msg Message) string {
	switch requested {
	case viewHTML:
		if msg.HasHTML() {
			return viewHTML
		}
	case viewText:
		if msg.HasText() {
			return viewText
		}
	case viewHeaders:
		return viewHeaders
	case viewRaw:
		return viewRaw
	}

	if msg.HasHTML() {
		return viewHTML
	}
	if msg.HasText() {
		return viewText
	}

	return viewRaw
}
