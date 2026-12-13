package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
)

var (
	addr       = flag.String("addr", "localhost:50151", "tcp address to listen on (serves both gRPC and web UI)")
	debug      = flag.Bool("debug", false, "enable debug logs")
	staticDir  = flag.String("static-dir", ".static/mockmail", "directory containing built web UI templates and assets")
	storageDir = flag.String("storage-dir", ".tmp/mockmail", "directory to store .eml files")
)

type responseWriter struct {
	statusCode int
	size       int

	http.ResponseWriter
}

func (w *responseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *responseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.size += n
	return n, err
}

func (w *responseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func _init() {
	zerolog.LevelFieldName = "severity"
	zerolog.TimeFieldFormat = time.RFC3339Nano
	zerolog.SetGlobalLevel(zerolog.InfoLevel)

	if *debug {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
		log.Logger = log.Output(zerolog.ConsoleWriter{
			Out:        os.Stdout,
			TimeFormat: "15:04:05.000000",
		})
	}
}

func newMux(grpcSrv *grpc.Server, web http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
		}

		defer func() {
			if r.URL.Path == "/messages/:version" {
				return
			}

			log.Debug().
				Str("protocol", r.Proto).
				Str("method", r.Method).
				Str("uri", r.URL.RequestURI()).
				Int("status", rw.statusCode).
				Int("response_size", rw.size).
				Dur("latency", time.Since(start)).
				Msg("http request")
		}()

		r = r.WithContext(log.Logger.WithContext(r.Context()))

		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcSrv.ServeHTTP(rw, r)
			return
		}

		web.ServeHTTP(rw, r)
	})
}

func main() {
	flag.Parse()
	_init()

	store, err := NewStore(*storageDir)
	if err != nil {
		log.Fatal().Err(err).Str("storage_dir", *storageDir).Msg("failed to initialise mail store")
	}
	defer func() {
		_ = store.Close()
	}()

	webSrv, err := newWebServer(store, *addr, *staticDir)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to initialise web server")
	}
	defer func() {
		_ = webSrv.Close()
	}()

	grpcSrv := newGrpcServer(store)

	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal().Err(err).Str("addr", *addr).Msg("failed to listen")
	}

	srv := http.Server{
		Handler: newMux(grpcSrv, webSrv.Handler()),
	}
	srv.Protocols = &http.Protocols{}
	srv.Protocols.SetHTTP1(true)
	srv.Protocols.SetUnencryptedHTTP2(true)

	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		log.Info().
			Str("addr", l.Addr().String()).
			Str("url", "http://"+l.Addr().String()).
			Str("storage_dir", store.Dir()).
			Msg("start")

		if err := srv.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatal().Err(err).Msg("server failed")
		}

	case <-sigCh:
		log.Info().Msg("stop")

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Fatal().Err(err).Msg("failed to stop gracefully")
		}
	}
}
