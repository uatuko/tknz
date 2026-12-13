package main

import (
	"context"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.tknz.dev/internal/klarapb"
)

type mailServer struct {
	klarapb.UnimplementedMailServer

	store *Store
}

func newGrpcServer(store *Store) *grpc.Server {
	s := grpc.NewServer(
		grpc.ChainUnaryInterceptor(unaryLoggerInterceptor),
	)
	klarapb.RegisterMailServer(s, &mailServer{store: store})

	return s
}

func (s *mailServer) Send(ctx context.Context, req *klarapb.MailSendRequest) (*klarapb.MailSendResponse, error) {
	if req.From == nil {
		return nil, status.Error(codes.InvalidArgument, "no sender (require 'from')")
	}

	fromEmail := sanitizeHeaderValue(req.GetFrom().GetEmail())
	local, domain, ok := strings.Cut(fromEmail, "@")
	if !ok || local == "" || domain == "" {
		return nil, status.Error(codes.InvalidArgument, "invalid sender")
	}

	if len(req.GetTo()) == 0 && len(req.GetCc()) == 0 && len(req.GetBcc()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "no recipients (require at least one 'to', 'cc' or 'bcc')")
	}

	id, err := s.store.NewID()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to generate message id: %v", err)
	}

	raw, err := buildEML(id, time.Now(), req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "failed to build eml: %v", err)
	}

	if err := s.store.Save(id, raw); err != nil {
		return nil, status.Errorf(codes.Internal, "failed to store eml: %v", err)
	}

	toAddrs := make([]string, 0, len(req.GetTo())+len(req.GetCc())+len(req.GetBcc()))
	for _, a := range req.GetTo() {
		toAddrs = append(toAddrs, a.GetEmail())
	}
	for _, a := range req.GetCc() {
		toAddrs = append(toAddrs, a.GetEmail())
	}
	for _, a := range req.GetBcc() {
		toAddrs = append(toAddrs, a.GetEmail())
	}

	zerolog.Ctx(ctx).Info().
		Str("id", id).
		Str("from", fromEmail).
		Strs("recipients", toAddrs).
		Str("subject", req.GetSubject()).
		Int("bytes", len(raw)).
		Msg("mail stored")

	return &klarapb.MailSendResponse{}, nil
}

func unaryLoggerInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	log := zerolog.Ctx(ctx)
	start := time.Now()
	resp, err := handler(ctx, req)
	latency := time.Since(start)

	log.Debug().
		Dur("latency", latency).
		Str("rpc", info.FullMethod).
		Str("status", status.Code(err).String()).
		Msg("grpc request")

	return resp, err
}
