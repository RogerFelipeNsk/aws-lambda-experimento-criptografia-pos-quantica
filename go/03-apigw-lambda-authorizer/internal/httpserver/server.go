package httpserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"
)

var ErrShutdown = errors.New("http server shutdown")

// ListenAndServe runs an http.Server until ctx is cancelled.
func ListenAndServe(ctx context.Context, port string, h http.Handler) error {
	addr := net.JoinHostPort("", port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	slog.Info("http_listen", "addr", addr)

	shutdownErr := make(chan error, 1)
	context.AfterFunc(ctx, func() {
		shutCtx, cancel := context.WithTimeoutCause(context.Background(), 10*time.Second, ErrShutdown)
		defer cancel()
		shutdownErr <- srv.Shutdown(shutCtx)
	})

	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		if shutErr := <-shutdownErr; shutErr != nil {
			return shutErr
		}
		return ErrShutdown
	}
	return err
}
