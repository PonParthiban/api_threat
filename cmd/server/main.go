package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/httpapi"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
	"alienvault-collector/web"
)

const (
	dbConnectTimeout  = 10 * time.Second
	readHeaderTimeout = 5 * time.Second
)

func main() {
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.LoadServerConfig()
	if err != nil {
		log.Fatal("Server configuration error:", err)
	}

	connectCtx, cancelConnect := context.WithTimeout(rootCtx, dbConnectTimeout)
	db, err := database.Connect(connectCtx)
	cancelConnect()
	if err != nil {
		log.Fatal("Database connection failed:", err)
	}
	defer db.Close()

	queryRepo := repository.NewPulseQueryRepository(db)
	queryService := services.NewPulseQueryService(queryRepo, cfg.QueryTimeout)

	uiFS, hasUI := web.DistFS()
	if hasUI {
		log.Println("Serving embedded React UI from web/dist")
	} else {
		log.Println("Embedded UI not found (web/dist not built); serving API endpoints only")
	}
	router := httpapi.NewRouterWithUI(queryService, uiFS, hasUI)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router,
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: readHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Starting REST API server on http://%s (query timeout: %s, write timeout: %s)", cfg.ListenAddr, cfg.QueryTimeout, cfg.WriteTimeout)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		if err != nil {
			db.Close()
			stop()
			log.Fatalf("HTTP server failed: %v", err)
		}
	case <-rootCtx.Done():
		log.Println("Shutdown signal received; draining HTTP connections...")
		shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		err := srv.Shutdown(shutdownCtx)
		cancelShutdown()
		if err != nil {
			log.Printf("Graceful HTTP shutdown error: %v", err)
		}
		if srvErr := <-errCh; srvErr != nil {
			log.Printf("HTTP server exit error: %v", srvErr)
		}
		log.Println("REST API server stopped cleanly.")
	}
}
