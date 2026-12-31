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

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/httpapi"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/scheduler"
	"alienvault-collector/internal/services"
	"alienvault-collector/web"
)

const (
	dbConnectTimeout   = 10 * time.Second
	readHeaderTimeout  = 5 * time.Second
	collectorTxTimeout = 30 * time.Second
	collectorHTTPTime  = 30 * time.Second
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

	var analyticsReader clickhouse.AnalyticsReader
	analyticsCfg, err := config.LoadAnalyticsConfig(cfg.WriteTimeout)
	if err != nil {
		log.Fatal("Analytics configuration error:", err)
	}
	if analyticsCfg.ClickHouseURL != "" {
		chCtx, cancelCH := context.WithTimeout(rootCtx, dbConnectTimeout)
		chStore, chErr := clickhouse.Connect(chCtx, analyticsCfg.ClickHouseURL)
		cancelCH()
		if chErr != nil {
			// Existing PostgreSQL REST endpoints and dashboard continue working when ClickHouse is down.
			log.Printf("ClickHouse analytics unavailable at startup (continuing with PostgreSQL API only): %v", chErr)
		} else {
			defer chStore.Close()
			analyticsReader = chStore
		}
	}
	analyticsService := services.NewClickHouseQueryService(analyticsReader, analyticsCfg.QueryTimeout)

	var retrievalClient clients.RetrievalClient
	retCfg, retErr := config.LoadRetrievalConfig()
	if retErr != nil {
		log.Printf("Retrieval configuration invalid (Ask RAG disabled): %v", retErr)
	} else {
		rc, rcErr := clients.NewHTTPRetrievalClient(retCfg.BaseURL, retCfg.Timeout)
		if rcErr != nil {
			log.Printf("Retrieval client init failed (Ask RAG disabled): %v", rcErr)
		} else {
			retrievalClient = rc
		}
	}

	var aiService services.AIService
	ollamaCfg, err := config.LoadOllamaConfig(cfg.ListenAddr)
	if err != nil {
		log.Printf("AI configuration invalid (Ask ThreatScope disabled): %v", err)
	} else {
		var providers []services.AIProviderRegistration

		ollamaClient, clientErr := clients.NewHTTPOllamaClient(
			ollamaCfg.BaseURL,
			ollamaCfg.Model,
			ollamaCfg.Timeout,
			ollamaCfg.KeepAlive,
			ollamaCfg.NumCtx,
		)
		if clientErr != nil {
			log.Printf("Ollama client init failed: %v", clientErr)
		} else {
			ollamaClient.SetNumPredict(ollamaCfg.NumPredict)
			providers = append(providers, services.AIProviderRegistration{
				ID:     services.AIProviderOllama,
				Label:  services.AIProviderLabelOllama,
				Model:  ollamaCfg.Model,
				Cloud:  false,
				Client: ollamaClient,
			})
		}

		registerCloudProvider := func(id, label string, cCfg config.CloudAIProviderConfig) {
			if !cCfg.Enabled {
				return
			}
			cloudClient, cErr := clients.NewHTTPOpenAICompatClient(clients.OpenAICompatConfig{
				Provider:        id,
				BaseURL:         cCfg.BaseURL,
				APIKey:          cCfg.APIKey,
				Model:           cCfg.Model,
				Timeout:         ollamaCfg.Timeout,
				DisableThinking: id == services.AIProviderNVIDIA,
			})
			if cErr != nil {
				log.Printf("Cloud AI provider %s init failed: %v", id, cErr)
				return
			}
			providers = append(providers, services.AIProviderRegistration{
				ID:     id,
				Label:  label,
				Model:  cCfg.Model,
				Cloud:  true,
				Client: cloudClient,
			})
		}

		registerCloudProvider(services.AIProviderMoonshot, services.AIProviderLabelMoonshot, ollamaCfg.Moonshot)
		registerCloudProvider(services.AIProviderNVIDIA, services.AIProviderLabelNVIDIA, ollamaCfg.NVIDIA)

		aiService = services.NewMultiProviderAIServiceWithAnalytics(
			queryService,
			retrievalClient,
			analyticsService,
			providers,
			ollamaCfg.Timeout,
			ollamaCfg.KeepAlive,
			ollamaCfg.NumCtx,
		)
	}

	checkpointRepo := repository.NewCheckpointRepository(db)
	statusRepo := repository.NewCollectionStatusRepository(db)

	var (
		collectSched    *scheduler.Scheduler
		collectDone     chan struct{}
		collectEnabled  bool
		collectInterval time.Duration
	)
	collectCfg, autoEnabled, collectCfgErr := config.LoadAutoCollectConfig()
	if collectCfgErr != nil {
		log.Printf("Automatic collection disabled due to invalid config: %v", collectCfgErr)
	} else if autoEnabled {
		otxClient := clients.NewAlienVaultClient(collectCfg.APIKey)
		otxClient.PageLimit = collectCfg.PageLimit
		otxClient.RequestTimeout = collectorHTTPTime

		pulseWriteRepo := repository.NewPulseRepository(db)
		pulseWriteRepo.SoftDeleteRemovedIndicators = collectCfg.SoftDeleteRemovedIndicators
		pulseWriteSvc := services.NewPulseService(otxClient, pulseWriteRepo)

		sched, schedErr := scheduler.New(collectCfg.CollectionInterval, 0, func(ctx context.Context) error {
			summary, err := services.RunTrackedCollection(ctx, pulseWriteSvc, checkpointRepo, statusRepo, services.CheckpointCollectOptions{
				Source:              repository.DefaultCheckpointSource,
				Overlap:             collectCfg.CheckpointOverlap,
				InitialRunTimeout:   collectCfg.InitialRunTimeout,
				RunTimeout:          collectCfg.RunTimeout,
				SoftDeleteEnabled:   collectCfg.SoftDeleteRemovedIndicators,
				InitialLookbackDays: collectCfg.InitialLookbackDays,
				CollectOptions: services.CollectOptions{
					TxTimeout: collectorTxTimeout,
					MaxPages:  collectCfg.MaxPages,
				},
			})
			if err != nil {
				log.Printf(
					"Automatic collection run failed (fetched=%d inserted=%d updated=%d unchanged=%d failed=%d): %v",
					summary.PulsesFetched, summary.PulsesInserted, summary.PulsesUpdated, summary.PulsesUnchanged, summary.PulsesFailed, err,
				)
				return err
			}
			log.Printf(
				"Automatic collection run succeeded (fetched=%d inserted=%d updated=%d unchanged=%d indicators=%d checkpoint_updated=%t)",
				summary.PulsesFetched, summary.PulsesInserted, summary.PulsesUpdated, summary.PulsesUnchanged, summary.IndicatorsSaved, summary.CheckpointUpdated,
			)
			return nil
		})
		if schedErr != nil {
			log.Printf("Automatic collection scheduler init failed: %v", schedErr)
		} else {
			collectSched = sched
			collectEnabled = true
			collectInterval = collectCfg.CollectionInterval
			collectDone = make(chan struct{})
			go func() {
				defer close(collectDone)
				log.Printf(
					"Starting automatic OTX collection every %s (overlap: %s, initial timeout: %s, incremental timeout: %s)",
					collectCfg.CollectionInterval,
					collectCfg.CheckpointOverlap,
					collectCfg.InitialRunTimeout,
					collectCfg.RunTimeout,
				)
				if err := collectSched.Start(rootCtx); err != nil {
					log.Printf("Automatic collection scheduler stopped with error: %v", err)
				} else {
					log.Println("Automatic collection scheduler stopped cleanly.")
				}
			}()
		}
	} else {
		log.Println("Automatic OTX collection disabled (set OTX_API_KEY and COLLECTION_INTERVAL>0 to enable)")
	}

	collectionStatusSvc := services.NewCollectionStatusService(
		repository.DefaultCheckpointSource,
		collectEnabled,
		collectInterval,
		cfg.QueryTimeout,
		statusRepo,
		checkpointRepo,
		collectSched,
	)
	if setter, ok := aiService.(interface{ SetCollectionStatusProvider(services.CollectionStatusProvider) }); ok {
		setter.SetCollectionStatusProvider(collectionStatusSvc)
	}

	uiFS, hasUI := web.DistFS()
	if hasUI {
		log.Println("Serving embedded React UI from web/dist")
	} else {
		log.Println("Embedded UI not found (web/dist not built); serving API endpoints only")
	}
	router := httpapi.NewRouterWithAnalyticsAIAndCollection(
		queryService,
		analyticsService,
		aiService,
		collectionStatusSvc,
		ollamaCfg.Timeout,
		ollamaCfg.AllowedHosts,
		uiFS,
		hasUI,
	)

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
		if collectDone != nil {
			log.Println("Waiting for automatic collection scheduler to stop...")
			select {
			case <-collectDone:
			case <-time.After(cfg.ShutdownTimeout):
				log.Printf("Timed out waiting for automatic collection scheduler after %s", cfg.ShutdownTimeout)
			}
		}
		log.Println("REST API server stopped cleanly.")
	}
}
