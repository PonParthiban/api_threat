package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"alienvault-collector/internal/clickhouse"
	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/kafka"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
)

const connectTimeout = 10 * time.Second

func main() {
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.LoadAnalyticsWorkerConfig()
	if err != nil {
		log.Fatal("Analytics worker configuration error:", err)
	}

	pgConnectCtx, cancelPG := context.WithTimeout(rootCtx, connectTimeout)
	pgPool, err := database.Connect(pgConnectCtx)
	cancelPG()
	if err != nil {
		log.Fatal("PostgreSQL connection failed:", err)
	}
	defer pgPool.Close()

	chConnectCtx, cancelCH := context.WithTimeout(rootCtx, connectTimeout)
	chStore, err := clickhouse.Connect(chConnectCtx, cfg.ClickHouseURL)
	cancelCH()
	if err != nil {
		pgPool.Close()
		stop()
		log.Fatal("ClickHouse connection failed:", err)
	}
	defer chStore.Close()

	schemaCtx, cancelSchema := context.WithTimeout(rootCtx, connectTimeout)
	if err := chStore.EnsureSchema(schemaCtx); err != nil {
		cancelSchema()
		_ = chStore.Close()
		pgPool.Close()
		stop()
		log.Fatal("ClickHouse schema setup failed:", err)
	}
	cancelSchema()

	pgSource := repository.NewAnalyticsSourceRepository(pgPool)
	ingestSvc := services.NewAnalyticsIngestService(pgSource, chStore, services.AnalyticsIngestOptions{
		BatchSize:    cfg.BatchSize,
		WriteTimeout: cfg.WriteTimeout,
		RetryBackoff: cfg.RetryBackoff,
	})

	if cfg.RunBackfill || cfg.BackfillOnly {
		bfSummary, err := ingestSvc.RunBackfill(rootCtx)
		if err != nil {
			_ = chStore.Close()
			pgPool.Close()
			stop()
			log.Fatalf("Analytics backfill failed (last_pulse_id=%q): %v", bfSummary.LastPulseID, err)
		}
		if bfSummary.SkippedBecauseCompleted {
			log.Println("Analytics initial backfill already completed; skipping.")
		} else {
			log.Printf(
				"Analytics initial backfill completed: %d pulse(s) synced across %d batch(es).",
				bfSummary.PulsesSynced,
				bfSummary.BatchesProcessed,
			)
		}
		if cfg.BackfillOnly {
			fmt.Printf("Backfill completed: %d pulse(s) synced.\n", bfSummary.PulsesSynced)
			return
		}
	}

	consumer, err := kafka.NewAnalyticsConsumer(cfg.Brokers, cfg.Topic, cfg.ConsumerGroup)
	if err != nil {
		_ = chStore.Close()
		pgPool.Close()
		stop()
		log.Fatal("Kafka analytics consumer initialization failed:", err)
	}
	defer consumer.Close()

	log.Printf(
		"Starting single analytics consumer (brokers=%s topic=%s group=%s batch=%d)",
		strings.Join(cfg.Brokers, ","),
		cfg.Topic,
		cfg.ConsumerGroup,
		cfg.BatchSize,
	)

	if err := ingestSvc.ConsumeLoop(rootCtx, consumer); err != nil {
		consumer.Close()
		_ = chStore.Close()
		pgPool.Close()
		stop()
		log.Fatalf("Analytics consumer stopped with error: %v", err)
	}
	log.Println("Analytics worker stopped cleanly.")
}
