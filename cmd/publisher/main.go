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

	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/kafka"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
)

const dbConnectTimeout = 10 * time.Second

func main() {
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.LoadPublisherConfig()
	if err != nil {
		log.Fatal("Publisher configuration error:", err)
	}

	connectCtx, cancelConnect := context.WithTimeout(rootCtx, dbConnectTimeout)
	db, err := database.Connect(connectCtx)
	cancelConnect()
	if err != nil {
		log.Fatal("Database connection failed:", err)
	}
	defer db.Close()

	producer, err := kafka.NewProducer(cfg.Brokers, cfg.Topic)
	if err != nil {
		db.Close()
		stop()
		log.Fatal("Kafka producer initialization failed:", err)
	}
	defer producer.Close()

	outboxRepo := repository.NewOutboxRepository(db)
	pubService := services.NewPublisherService(outboxRepo, producer, services.PublisherOptions{
		PollInterval: cfg.PollInterval,
		BatchSize:    cfg.BatchSize,
		SendTimeout:  cfg.SendTimeout,
		BaseBackoff:  cfg.RetryBaseBackoff,
		MaxBackoff:   cfg.RetryMaxBackoff,
	})

	if cfg.OneShot {
		totalPublished := 0
		for {
			summary, runErr := pubService.PublishPendingOnce(rootCtx)
			totalPublished += summary.Published
			if runErr != nil {
				producer.Close()
				db.Close()
				stop()
				log.Fatalf("Outbox publish failed (published=%d): %v", totalPublished, runErr)
			}
			if summary.Fetched < cfg.BatchSize {
				break
			}
		}
		fmt.Printf("Outbox publish completed: %d event(s) sent.\n", totalPublished)
		return
	}

	log.Printf(
		"Starting outbox publisher (brokers=%s topic=%s poll=%s batch=%d)",
		strings.Join(cfg.Brokers, ","),
		cfg.Topic,
		cfg.PollInterval,
		cfg.BatchSize,
	)

	if err := pubService.Run(rootCtx); err != nil {
		producer.Close()
		db.Close()
		stop()
		log.Fatalf("Outbox publisher failed: %v", err)
	}
	log.Println("Outbox publisher stopped cleanly.")
}
