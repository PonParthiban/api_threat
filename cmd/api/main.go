
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/models"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/scheduler"
	"alienvault-collector/internal/services"
)

const (
	dbConnectTimeout = 10 * time.Second
	dbTxTimeout      = 30 * time.Second
	httpTimeout      = 30 * time.Second
)

func main() {
	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// 1. Load environment variables
	err := godotenv.Load()
	if err != nil {
		log.Println("Warning: .env file not found")
	}

	// 2. Load and validate collector configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatal("Configuration error:", err)
	}

	// 3. Connect to PostgreSQL
	connectCtx, cancelConnect := context.WithTimeout(rootCtx, dbConnectTimeout)
	db, err := database.Connect(connectCtx)
	cancelConnect()
	if err != nil {
		log.Fatal("Database connection failed:", err)
	}
	defer db.Close()

	// 4. Create AlienVault client, repository, and collector service
	client := clients.NewAlienVaultClient(cfg.APIKey)
	client.PageLimit = cfg.PageLimit
	client.RequestTimeout = httpTimeout

	pulseRepo := repository.NewPulseRepository(db)
	pulseService := services.NewPulseService(client, pulseRepo)

	// 5. Run once or on a recurring schedule depending on COLLECTION_INTERVAL
	if cfg.CollectionInterval <= 0 {
		runCtx := rootCtx
		var cancelRun context.CancelFunc
		if cfg.RunTimeout > 0 {
			runCtx, cancelRun = context.WithTimeout(rootCtx, cfg.RunTimeout)
		}

		err := collectOnce(runCtx, pulseService, cfg.MaxPages)
		if cancelRun != nil {
			cancelRun()
		}
		if err != nil {
			db.Close()
			stop()
			log.Fatalf("Collection failed: %v", err)
		}

		fmt.Println("Collection completed!")
		return
	}

	sched, err := scheduler.New(cfg.CollectionInterval, cfg.RunTimeout, func(ctx context.Context) error {
		return collectOnce(ctx, pulseService, cfg.MaxPages)
	})
	if err != nil {
		db.Close()
		stop()
		log.Fatalf("Failed to initialize scheduler: %v", err)
	}

	log.Printf("Starting scheduled collection every %s (run timeout: %s)", cfg.CollectionInterval, cfg.RunTimeout)
	if err := sched.Start(rootCtx); err != nil {
		db.Close()
		stop()
		log.Fatalf("Scheduler failed: %v", err)
	}
	log.Println("Collection scheduler stopped cleanly.")
}

func collectOnce(ctx context.Context, pulseService *services.PulseService, maxPages int) error {
	fmt.Println("\nFetching pulses from AlienVault...")

	summary, collectErr := pulseService.CollectPulses(ctx, services.CollectOptions{
		TxTimeout: dbTxTimeout,
		MaxPages:  maxPages,
		OnPulseSaved: func(pulse models.Pulse) {
			fmt.Println("\nSaved Pulse:", pulse.Name)
			fmt.Println("Indicators:", len(pulse.Indicators))
		},
	})

	fmt.Println("\n================================")
	fmt.Println("       COLLECTION SUMMARY")
	fmt.Println("================================")
	fmt.Println("Total available pulses:", summary.TotalAvailable)
	fmt.Println("Pages fetched:", summary.PagesFetched)
	fmt.Println("Pulses fetched:", summary.PulsesFetched)
	fmt.Println("Pulses inserted:", summary.PulsesInserted)
	fmt.Println("Pulses updated:", summary.PulsesUpdated)
	fmt.Println("Pulses unchanged:", summary.PulsesUnchanged)
	fmt.Println("Pulses deduplicated (in-run):", summary.PulsesDeduplicated)
	fmt.Println("Pulses failed:", summary.PulsesFailed)
	fmt.Println("Indicators processed:", summary.IndicatorsSaved)
	fmt.Println("Indicators pruned:", summary.IndicatorsPruned)
	fmt.Println("================================")

	return collectionResultError(summary, collectErr)
}

func collectionResultError(summary services.CollectSummary, collectErr error) error {
	if collectErr != nil {
		return fmt.Errorf("collection error: %w", collectErr)
	}
	if summary.PulsesFailed > 0 {
		return fmt.Errorf("%d pulse(s) failed to save", summary.PulsesFailed)
	}
	return nil
}
