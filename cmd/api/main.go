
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

	// 5. Fetch all subscribed pulse pages and persist atomically per pulse
	fmt.Println("\nFetching pulses from AlienVault...")

	summary, collectErr := pulseService.CollectPulses(rootCtx, services.CollectOptions{
		TxTimeout: dbTxTimeout,
		MaxPages:  cfg.MaxPages,
		OnPulseSaved: func(pulse models.Pulse) {
			fmt.Println("\nSaved Pulse:", pulse.Name)
			fmt.Println("Indicators:", len(pulse.Indicators))
		},
	})

	// 6. Final summary
	fmt.Println("\n================================")
	fmt.Println("       COLLECTION SUMMARY")
	fmt.Println("================================")
	fmt.Println("Total available pulses:", summary.TotalAvailable)
	fmt.Println("Pages fetched:", summary.PagesFetched)
	fmt.Println("Pulses fetched:", summary.PulsesFetched)
	fmt.Println("Pulses saved:", summary.PulsesSaved)
	fmt.Println("Pulses failed:", summary.PulsesFailed)
	fmt.Println("Indicators processed:", summary.IndicatorsSaved)
	fmt.Println("================================")

	if err := collectionResultError(summary, collectErr); err != nil {
		db.Close()
		stop()
		log.Fatalf("Collection failed: %v", err)
	}

	fmt.Println("Collection completed!")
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
