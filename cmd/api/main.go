
package main

import (
	"fmt"
	"log"

	"github.com/joho/godotenv"

	"alienvault-collector/internal/clients"
	"alienvault-collector/internal/config"
	"alienvault-collector/internal/database"
	"alienvault-collector/internal/repository"
	"alienvault-collector/internal/services"
)

func main() {

	// 1. Load environment variables
	err := godotenv.Load()
	if err != nil {
		log.Println("Warning: .env file not found")
	}

	// 2. Load AlienVault API key
	apiKey := config.LoadAPIKey()

	if apiKey == "" {
		log.Fatal("OTX_API_KEY is missing")
	}

	// 3. Connect to PostgreSQL
	db, err := database.Connect()
	if err != nil {
		log.Fatal("Database connection failed:", err)
	}
	defer db.Close()

	// 4. Create AlienVault client
	client := clients.NewAlienVaultClient(apiKey)

	// 5. Fetch pulses from AlienVault
	fmt.Println("\nFetching pulses from AlienVault...")

	data, err := client.GetPulses()
	if err != nil {
		log.Fatal("Failed to fetch pulses:", err)
	}

	// 6. Parse JSON response
	response, err := services.ParsePulses(data)
	if err != nil {
		log.Fatal("Failed to parse response:", err)
	}

	fmt.Println("\nTotal available pulses:", response.Count)
	fmt.Println("Pulses fetched:", len(response.Results))

	// 7. Insert pulses and indicators into PostgreSQL
	savedPulses := 0
	savedIndicators := 0

	for _, pulse := range response.Results {

		// Insert pulse
		err := repository.InsertPulse(db, pulse)
		if err != nil {
			log.Printf(
				"Failed to insert pulse %s: %v",
				pulse.ID,
				err,
			)
			continue
		}

		savedPulses++

		// Insert indicators
		err = repository.InsertIndicators(db, pulse)
		if err != nil {
			log.Printf(
				"Failed to insert indicators for pulse %s: %v",
				pulse.ID,
				err,
			)
			continue
		}

		savedIndicators += len(pulse.Indicators)

		fmt.Println("\nSaved Pulse:", pulse.Name)
		fmt.Println("Indicators:", len(pulse.Indicators))
	}

	// 8. Final summary
	fmt.Println("\n================================")
	fmt.Println("       COLLECTION SUMMARY")
	fmt.Println("================================")
	fmt.Println("Pulses fetched:", len(response.Results))
	fmt.Println("Pulses saved:", savedPulses)
	fmt.Println("Indicators processed:", savedIndicators)
	fmt.Println("================================")
	fmt.Println("Collection completed!")
}
