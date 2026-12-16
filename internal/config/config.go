
package config

import (
	"log"
	"os"

	"github.com/joho/godotenv"
)

func LoadAPIKey() string {
	err := godotenv.Load()
	if err != nil {
		log.Println(".env file not found, checking system environment")
	}

	apiKey := os.Getenv("OTX_API_KEY")

	if apiKey == "" {
		log.Fatal("OTX_API_KEY is missing")
	}

	return apiKey
}

