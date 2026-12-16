
package clients

import (
	"fmt"
	"io"
	"net/http"
)

const baseURL = "https://otx.alienvault.com/api/v1"

type AlienVaultClient struct {
	APIKey string
	HTTPClient *http.Client
}

func NewAlienVaultClient(apiKey string) *AlienVaultClient {
	return &AlienVaultClient{
		APIKey: apiKey,
		HTTPClient: &http.Client{},
	}
}

func (c *AlienVaultClient) GetPulses() ([]byte, error) {

	url := baseURL + "/pulses/subscribed?limit=5"

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("X-OTX-API-KEY", c.APIKey)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AlienVault API returned status: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	return body, nil
}
