
package services

import (
    "encoding/json"

    "alienvault-collector/internal/models"
)

func ParsePulses(data []byte) (*models.APIResponse, error) {
    var response models.APIResponse

    err := json.Unmarshal(data, &response)
    if err != nil {
        return nil, err
    }

    return &response, nil
}
