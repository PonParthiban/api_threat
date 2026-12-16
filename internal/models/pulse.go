
package models

type APIResponse struct {
    Count   int     `json:"count"`
    Next    *string `json:"next"`
    Results []Pulse `json:"results"`
}

type Pulse struct {
    ID              string      `json:"id"`
    Name            string      `json:"name"`
    Description     string      `json:"description"`
    AuthorName      string      `json:"author_name"`
    Created         string      `json:"created"`
    Modified        string      `json:"modified"`
    TLP             string      `json:"tlp"`
    Public          int         `json:"public"`
    Indicators        []Indicator `json:"indicators"`
    Tags              []string    `json:"tags"`
    TargetedCountries []string    `json:"targeted_countries"`
    MalwareFamilies   []string    `json:"malware_families"`
    AttackIDs         []string    `json:"attack_ids"`
    References        []string    `json:"references"`
    Industries        []string    `json:"industries"`
    Adversary         string      `json:"adversary"`
}

type Indicator struct {
    ID          int     `json:"id"`
    Indicator   string  `json:"indicator"`
    Type        string  `json:"type"`
    Created     string  `json:"created"`
    Description string  `json:"description"`
    Expiration  *string `json:"expiration"`
    IsActive    int     `json:"is_active"`
}
