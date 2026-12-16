
package repository

import (
	"context"

	"alienvault-collector/internal/models"

	"github.com/jackc/pgx/v5/pgxpool"
)

func InsertPulse(db *pgxpool.Pool, pulse models.Pulse) error {

	query := `
		INSERT INTO pulses (
			id, name, description, author_name,
			tlp, created, modified
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id)
		DO UPDATE SET
			name = EXCLUDED.name,
			description = EXCLUDED.description,
			author_name = EXCLUDED.author_name,
			tlp = EXCLUDED.tlp,
			modified = EXCLUDED.modified
	`

	_, err := db.Exec(
		context.Background(),
		query,
		pulse.ID,
		pulse.Name,
		pulse.Description,
		pulse.AuthorName,
		pulse.TLP,
		pulse.Created,
		pulse.Modified,
	)

	return err
}

func InsertIndicators(db *pgxpool.Pool, pulse models.Pulse) error {

	query := `
		INSERT INTO indicators (
			id, pulse_id, indicator, type, is_active, created
		)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (pulse_id, id)
		DO NOTHING
	`

	for _, indicator := range pulse.Indicators {

		_, err := db.Exec(
			context.Background(),
			query,
			indicator.ID,
			pulse.ID,
			indicator.Indicator,
			indicator.Type,
			indicator.IsActive == 1,
			indicator.Created,
		)

		if err != nil {
			return err
		}
	}

	return nil
}
