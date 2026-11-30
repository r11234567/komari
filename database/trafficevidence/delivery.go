package trafficevidence

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// The evidence row owns these tasks: expiry, retention changes and deletion remove
// them in the same transaction. A crash after a provider accepts can redeliver.
type Delivery struct {
	Agent, ID, Channel string
	Summary            []byte
	attempt            int
	lease              int64
}

func (s *Store) ClaimDelivery(ctx context.Context, now time.Time) (*Delivery, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var d Delivery
	err = tx.QueryRowContext(ctx, "SELECT d.agent,d.event,d.channel,d.attempt,e.summary FROM traffic_delivery d JOIN evidence e ON e.agent_id=d.agent AND e.record_id=d.event AND e.kind='incident' WHERE d.due<=? AND e.expires_at>? ORDER BY d.due LIMIT 1", now.UnixNano(), now.UnixNano()).Scan(&d.Agent, &d.ID, &d.Channel, &d.attempt, &d.Summary)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.lease = now.Add(3 * time.Minute).UnixNano()
	if _, err = tx.ExecContext(ctx, "UPDATE traffic_delivery SET due=?,attempt=attempt+1 WHERE agent=? AND event=? AND channel=?", d.lease, d.Agent, d.ID, d.Channel); err != nil {
		return nil, err
	}
	return &d, tx.Commit()
}
func (s *Store) FinishDelivery(ctx context.Context, d *Delivery, now time.Time, retry bool) error {
	var err error
	if retry {
		_, err = s.db.ExecContext(ctx, "UPDATE traffic_delivery SET due=? WHERE agent=? AND event=? AND channel=? AND due=?", now.Add(time.Minute<<min(d.attempt, 6)).UnixNano(), d.Agent, d.ID, d.Channel, d.lease)
	} else {
		_, err = s.db.ExecContext(ctx, "DELETE FROM traffic_delivery WHERE agent=? AND event=? AND channel=? AND due=?", d.Agent, d.ID, d.Channel, d.lease)
	}
	return err
}
