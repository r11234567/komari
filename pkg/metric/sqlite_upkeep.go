package metric

import (
	"context"

	"github.com/komari-monitor/komari/internal/sqliteupkeep"
)

func (s *Store) IncrementalReclaim(ctx context.Context) (int64, error) {
	if !s.maintenanceMu.TryLock() {
		return 0, nil
	}
	defer s.maintenanceMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return 0, ErrClosed
	}
	if s.cfg.Driver != DriverSQLite {
		return 0, nil
	}
	return sqliteupkeep.Reclaim(ctx, s.db)
}

func (s *Store) AutoVacuumMode(ctx context.Context) (*int, error) {
	if s.cfg.Driver != DriverSQLite {
		return nil, nil
	}
	mode, err := sqliteupkeep.Mode(ctx, s.reader())
	return &mode, err
}
