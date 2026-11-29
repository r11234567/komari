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
	return s.sqliteMaintenance.Reclaim(ctx, s.db)
}

func (s *Store) SQLiteMaintenanceStatus(ctx context.Context) (*sqliteupkeep.Status, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrClosed
	}
	if s.cfg.Driver != DriverSQLite {
		return nil, nil
	}
	return s.sqliteMaintenance.Status(ctx, s.reader())
}
