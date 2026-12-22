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
	reclaimed, err := s.sqliteMaintenance.Reclaim(ctx, s.db)
	if s.readDB != nil {
		_, _ = s.readDB.ExecContext(ctx, "PRAGMA shrink_memory")
	}
	return reclaimed, err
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
