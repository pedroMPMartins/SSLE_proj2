package bft

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	_ "modernc.org/sqlite"
)

// Store is the replica's own SQLite database: the executed log (used for deduplication,
// state transfer and the state hash chain), the telemetry table built by executing it,
// and a small key/value table for the view and the stable checkpoint.
type Store struct {
	db *sql.DB
}

// OpenStore opens (or creates) a replica database.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("failed to open replica database: %w", err)
	}
	db.SetMaxOpenConns(1)
	schema := []string{
		`create table if not exists bft_log (
			seq integer primary key,
			view integer not null,
			request_digest text not null,
			request_json text not null,
			state_digest text not null,
			result text not null
		)`,
		`create index if not exists bft_log_digest on bft_log(request_digest)`,
		`create table if not exists temperatures (
			seq integer primary key,
			device_id text not null,
			temperature real not null,
			timestamp integer not null,
			request_digest text not null
		)`,
		`create table if not exists bft_meta (
			key text primary key,
			value text not null
		)`,
	}
	for _, q := range schema {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, fmt.Errorf("failed to initialize replica schema: %w", err)
		}
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database connection.
func (s *Store) Ping() error { return s.db.Ping() }

// LastExecuted returns the highest executed sequence number and the state digest after it.
func (s *Store) LastExecuted() (uint64, string, error) {
	var seq sql.NullInt64
	var state sql.NullString
	err := s.db.QueryRow(`select seq, state_digest from bft_log order by seq desc limit 1`).Scan(&seq, &state)
	if err == sql.ErrNoRows {
		return 0, GenesisDigest, nil
	}
	if err != nil {
		return 0, "", err
	}
	return uint64(seq.Int64), state.String, nil
}

// StateAt returns the state digest after executing seq.
func (s *Store) StateAt(seq uint64) (string, error) {
	if seq == 0 {
		return GenesisDigest, nil
	}
	var state string
	err := s.db.QueryRow(`select state_digest from bft_log where seq = ?`, seq).Scan(&state)
	return state, err
}

// DigestAt returns the digest of the request executed at seq.
func (s *Store) DigestAt(seq uint64) (string, error) {
	var d string
	err := s.db.QueryRow(`select request_digest from bft_log where seq = ?`, seq).Scan(&d)
	return d, err
}

// executedRecord describes the first execution of a request digest.
type executedRecord struct {
	Seq         uint64
	Result      string
	StateDigest string
	DeviceID    string
	Temperature float64
}

// FindExecuted returns the first execution of a request digest, if any.
func (s *Store) FindExecuted(digest string) (*executedRecord, error) {
	var rec executedRecord
	var device sql.NullString
	var temp sql.NullFloat64
	err := s.db.QueryRow(`
		select l.seq, l.result, l.state_digest, t.device_id, t.temperature
		from bft_log l left join temperatures t on t.seq = l.seq
		where l.request_digest = ? and l.result != ?
		order by l.seq asc limit 1`, digest, ResultDuplicate).
		Scan(&rec.Seq, &rec.Result, &rec.StateDigest, &device, &temp)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.DeviceID = device.String
	rec.Temperature = temp.Float64
	return &rec, nil
}

// appliedEntry is one execution step, written atomically.
type appliedEntry struct {
	Seq         uint64
	View        uint64
	Request     *Request
	Digest      string
	StateDigest string
	Result      string
	StoredTemp  float64
}

// Apply records an executed sequence number and, for stored readings, the telemetry row.
func (s *Store) Apply(e appliedEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	reqJSON, err := json.Marshal(e.Request)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`insert into bft_log (seq, view, request_digest, request_json, state_digest, result) values (?, ?, ?, ?, ?, ?)`,
		e.Seq, e.View, e.Digest, string(reqJSON), e.StateDigest, e.Result); err != nil {
		return err
	}
	if e.Result == ResultStored {
		if _, err := tx.Exec(`insert into temperatures (seq, device_id, temperature, timestamp, request_digest) values (?, ?, ?, ?, ?)`,
			e.Seq, e.Request.DeviceID, e.StoredTemp, e.Request.Timestamp, e.Digest); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Entries returns the executed requests with from <= seq <= to, in order.
func (s *Store) Entries(from, to uint64) ([]LogEntry, error) {
	rows, err := s.db.Query(`select seq, request_json from bft_log where seq >= ? and seq <= ? order by seq asc`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var seq uint64
		var raw string
		if err := rows.Scan(&seq, &raw); err != nil {
			return nil, err
		}
		var req Request
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			return nil, err
		}
		out = append(out, LogEntry{Seq: seq, Request: &req})
	}
	return out, rows.Err()
}

// Aggregate returns the number of readings and their average (rounded to 2 decimals)
// over every reading with seq <= upto. Rows are summed in sequence order, so every
// correct replica computes exactly the same value.
func (s *Store) Aggregate(upto uint64) (int64, float64, error) {
	var count int64
	var total float64
	err := s.db.QueryRow(`select count(*), total(temperature) from (select temperature from temperatures where seq <= ? order by seq asc)`, upto).
		Scan(&count, &total)
	if err != nil {
		return 0, 0, err
	}
	if count == 0 {
		return 0, 0, nil
	}
	return count, math.Round(total/float64(count)*100) / 100, nil
}

// Reset deletes the executed log and the telemetry table (used to repair a corrupted replica).
func (s *Store) Reset() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{`delete from bft_log`, `delete from temperatures`} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetMeta reads a metadata value.
func (s *Store) GetMeta(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`select value from bft_meta where key = ?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetMeta writes a metadata value.
func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`insert into bft_meta (key, value) values (?, ?) on conflict(key) do update set value = excluded.value`, key, value)
	return err
}

// GetView returns the persisted view (0 if none).
func (s *Store) GetView() uint64 {
	v, ok, err := s.GetMeta("view")
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0
	}
	return n
}
