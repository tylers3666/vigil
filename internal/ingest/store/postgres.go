package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tylers3666/vigil/pkg/event"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Postgres stores events in PostgreSQL.
type Postgres struct {
	pool *pgxpool.Pool

	mu         sync.Mutex
	partitions map[string]bool // daily partitions known to exist
}

// OpenPostgres connects, runs pending migrations and returns the store.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect: %w", err)
	}
	p := &Postgres{pool: pool, partitions: map[string]bool{}}
	if err := p.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return p, nil
}

// migrate applies each embedded migration once, in order, in a transaction
// guarded by an advisory lock so several ingest replicas can start together.
func (p *Postgres) migrate(ctx context.Context) error {
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7461627)`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	for _, f := range files {
		var done bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, f).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		sql, err := migrations.ReadFile(f)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			return fmt.Errorf("migration %s: %w", f, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, f); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func partitionName(day time.Time) string { return "events_p" + day.Format("20060102") }

// ensurePartitions creates the daily partitions the events need.
func (p *Postgres) ensurePartitions(ctx context.Context, events []event.Event) error {
	days := map[string]time.Time{}
	for _, e := range events {
		d := e.Timestamp.UTC().Truncate(24 * time.Hour)
		days[partitionName(d)] = d
	}
	for name, day := range days {
		p.mu.Lock()
		known := p.partitions[name]
		p.mu.Unlock()
		if known {
			continue
		}
		sql := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')`,
			pgx.Identifier{name}.Sanitize(), day.Format(time.RFC3339), day.Add(24*time.Hour).Format(time.RFC3339))
		if _, err := p.pool.Exec(ctx, sql); err != nil && !isAlreadyExists(err) {
			return fmt.Errorf("create partition %s: %w", name, err)
		}
		p.mu.Lock()
		p.partitions[name] = true
		p.mu.Unlock()
	}
	return nil
}

// isAlreadyExists reports errors from two replicas creating the same
// partition at once.
func isAlreadyExists(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "42P07" || pgErr.Code == "23505")
}

const insertSQL = `INSERT INTO events
	(id, ts, received, agent, source_type, source_name, category, action, outcome, severity,
	 host, user_name, src_ip, dst_ip, process_name, message, doc)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
	ON CONFLICT (id, ts) DO NOTHING`

// Insert implements Store.
func (p *Postgres) Insert(ctx context.Context, events []event.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	if err := p.ensurePartitions(ctx, events); err != nil {
		return 0, err
	}

	b := &pgx.Batch{}
	for _, e := range events {
		doc, err := json.Marshal(e)
		if err != nil {
			return 0, err
		}
		var userName, procName *string
		var srcIP, dstIP *netip.Addr
		if e.User != nil && e.User.Name != "" {
			userName = &e.User.Name
		}
		if e.Process != nil && e.Process.Name != "" {
			procName = &e.Process.Name
		}
		if e.Network != nil {
			srcIP, dstIP = parseIP(e.Network.SrcIP), parseIP(e.Network.DstIP)
		}
		b.Queue(insertSQL, e.ID, e.Timestamp, e.Received, e.Source.Agent, e.Source.Type, e.Source.Name,
			string(e.Category), e.Action, string(e.Outcome), e.Severity, e.Host.Name,
			userName, srcIP, dstIP, procName, e.Message, doc)
	}

	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	br := tx.SendBatch(ctx, b)
	inserted := 0
	for range events {
		tag, err := br.Exec()
		if err != nil {
			_ = br.Close()
			return 0, err
		}
		inserted += int(tag.RowsAffected())
	}
	if err := br.Close(); err != nil {
		return 0, err
	}
	return inserted, tx.Commit(ctx)
}

// parseIP returns nil for values that aren't IP addresses (Windows logs
// often use "-" or "::ffff:" forms, which are handled).
func parseIP(s string) *netip.Addr {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	a = a.Unmap()
	return &a
}

// Search implements Store.
func (p *Postgres) Search(ctx context.Context, q Query) (Result, error) {
	q.Normalize()
	var (
		where []string
		args  []any
	)
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args))))
	}
	if !q.From.IsZero() {
		add("ts >= ?", q.From)
	}
	if !q.To.IsZero() {
		add("ts < ?", q.To)
	}
	if q.Before != nil {
		args = append(args, q.Before.Time, q.Before.ID)
		where = append(where, fmt.Sprintf("(ts, id) < ($%d, $%d)", len(args)-1, len(args)))
	}
	if q.Agent != "" {
		add("agent = ?", q.Agent)
	}
	if q.Host != "" {
		add("lower(host) = lower(?)", q.Host)
	}
	if q.User != "" {
		add("lower(user_name) = lower(?)", q.User)
	}
	if q.Category != "" {
		add("category = ?", q.Category)
	}
	if q.Action != "" {
		add("action = ?", q.Action)
	}
	if q.Outcome != "" {
		add("outcome = ?", q.Outcome)
	}
	if q.SrcIP != "" {
		ip := parseIP(q.SrcIP)
		if ip == nil {
			return Result{}, fmt.Errorf("src_ip %q is not an IP address", q.SrcIP)
		}
		add("src_ip = ?", *ip)
	}
	if q.MinSeverity > 0 {
		add("severity >= ?", q.MinSeverity)
	}
	if q.Text != "" {
		add("message ILIKE '%' || ? || '%'", escapeLike(q.Text))
	}

	sql := "SELECT doc, received FROM events"
	if len(where) > 0 {
		sql += " WHERE " + strings.Join(where, " AND ")
	}
	sql += fmt.Sprintf(" ORDER BY ts DESC, id DESC LIMIT %d", q.Limit+1)

	rows, err := p.pool.Query(ctx, sql, args...)
	if err != nil {
		return Result{}, err
	}
	defer rows.Close()

	var res Result
	for rows.Next() {
		var doc []byte
		var received time.Time
		if err := rows.Scan(&doc, &received); err != nil {
			return Result{}, err
		}
		var e event.Event
		if err := json.Unmarshal(doc, &e); err != nil {
			return Result{}, err
		}
		e.Received = received.UTC()
		res.Events = append(res.Events, e)
	}
	if err := rows.Err(); err != nil {
		return Result{}, err
	}
	if len(res.Events) > q.Limit {
		res.Events = res.Events[:q.Limit]
		last := res.Events[q.Limit-1]
		res.Next = &Cursor{Time: last.Timestamp, ID: last.ID}
	}
	return res, nil
}

// escapeLike makes % and _ in user text match literally.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// DropBefore drops whole daily partitions that end on or before cutoff and
// returns their names. This is how retention is enforced.
func (p *Postgres) DropBefore(ctx context.Context, cutoff time.Time) ([]string, error) {
	rows, err := p.pool.Query(ctx, `SELECT c.relname FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class parent ON parent.oid = i.inhparent
		WHERE parent.relname = 'events' AND parent.relnamespace = current_schema()::regnamespace`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var dropped []string
	for _, n := range names {
		day, err := time.Parse("20060102", strings.TrimPrefix(n, "events_p"))
		if err != nil || !strings.HasPrefix(n, "events_p") {
			continue
		}
		if day.Add(24 * time.Hour).After(cutoff) {
			continue
		}
		if _, err := p.pool.Exec(ctx, "DROP TABLE "+pgx.Identifier{n}.Sanitize()); err != nil {
			return dropped, err
		}
		p.mu.Lock()
		delete(p.partitions, n)
		p.mu.Unlock()
		dropped = append(dropped, n)
	}
	return dropped, nil
}

// Ping implements Store.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

// Close implements Store.
func (p *Postgres) Close() { p.pool.Close() }
