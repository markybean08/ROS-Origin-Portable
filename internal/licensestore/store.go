// Package licensestore is the SQLite location-key, trial, and device database.
//
// The store used to be a JSON file. Open imports that file the first time a
// .db path (or a path beside a licenses.json) is used, so shops already
// issued keep working. Column additions are idempotent ALTER TABLEs.
package licensestore

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ros-origin-portable/internal/license"

	_ "modernc.org/sqlite"
)

const deviceSafetyCeiling = 50
const routerReplacementInterval = 30 * 24 * time.Hour

// Store is the location-key and trial database.
type Store struct {
	db *sql.DB
}

// Key is one issued location key with its sales and usage summary.
type Key struct {
	Key           string  `json:"key"`
	Label         string  `json:"label"`
	Created       int64   `json:"created"`
	AmountPaid    float64 `json:"amountPaid"`
	PaymentNote   string  `json:"paymentNote"`
	Status        string  `json:"status"`
	Refunded      bool    `json:"refunded"`
	RevokedReason string  `json:"revokedReason"`
	RevokedAt     int64   `json:"revokedAt"`
	ActivePCs     int     `json:"activePcs"`
	LastSeen      int64   `json:"lastSeen"`
	LastIP        string  `json:"lastIp"`
}

// Stats are the KPI counters shown on the admin dashboard.
type Stats struct {
	ActiveShops7d   int     `json:"activeShops7d"`
	ActivePCs7d     int     `json:"activePcs7d"`
	OnlineToday     int     `json:"onlineToday"`
	ActiveTrials    int     `json:"activeTrials"`
	ExpiredApps     int     `json:"expiredApps"`
	NetSales        float64 `json:"netSales"`
	PaidLicenses    int     `json:"paidLicenses"`
	AverageDonation float64 `json:"averageDonation"`
}

type legacyDatabase struct {
	Keys []struct {
		Key      string   `json:"key"`
		Label    string   `json:"label"`
		Created  int64    `json:"created"`
		Machines []string `json:"machines"`
	} `json:"keys"`
	Trials []struct {
		MachineID string `json:"machineId"`
		Expires   int64  `json:"expires"`
	} `json:"trials"`
}

const schema = `
CREATE TABLE IF NOT EXISTS license_lans (
 license_key TEXT PRIMARY KEY, gateway_mac TEXT NOT NULL, public_ip TEXT NOT NULL, anchor_device TEXT NOT NULL,
 UNIQUE(public_ip,gateway_mac)
);
CREATE TABLE IF NOT EXISTS used_trials (machine_id TEXT PRIMARY KEY) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS licenses (
  license_key TEXT PRIMARY KEY,
  shop_name TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS activated_devices (
  license_key TEXT NOT NULL,
  device_id TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL DEFAULT 0,
  last_seen_at INTEGER NOT NULL DEFAULT 0,
  last_ip TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (license_key, device_id)
);
CREATE TABLE IF NOT EXISTS trials (
  machine_id TEXT PRIMARY KEY,
  trial_expires_at INTEGER NOT NULL DEFAULT 0,
  last_seen_at INTEGER NOT NULL DEFAULT 0,
  last_ip TEXT NOT NULL DEFAULT ''
);`

// columns added after the first release; applied with ALTER TABLE when absent.
var addedColumns = []struct{ table, name, ddl string }{
	{"license_lans", "last_router_change", "ALTER TABLE license_lans ADD COLUMN last_router_change INTEGER"},
	{"trials", "created_ip", "ALTER TABLE trials ADD COLUMN created_ip TEXT NOT NULL DEFAULT ''"},
	{"licenses", "amount_paid", "ALTER TABLE licenses ADD COLUMN amount_paid REAL NOT NULL DEFAULT 0"},
	{"licenses", "payment_note", "ALTER TABLE licenses ADD COLUMN payment_note TEXT NOT NULL DEFAULT ''"},
	{"licenses", "is_refunded", "ALTER TABLE licenses ADD COLUMN is_refunded INTEGER NOT NULL DEFAULT 0"},
	{"licenses", "revoked_reason", "ALTER TABLE licenses ADD COLUMN revoked_reason TEXT NOT NULL DEFAULT ''"},
	{"licenses", "revoked_at", "ALTER TABLE licenses ADD COLUMN revoked_at INTEGER"},
}

// Open opens (or creates) the SQLite database at path. A .json path is kept
// working by using the sibling .db file and importing the JSON once.
func Open(path string) (*Store, error) {
	dbPath, legacyPath := resolvePaths(path)
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil && filepath.Dir(dbPath) != "." {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.migrateColumns(); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS trial_origin ON trials(created_ip,trial_expires_at);
 CREATE INDEX IF NOT EXISTS trial_expiry ON trials(trial_expires_at);
 CREATE INDEX IF NOT EXISTS device_lookup ON activated_devices(device_id);`); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.importLegacy(legacyPath); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the underlying SQLite database. Callers that open a store in
// a temporary directory (tests) must close it before removing that directory:
// on Windows an open WAL database keeps licenses.db locked.
func (s *Store) Close() error {
	return s.db.Close()
}

func resolvePaths(path string) (dbPath, legacyPath string) {
	if strings.HasSuffix(path, ".db") {
		return path, filepath.Join(filepath.Dir(path), "licenses.json")
	}
	if strings.HasSuffix(path, ".json") {
		return strings.TrimSuffix(path, ".json") + ".db", path
	}
	return path + ".db", filepath.Join(filepath.Dir(path), "licenses.json")
}

func (s *Store) migrateColumns() error {
	for _, c := range addedColumns {
		var count int
		err := s.db.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.name,
		).Scan(&count)
		if err != nil {
			return err
		}
		if count == 0 {
			if _, err := s.db.Exec(c.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) importLegacy(path string) error {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM licenses`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	var legacy legacyDatabase
	if json.Unmarshal(b, &legacy) != nil {
		return errors.New("legacy license database is unreadable")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range legacy.Keys {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO licenses (license_key, shop_name, created_at, status) VALUES (?, ?, ?, 'active')`,
			k.Key, k.Label, k.Created,
		); err != nil {
			return err
		}
		for _, m := range k.Machines {
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO activated_devices (license_key, device_id, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)`,
				k.Key, m, k.Created, k.Created,
			); err != nil {
				return err
			}
		}
	}
	for _, tr := range legacy.Trials {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO trials (machine_id, trial_expires_at) VALUES (?, ?)`,
			tr.MachineID, tr.Expires,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CreateKey is the single-key entry point used by licensectl.
func (s *Store) CreateKey(label string, amountPaid float64, paymentNote string) (string, error) {
	keys, err := s.CreateKeys(label, amountPaid, paymentNote, 1)
	if err != nil {
		return "", err
	}
	return keys[0], nil
}

// CreateKeys records one payment across a batch. A key has no license_lans
// row until the buyer redeems it on a physical router.
func (s *Store) CreateKeys(label string, amountPaid float64, paymentNote string, quantity int) ([]string, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 80 {
		return nil, errors.New("enter a shop or reseller name of 1 to 80 bytes")
	}
	if quantity < 1 || quantity > 50 {
		return nil, errors.New("quantity must be between 1 and 50")
	}
	cents := math.Round(amountPaid * 100)
	if math.IsNaN(cents) || math.IsInf(cents, 0) || amountPaid < 0 || cents > 1<<52 || cents/100 != amountPaid {
		return nil, errors.New("enter a nonnegative payment with at most two decimal places")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	total := int64(cents)
	keys := make([]string, 0, quantity)
	now := time.Now().Unix()
	for i := 0; i < quantity; i++ {
		key, err := newKey()
		if err != nil {
			return nil, err
		}
		share := total / int64(quantity)
		if int64(i) < total%int64(quantity) {
			share++
		}
		_, err = tx.Exec(`INSERT INTO licenses(license_key,shop_name,created_at,status,amount_paid,payment_note)
    VALUES(?,?,?,'active',?,?)`, key, label, now, float64(share)/100, strings.TrimSpace(paymentNote))
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return keys, nil
}

// Activate binds a machine to a location key and returns licensed claims.
func (s *Store) Activate(key, machine string, now time.Time) (license.Claims, error) {
	return s.ActivateLAN(key, machine, "", "", now, false)
}

var ErrNoLAN = errors.New("no active LAN license")
var ErrTrialQuota = errors.New("daily trial limit reached")

// ActivateLAN checks the router binding and reserves a seat in one transaction.
// Legacy renewals are limited to existing pre-LAN registrations.
func (s *Store) ActivateLAN(key, machine, mac, ip string, now time.Time, automatic bool) (license.Claims, error) {
	var empty license.Claims
	if strings.TrimSpace(machine) == "" {
		return empty, errors.New("missing device identifier")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	key = strings.ToUpper(strings.TrimSpace(key))
	if automatic {
		err = tx.QueryRow(`SELECT n.license_key FROM license_lans n JOIN licenses l USING(license_key)
    WHERE n.public_ip=? AND n.gateway_mac=? AND l.status='active'`, ip, mac).Scan(&key)
		if err == sql.ErrNoRows {
			return empty, ErrNoLAN
		}
		if err != nil {
			return empty, err
		}
	}
	var item Key
	err = tx.QueryRow(`SELECT license_key,shop_name,status FROM licenses WHERE license_key=?`, key).Scan(&item.Key, &item.Label, &item.Status)
	if err == sql.ErrNoRows {
		return empty, errors.New("unknown license key")
	}
	if err != nil {
		return empty, err
	}
	if item.Status != "active" {
		return empty, errRevoked
	}
	if mac == "" {
		if err = legacyLocation(tx, key, machine); err != nil {
			return empty, err
		}
	}
	if mac != "" && !automatic {
		if err = bindLAN(tx, key, machine, mac, ip, now); err != nil {
			return empty, err
		}
	}
	_, err = tx.Exec(`INSERT INTO activated_devices(license_key,device_id,first_seen_at,last_seen_at,last_ip)
 SELECT ?,?,?,?,? WHERE (SELECT count(*) FROM activated_devices WHERE license_key=?) < ?
 ON CONFLICT(license_key,device_id) DO NOTHING`, key, machine, now.Unix(), now.Unix(), ip, key, deviceSafetyCeiling)
	if err != nil {
		return empty, err
	}
	res, err := tx.Exec(`UPDATE activated_devices SET last_seen_at=?,last_ip=? WHERE license_key=? AND device_id=?`, now.Unix(), ip, key, machine)
	if err = requireRow(res, err); err == sql.ErrNoRows {
		return empty, errors.New("this location has reached its device registration safety limit; contact the license administrator")
	} else if err != nil {
		return empty, err
	}
	claims := licensedClaims(item, machine, now)
	claims.GatewayMAC = mac
	return claims, tx.Commit()
}

// Only the anchor PC may update the public IP on an unchanged router, or
// replace the router at an unchanged IP. Ordinary renewals preserve the cooldown.
func bindLAN(tx *sql.Tx, key, machine, mac, ip string, now time.Time) error {
	var router, address, anchor string
	var lastChange sql.NullInt64
	err := tx.QueryRow(`SELECT gateway_mac,public_ip,anchor_device,last_router_change FROM license_lans WHERE license_key=?`, key).Scan(&router, &address, &anchor, &lastChange)
	switch {
	case err == sql.ErrNoRows:
		_, err = tx.Exec(`INSERT INTO license_lans(license_key,gateway_mac,public_ip,anchor_device) VALUES(?,?,?,?)`, key, mac, ip, machine)
	case err != nil:
		return err
	case router == mac && address == ip:
		return nil
	case anchor != machine:
		return errors.New("only the original activating PC can update the location binding")
	case router == mac:
		_, err = tx.Exec(`UPDATE license_lans SET public_ip=? WHERE license_key=?`, ip, key)
	case address != ip:
		return errors.New("router replacement requires the original public IPv4 address or an admin reset")
	case lastChange.Valid && now.Before(time.Unix(lastChange.Int64, 0).Add(routerReplacementInterval)):
		return errors.New("a router replacement is allowed once every 30 days; contact the administrator for a reset")
	default:
		_, err = tx.Exec(`UPDATE license_lans SET gateway_mac=?,last_router_change=? WHERE license_key=?`, mac, now.Unix(), key)
	}
	if err != nil {
		return errors.New("could not register this router; check for an existing location binding")
	}
	return nil
}

var errRevoked = errors.New("License revoked")

// Revoked reports whether err means the key was revoked.
func Revoked(err error) bool { return errors.Is(err, errRevoked) }

func keyID(key string) string { sum := sha256.Sum256([]byte(key)); return hex.EncodeToString(sum[:]) }

func licensedClaims(item Key, machine string, now time.Time) license.Claims {
	return license.Claims{
		State:     license.StateLicensed,
		MachineID: machine,
		Expires:   now.Add(7 * 24 * time.Hour).Unix(),
		KeyID:     keyID(item.Key),
		Issued:    now.Unix(),
		Location:  item.Label,
	}
}

// Trial starts the single 5-day Pro trial for a machine, or reports the one already used.
func (s *Store) Trial(machine string, now time.Time) (license.Claims, string, error) {
	return s.TrialFromIP(machine, "", now)
}

func (s *Store) TrialFromIP(machine, ip string, now time.Time) (license.Claims, string, error) {
	// Revoking a paid seat must not silently start a fresh Pro trial on that PC.
	var revoked bool
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM activated_devices d
 JOIN licenses l USING(license_key) WHERE d.device_id=? AND l.status='revoked')`, machine).Scan(&revoked); err != nil {
		return license.Claims{}, "", err
	}
	if revoked {
		return license.Claims{}, license.StateFree, errRevoked
	}
	// Keep a compact spent-device marker after purging expired trial details.
	_, err := s.db.Exec(`INSERT INTO trials(machine_id,trial_expires_at,created_ip) SELECT ?,?,?
 WHERE NOT EXISTS(SELECT 1 FROM used_trials WHERE machine_id=?)
 AND (SELECT count(*) FROM trials WHERE created_ip=? AND trial_expires_at>?) < 10
 ON CONFLICT(machine_id) DO NOTHING`, machine, now.Add(license.TrialLength).Unix(), ip, machine, ip, now.Add(license.TrialLength-24*time.Hour).Unix())
	if err != nil {
		return license.Claims{}, "", err
	}
	claims, state, err := s.trialState(machine, now)
	if state == license.StateFree && err == nil {
		var spent bool
		err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM used_trials WHERE machine_id=?)`, machine).Scan(&spent)
		if err == nil && spent {
			return license.Claims{}, license.StateTrialExpired, nil
		}
		if err == nil {
			err = ErrTrialQuota
		}
	}
	return claims, state, err
}

func (s *Store) CleanupTrials(now time.Time) error {
	cutoff := now.Add(-30 * 24 * time.Hour).Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(`INSERT OR IGNORE INTO used_trials SELECT machine_id FROM trials WHERE trial_expires_at<?`, cutoff); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM trials WHERE trial_expires_at<?`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}

// Status re-checks a previously issued machine against the database.
func (s *Store) Status(machine string, claims license.Claims, now time.Time) (license.Claims, string, error) {
	return s.RenewLAN(machine, claims, "", "", now)
}

// RenewLAN verifies the signed receipt's seat in the same transaction that
// seeds a pre-LAN key or refreshes its public IPv4 after an ISP address change.
func (s *Store) RenewLAN(machine string, claims license.Claims, mac, ip string, now time.Time) (license.Claims, string, error) {
	if claims.MachineID != machine {
		return license.Claims{}, "", errors.New("token does not match this PC")
	}
	if claims.State != license.StateLicensed {
		return s.trialState(machine, now)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return license.Claims{}, "", err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT l.license_key,l.shop_name,l.status FROM licenses l JOIN activated_devices d USING(license_key) WHERE d.device_id=?`, machine)
	if err != nil {
		return license.Claims{}, "", err
	}
	var item Key
	for rows.Next() {
		var k Key
		if err = rows.Scan(&k.Key, &k.Label, &k.Status); err != nil {
			rows.Close()
			return license.Claims{}, "", err
		}
		if keyID(k.Key) == claims.KeyID || k.Key == claims.KeyID {
			item = k
			break
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return license.Claims{}, "", err
	}
	if item.Key == "" {
		return license.Claims{}, license.StateFree, nil
	}
	if item.Status != "active" {
		return license.Claims{}, license.StateFree, errRevoked
	}
	if mac != "" {
		if err = bindLAN(tx, item.Key, machine, mac, ip, now); err != nil {
			return license.Claims{}, "", err
		}
	} else if err = legacyLocation(tx, item.Key, machine); err != nil {
		return license.Claims{}, license.StateFree, nil
	}
	next := licensedClaims(item, machine, now)
	next.GatewayMAC = mac
	return next, next.State, tx.Commit()
}

// Grandfather an existing pre-LAN registration until an upgraded PC binds
// the router. A client without a gateway cannot claim a new reseller key.
func legacyLocation(tx *sql.Tx, key, machine string) error {
	var existing bool
	err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM activated_devices WHERE license_key=? AND device_id=?)
 AND NOT EXISTS(SELECT 1 FROM license_lans WHERE license_key=?)`, key, machine, key).Scan(&existing)
	if err != nil {
		return err
	}
	if !existing {
		return errors.New("update ROS Origin Portable to activate or renew on this router")
	}
	return nil
}

func (s *Store) trialState(machine string, now time.Time) (license.Claims, string, error) {
	var expires int64
	err := s.db.QueryRow(`SELECT trial_expires_at FROM trials WHERE machine_id = ?`, machine).Scan(&expires)
	if err == sql.ErrNoRows {
		return license.Claims{}, license.StateFree, nil
	}
	if err != nil {
		return license.Claims{}, "", err
	}
	if now.Unix() >= expires {
		return license.Claims{}, license.StateTrialExpired, nil
	}
	return license.Claims{State: license.StateTrialActive, MachineID: machine, Expires: expires},
		license.StateTrialActive, nil
}

// Checkin records a device sighting for the usage counters. Activation and
// trial creation insert the rows; a check-in only refreshes them.
func (s *Store) Checkin(machine, ip string, now time.Time) {
	if machine == "" {
		return
	}
	_, _ = s.db.Exec(
		`UPDATE activated_devices SET last_seen_at = ?, last_ip = ? WHERE device_id = ?`,
		now.Unix(), ip, machine)
	_, _ = s.db.Exec(
		`UPDATE trials SET last_seen_at = ?, last_ip = ? WHERE machine_id = ?`,
		now.Unix(), ip, machine)
}

// Stats returns the dashboard KPI counters at now.
func (s *Store) Stats(now time.Time) (Stats, error) {
	var st Stats
	day := now.Add(-24 * time.Hour).Unix()
	week := now.Add(-7 * 24 * time.Hour).Unix()
	queries := []struct {
		dest *int
		sql  string
		args []any
	}{
		{&st.ActiveShops7d, `SELECT COUNT(DISTINCT d.license_key) FROM activated_devices d
			JOIN licenses l ON l.license_key = d.license_key
			WHERE d.last_seen_at >= ? AND l.status = 'active'`, []any{week}},
		{&st.ActivePCs7d, `SELECT COUNT(DISTINCT device_id) FROM activated_devices WHERE last_seen_at >= ?`, []any{week}},
		{&st.OnlineToday, `SELECT COUNT(DISTINCT device_id) FROM activated_devices WHERE last_seen_at >= ?`, []any{day}},
		{&st.ActiveTrials, `SELECT COUNT(*) FROM trials WHERE trial_expires_at > ?`, []any{now.Unix()}},
		{&st.ExpiredApps, `SELECT COUNT(*) FROM (
			SELECT machine_id FROM trials WHERE trial_expires_at <= ?
			UNION
			SELECT machine_id FROM used_trials
		)`, []any{now.Unix()}},
		{&st.PaidLicenses, `SELECT COUNT(*) FROM licenses WHERE amount_paid > 0 AND is_refunded = 0`, nil},
	}
	for _, q := range queries {
		if err := s.db.QueryRow(q.sql, q.args...).Scan(q.dest); err != nil {
			return st, err
		}
	}
	var avg sql.NullFloat64
	if err := s.db.QueryRow(
		`SELECT COALESCE(SUM(amount_paid), 0), AVG(CASE WHEN amount_paid > 0 THEN amount_paid END)
		 FROM licenses WHERE is_refunded = 0`,
	).Scan(&st.NetSales, &avg); err != nil {
		return st, err
	}
	if avg.Valid {
		st.AverageDonation = avg.Float64
	}
	return st, nil
}

// ListKeys returns every issued key with usage summary, newest first.
func (s *Store) ListKeys(now time.Time) ([]Key, error) {
	week := now.Add(-7 * 24 * time.Hour).Unix()
	rows, err := s.db.Query(`
		SELECT l.license_key, l.shop_name, l.created_at, l.amount_paid, l.payment_note, l.status,
		       l.is_refunded, l.revoked_reason, COALESCE(l.revoked_at, 0),
		       (SELECT COUNT(*) FROM activated_devices d WHERE d.license_key = l.license_key AND d.last_seen_at >= ?),
		       (SELECT COALESCE(MAX(last_seen_at), 0) FROM activated_devices d WHERE d.license_key = l.license_key),
		       (SELECT last_ip FROM activated_devices d WHERE d.license_key = l.license_key ORDER BY last_seen_at DESC LIMIT 1)
		FROM licenses l ORDER BY l.created_at DESC`, week)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Key
	for rows.Next() {
		var k Key
		var lastIP sql.NullString
		if err := rows.Scan(&k.Key, &k.Label, &k.Created, &k.AmountPaid, &k.PaymentNote, &k.Status,
			&k.Refunded, &k.RevokedReason, &k.RevokedAt, &k.ActivePCs, &k.LastSeen, &lastIP); err != nil {
			return nil, err
		}
		k.LastIP = lastIP.String
		out = append(out, k)
	}
	return out, rows.Err()
}

// Revoke marks a key revoked, optionally flagging the payment as refunded.
func (s *Store) Revoke(key, reason string, refunded bool, now time.Time) error {
	res, err := s.db.Exec(`
		UPDATE licenses SET status = 'revoked', revoked_reason = ?, revoked_at = ?,
		  is_refunded = CASE WHEN ? THEN 1 ELSE is_refunded END
		WHERE license_key = ?`, strings.TrimSpace(reason), now.Unix(), refunded, key)
	return requireRow(res, err)
}

// Restore returns a revoked key to active use.
func (s *Store) Restore(key string) error {
	res, err := s.db.Exec(`
		UPDATE licenses SET status = 'active', is_refunded = 0, revoked_reason = '', revoked_at = NULL
		WHERE license_key = ?`, key)
	return requireRow(res, err)
}

// UnbindDevices frees every PC seat on a key so PCs can activate again.
func (s *Store) UnbindDevices(key string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err = tx.QueryRow(`SELECT 1 FROM licenses WHERE license_key=?`, key).Scan(&exists); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM license_lans WHERE license_key=?`, key); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM activated_devices WHERE license_key=?`, key); err != nil {
		return err
	}
	return tx.Commit()
}

func requireRow(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func newKey() (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ23456789"
	bound := big.NewInt(int64(len(alphabet)))
	var encoded [16]byte
	for i := range encoded {
		index, err := rand.Int(rand.Reader, bound)
		if err != nil {
			return "", err
		}
		encoded[i] = alphabet[index.Int64()]
	}
	return "ROSO-" + string(encoded[0:4]) + "-" + string(encoded[4:8]) + "-" + string(encoded[8:12]) + "-" + string(encoded[12:16]), nil
}

// SignClaims is a small helper for the HTTP layer.
func SignClaims(priv ed25519.PrivateKey, claims license.Claims) (string, error) {
	return license.Sign(priv, claims)
}
