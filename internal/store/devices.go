package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const devicesSchema = `
CREATE TABLE IF NOT EXISTS pair_codes (
	hash TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	recipient TEXT NOT NULL,
	post_quantum INTEGER NOT NULL,
	verification TEXT NOT NULL,
	status TEXT NOT NULL,
	created_at TEXT NOT NULL,
	decided_at TEXT NOT NULL DEFAULT '',
	last_used TEXT NOT NULL DEFAULT '',
	remote_addr TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS challenges (
	id TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	answer_hash TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	hash TEXT PRIMARY KEY,
	device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
	expires_at TEXT NOT NULL
);
`

// États d'un appareil.
const (
	DevicePending  = "pending"
	DeviceApproved = "approved"
	DeviceRejected = "rejected"
	DeviceRevoked  = "revoked"
)

// Durées de l'appairage et des sessions.
const (
	PairCodeTTL  = 10 * time.Minute
	ChallengeTTL = 2 * time.Minute
	SessionTTL   = 15 * time.Minute
)

// Erreurs de l'appairage.
var (
	ErrBadPairCode   = errors.New("code d'appairage invalide, expiré ou déjà utilisé")
	ErrNotApproved   = errors.New("appareil non approuvé ou révoqué")
	ErrBadChallenge  = errors.New("défi invalide ou expiré")
	ErrBadSession    = errors.New("session invalide ou expirée")
	ErrPendingDevice = errors.New("trop d'appareils en attente de confirmation")
)

// Device est un appareil appairé (application desktop).
type Device struct {
	ID           string
	Name         string
	Recipient    string
	PostQuantum  bool
	Verification string
	Status       string
	CreatedAt    time.Time
	DecidedAt    time.Time
	LastUsed     time.Time
	RemoteAddr   string
	// Folder : un appareil limité à un dossier ne lit que ses cibles, et n'écrit rien ("" : tout
	// le parc, lecture et écriture ; store.NoFolder : les cibles sans dossier).
	Folder string
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashOf(s string) string { return tokenHash(s) }

// VerificationCode calcule le code à 6 chiffres que l'humain compare entre
// l'appareil et le dashboard.
func VerificationCode(code, recipient string) string {
	h := sha256.Sum256([]byte("argonis-pair-v1\n" + code + "\n" + recipient))
	n := binary.BigEndian.Uint64(h[:8]) % 1_000_000
	return fmt.Sprintf("%03d %03d", n/1000, n%1000)
}

// CreatePairCode crée un code d'appairage à usage unique.
func (s *Store) CreatePairCode(ctx context.Context) (string, time.Time, error) {
	return s.CreatePairCodeFor(ctx, "")
}

// CreatePairCodeFor crée un code d'appairage à usage unique ; avec un dossier, l'appareil
// appairé ne lira que ses cibles, sans rien pouvoir écrire.
func (s *Store) CreatePairCodeFor(ctx context.Context, folder string) (string, time.Time, error) {
	if err := CheckAccessFolder(folder); err != nil {
		return "", time.Time{}, err
	}
	code, err := randomToken(16)
	if err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().UTC().Add(PairCodeTTL)
	_, err = s.exec(ctx, `INSERT INTO pair_codes(hash, created_at, expires_at, folder) VALUES (?, ?, ?, ?)`,
		hashOf(code), now(), exp.Format(time.RFC3339), folder)
	return code, exp, err
}

// PairDevice consomme le code et enregistre l'appareil en attente de confirmation.
func (s *Store) PairDevice(ctx context.Context, code, name, recipient string, pq bool, remote string) (Device, error) {
	var d Device
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM pair_codes WHERE expires_at < ?`, now()); err != nil {
			return err
		}
		var folder string
		err := tx.QueryRowContext(ctx, `DELETE FROM pair_codes WHERE hash=? RETURNING folder`, hashOf(code)).Scan(&folder)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBadPairCode
		}
		if err != nil {
			return err
		}
		var pending int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE status=?`, DevicePending).Scan(&pending); err != nil {
			return err
		}
		if pending >= 10 {
			return ErrPendingDevice
		}
		id, err := randomToken(16)
		if err != nil {
			return err
		}
		d = Device{
			ID: id, Name: name, Recipient: recipient, PostQuantum: pq, Verification: VerificationCode(code, recipient),
			Status: DevicePending, CreatedAt: time.Now().UTC(), RemoteAddr: remote, Folder: folder,
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO devices(id, name, recipient, post_quantum, verification, status, created_at, remote_addr, folder)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, d.ID, d.Name, d.Recipient, d.PostQuantum, d.Verification, d.Status, now(), remote, folder)
		return err
	})
	return d, err
}

// SetDeviceStatus approuve, refuse ou révoque un appareil. Une révocation ferme ses sessions.
func (s *Store) SetDeviceStatus(ctx context.Context, id, status string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var cur string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM devices WHERE id=?`, id).Scan(&cur); err != nil {
			return err
		}
		if !deviceMove(cur, status) {
			return fmt.Errorf("appareil déjà %s", cur)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET status=?, decided_at=? WHERE id=?`, status, now(), id); err != nil {
			return err
		}
		if status == DeviceApproved {
			return nil
		}
		return execEach(ctx, tx, []string{id}, `DELETE FROM sessions WHERE device_id=?`, `DELETE FROM challenges WHERE device_id=?`)
	})
}

// deviceMove : une demande en attente s'approuve ou se refuse ; un appareil en attente ou
// approuvé se révoque.
func deviceMove(cur, status string) bool {
	switch status {
	case DeviceApproved, DeviceRejected:
		return cur == DevicePending
	case DeviceRevoked:
		return cur == DeviceApproved || cur == DevicePending
	}
	return true
}

// GetDevice lit un appareil.
func (s *Store) GetDevice(ctx context.Context, id string) (Device, error) {
	ds, err := s.devices(ctx, `WHERE id=?`, id)
	if err != nil {
		return Device{}, err
	}
	if len(ds) == 0 {
		return Device{}, sql.ErrNoRows
	}
	return ds[0], nil
}

// Devices liste les appareils, en attente d'abord. Les appareils refusés sont oubliés après un jour.
func (s *Store) Devices(ctx context.Context) ([]Device, error) {
	cutoff := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	if _, err := s.exec(ctx, `DELETE FROM devices WHERE status=? AND decided_at < ?`, DeviceRejected, cutoff); err != nil {
		return nil, err
	}
	// Une demande non confirmée en 30 min expire.
	exp := time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)
	if _, err := s.exec(ctx, `DELETE FROM devices WHERE status=? AND created_at < ?`, DevicePending, exp); err != nil {
		return nil, err
	}
	return s.devices(ctx, `ORDER BY status <> 'pending', status <> 'approved', created_at DESC`)
}

func (s *Store) devices(ctx context.Context, where string, args ...any) ([]Device, error) {
	//nolint:gosec // G202 : where est une constante de ce paquet, les valeurs passent par args
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, recipient, post_quantum, verification, status, created_at, decided_at,
		last_used, remote_addr, folder FROM devices `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var created, decided, used string
		if err := rows.Scan(&d.ID, &d.Name, &d.Recipient, &d.PostQuantum, &d.Verification, &d.Status, &created, &decided,
			&used, &d.RemoteAddr, &d.Folder); err != nil {
			return nil, err
		}
		d.CreatedAt, d.DecidedAt, d.LastUsed = ParseTime(created), ParseTime(decided), ParseTime(used)
		out = append(out, d)
	}
	return out, rows.Err()
}

// CreateChallenge enregistre un défi pour un appareil approuvé ; answer est le clair attendu.
func (s *Store) CreateChallenge(ctx context.Context, deviceID, answer string) (string, error) {
	d, err := s.GetDevice(ctx, deviceID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && d.Status != DeviceApproved) {
		return "", ErrNotApproved
	}
	if err != nil {
		return "", err
	}
	id, err := randomToken(16)
	if err != nil {
		return "", err
	}
	if _, err := s.exec(ctx, `DELETE FROM challenges WHERE expires_at < ?`, now()); err != nil {
		return "", err
	}
	_, err = s.exec(ctx, `INSERT INTO challenges(id, device_id, answer_hash, expires_at) VALUES (?, ?, ?, ?)`,
		id, deviceID, hashOf(answer), time.Now().UTC().Add(ChallengeTTL).Format(time.RFC3339))
	return id, err
}

// OpenSession consomme le défi et, si la réponse est juste, ouvre une session.
func (s *Store) OpenSession(ctx context.Context, deviceID, challengeID, answer string) (string, time.Time, error) {
	var token string
	exp := time.Now().UTC().Add(SessionTTL)
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var hash, expires, status string
		err := tx.QueryRowContext(ctx, `SELECT c.answer_hash, c.expires_at, d.status FROM challenges c JOIN devices d ON d.id=c.device_id
			WHERE c.id=? AND c.device_id=?`, challengeID, deviceID).Scan(&hash, &expires, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBadChallenge
		}
		if err != nil {
			return err
		}
		// Usage unique, même en cas d'échec.
		if _, err := tx.ExecContext(ctx, `DELETE FROM challenges WHERE id=?`, challengeID); err != nil {
			return err
		}
		if status != DeviceApproved {
			return ErrNotApproved
		}
		if ParseTime(expires).Before(time.Now()) || !constantTimeEqual(hash, hashOf(answer)) {
			return ErrBadChallenge
		}
		token, err = newSession(ctx, tx, deviceID, exp)
		return err
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return token, exp, nil
}

// newSession crée une session pour l'appareil (et oublie les sessions expirées).
func newSession(ctx context.Context, tx *sql.Tx, deviceID string, exp time.Time) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, now()); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(hash, device_id, expires_at) VALUES (?, ?, ?)`,
		hashOf(token), deviceID, exp.Format(time.RFC3339)); err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE devices SET last_used=? WHERE id=?`, now(), deviceID)
	return token, err
}

// CheckSession renvoie l'appareil d'une session valide.
func (s *Store) CheckSession(ctx context.Context, token string) (string, error) {
	id, _, err := s.CheckSessionScope(ctx, token)
	return id, err
}

// CheckSessionScope renvoie l'appareil d'une session valide et le dossier auquel il est limité
// ("" : tout le parc).
func (s *Store) CheckSessionScope(ctx context.Context, token string) (deviceID, folder string, err error) {
	var expires, status string
	err = s.db.QueryRowContext(ctx, `SELECT s.device_id, s.expires_at, d.status, d.folder FROM sessions s JOIN devices d ON d.id=s.device_id
		WHERE s.hash=?`, hashOf(token)).Scan(&deviceID, &expires, &status, &folder)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrBadSession
	}
	if err != nil {
		return "", "", err
	}
	if status != DeviceApproved || ParseTime(expires).Before(time.Now()) {
		return "", "", ErrBadSession
	}
	return deviceID, folder, nil
}

// CloseSession ferme une session.
func (s *Store) CloseSession(ctx context.Context, token string) error {
	_, err := s.exec(ctx, `DELETE FROM sessions WHERE hash=?`, hashOf(token))
	return err
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range len(a) {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
