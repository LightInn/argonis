// Package link relie les secondaires au principal.
//
// Sécurité du lien :
//   - TLS 1.3 uniquement, donc échange de clés hybride post-quantique X25519MLKEM768
//     (par défaut en Go) ;
//   - certificat auto-signé du principal, épinglé par son empreinte SHA-256 contenue
//     dans le jeton d'enregistrement (comme le jeton de K3s) : pas d'autorité tierce,
//     pas d'attaque de l'homme du milieu possible même sans VPN ;
//   - chaque secondaire génère sa clé Ed25519 sur place ; la clé privée ne quitte jamais
//     la machine, et chaque requête est signée et horodatée ;
//   - le secondaire ne fait qu'envoyer : le principal ne lui renvoie aucun ordre.
package link

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// LoadOrCreateCert lit le certificat du principal dans dir, ou le crée.
// Renvoie aussi son empreinte SHA-256 (hexadécimal).
func LoadOrCreateCert(dir string) (tls.Certificate, string, error) {
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
		if err := createCert(dir, certPath, keyPath); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, Fingerprint(cert.Certificate[0]), nil
}

// ReadFingerprint lit l'empreinte d'un certificat existant, sans le créer.
func ReadFingerprint(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("certificat illisible")
	}
	return Fingerprint(blk.Bytes), nil
}

// Fingerprint renvoie l'empreinte SHA-256 d'un certificat DER.
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

func createCert(dir, certPath, keyPath string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "argonis " + host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0), // épinglé : la durée n'apporte rien, le renouvellement casserait les secondaires
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"argonis"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) //nolint:gosec // G306 : un certificat est public, lu par les commandes de l'administrateur
}

// ServerTLS renvoie la configuration TLS du principal.
func ServerTLS(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

// ClientTLS renvoie une configuration TLS qui n'accepte que le certificat épinglé.
func ClientTLS(pin string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// La vérification par autorité est remplacée par l'épinglage ci-dessous, contrôlé à
		// chaque connexion, reprise de session comprise (VerifyConnection).
		InsecureSkipVerify: true, //nolint:gosec // G402 : l'autorité est remplacée par l'épinglage de VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || Fingerprint(cs.PeerCertificates[0].Raw) != strings.ToLower(pin) {
				return errors.New("certificat du principal inattendu (empreinte différente du jeton)")
			}
			return nil
		},
	}
}

// ---- Jeton d'enregistrement ----

const tokenPrefix = "argonis1."

// Token est le jeton collé sur le secondaire : empreinte du certificat, secret et,
// depuis v0.2, adresse du lien du principal pour qu'un seul copier-coller suffise.
type Token struct {
	Pin    string // hexadécimal
	Secret string
	URL    string // facultatif : https://principal:8485
}

// String encode le jeton.
func (t Token) String() string {
	pin, _ := hex.DecodeString(t.Pin)
	s := tokenPrefix + base64.RawURLEncoding.EncodeToString(pin) + "." + t.Secret
	if t.URL != "" {
		s += "." + base64.RawURLEncoding.EncodeToString([]byte(t.URL))
	}
	return s
}

// ParseToken décode un jeton, avec ou sans adresse du principal.
func ParseToken(s string) (Token, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	if !ok {
		return Token{}, errors.New("jeton invalide : il doit commencer par " + tokenPrefix)
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return Token{}, errors.New("jeton invalide")
	}
	pin, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(pin) != sha256.Size || parts[1] == "" {
		return Token{}, errors.New("jeton invalide")
	}
	t := Token{Pin: hex.EncodeToString(pin), Secret: parts[1]}
	if len(parts) == 3 {
		u, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !strings.HasPrefix(string(u), "https://") || len(u) > 512 {
			return Token{}, errors.New("jeton invalide : adresse du principal illisible")
		}
		t.URL = string(u)
	}
	return t, nil
}

// ---- Clé de la machine et signature des requêtes ----

// LoadOrCreateKey lit la clé Ed25519 de la machine, ou la crée (0600).
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString(priv.Seed())
		if err := os.WriteFile(path, []byte(enc+"\n"), 0o600); err != nil {
			return nil, err
		}
		return priv, nil
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("clé de machine illisible : %s", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// PublicKeyString encode une clé publique.
func PublicKeyString(priv ed25519.PrivateKey) string {
	// Les 32 derniers octets d'une clé privée Ed25519 sont sa clé publique (crypto/ed25519).
	return base64.StdEncoding.EncodeToString(priv[ed25519.SeedSize:])
}

// ValidPublicKey vérifie l'encodage d'une clé publique Ed25519.
func ValidPublicKey(pub string) bool {
	key, err := base64.StdEncoding.DecodeString(pub)
	return err == nil && len(key) == ed25519.PublicKeySize
}

// En-têtes d'une requête signée.
const (
	HeaderNode      = "Argonis-Node"
	HeaderTime      = "Argonis-Time"
	HeaderSignature = "Argonis-Signature"
)

// MaxClockSkew est l'écart d'horloge toléré entre secondaire et principal.
const MaxClockSkew = 5 * time.Minute

func signedMessage(method, path, node string, ts int64, body []byte) []byte {
	h := sha256.Sum256(body)
	var b bytes.Buffer
	fmt.Fprintf(&b, "argonis-v1\n%s\n%s\n%s\n%d\n%x", method, path, node, ts, h)
	return b.Bytes()
}

// Sign renvoie la signature d'une requête.
func Sign(priv ed25519.PrivateKey, method, path, node string, ts int64, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signedMessage(method, path, node, ts, body)))
}

// Verify contrôle la signature et la fraîcheur d'une requête.
func Verify(pub, method, path, node, tsHeader, sig string, body []byte, now time.Time) error {
	key, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("clé publique invalide")
	}
	ts, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil {
		return errors.New("horodatage invalide")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > MaxClockSkew || d < -MaxClockSkew {
		return fmt.Errorf("horloges trop éloignées (%s) : vérifiez NTP", d.Round(time.Second))
	}
	s, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ed25519.Verify(key, signedMessage(method, path, node, ts, body), s) {
		return errors.New("signature invalide")
	}
	return nil
}
