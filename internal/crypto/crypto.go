package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MagicHeader identifies CyberVault encrypted chunks.
	MagicHeader = "CVLT1"
	// SaltSize is 32 bytes (256-bit random salt per vault).
	SaltSize = 32
	// KeySize is 32 bytes (AES-256).
	KeySize = 32
	// NonceSize is 12 bytes (standard AES-GCM nonce).
	NonceSize = 12
	// DefaultPBKDF2Iterations uses 600,000 iterations of PBKDF2-HMAC-SHA256 (OWASP 2025+ recommendation).
	DefaultPBKDF2Iterations = 600000
	// FastTestIterations is only used when explicitly requested via vault KDF params in vault header.
	MinPBKDF2Iterations = 100000
)

// KDFParams stores the key derivation parameters saved in vault.json.
type KDFParams struct {
	Algorithm  string `json:"algorithm"`
	Iterations int    `json:"iterations"`
	SaltHex    string `json:"salt_hex"`
}

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// DeriveKey derives a 256-bit master key from passphrase + salt using PBKDF2-HMAC-SHA256.
func DeriveKey(passphrase string, salt []byte, iterations int) ([]byte, error) {
	if len(salt) < 16 {
		return nil, errors.New("salt too short")
	}
	if iterations < MinPBKDF2Iterations {
		iterations = DefaultPBKDF2Iterations
	}
	return pbkdf2.Key(sha256.New, passphrase, salt, iterations, KeySize)
}

// EncryptChunk encrypts plaintext using AES-256-GCM with a fresh 96-bit random nonce
// and binds associatedData (such as the chunk SHA-256 hex) as AAD.
// Wire format: [5-byte "CVLT1"][4-byte AAD len][12-byte nonce][ciphertext+16-byte GCM tag]
func EncryptChunk(key []byte, plaintext []byte, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid AES-256 key length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := RandomBytes(NonceSize)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, len(MagicHeader)+4+NonceSize+len(ct))
	out = append(out, []byte(MagicHeader)...)
	var aadLenBuf [4]byte
	binary.BigEndian.PutUint32(aadLenBuf[:], uint32(len(aad)))
	out = append(out, aadLenBuf[:]...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptChunk decrypts and authenticates a chunk produced by EncryptChunk.
func DecryptChunk(key []byte, blob []byte, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, errors.New("invalid AES-256 key length")
	}
	headerLen := len(MagicHeader) + 4 + NonceSize
	if len(blob) < headerLen+16 {
		return nil, errors.New("encrypted chunk truncated or corrupted")
	}
	if string(blob[:len(MagicHeader)]) != MagicHeader {
		return nil, errors.New("invalid encrypted chunk magic header")
	}
	aadLen := binary.BigEndian.Uint32(blob[len(MagicHeader) : len(MagicHeader)+4])
	if int(aadLen) != len(aad) {
		return nil, fmt.Errorf("chunk AAD length mismatch (expected %d, got %d)", aadLen, len(aad))
	}
	nonce := blob[len(MagicHeader)+4 : headerLen]
	ct := blob[headerLen:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("AES-256-GCM authentication failed: wrong passphrase or corrupted chunk")
	}
	return pt, nil
}

// FormatRecoveryKey formats a 32-byte master key into a human-printable grouped Base32 recovery key.
func FormatRecoveryKey(masterKey []byte) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(masterKey)
	var parts []string
	for i := 0; i < len(enc); i += 4 {
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		parts = append(parts, enc[i:end])
	}
	return "CVRK-" + strings.Join(parts, "-")
}

// ParseRecoveryKey decodes a CVRK-... recovery key back into the 32-byte master key.
func ParseRecoveryKey(formatted string) ([]byte, error) {
	s := strings.TrimSpace(strings.ToUpper(formatted))
	s = strings.TrimPrefix(s, "CVRK-")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil || len(raw) != KeySize {
		return nil, errors.New("invalid recovery key")
	}
	return raw, nil
}

// ModernTLSConfig returns a TLS 1.3+ config prioritizing hybrid post-quantum key exchange
// (X25519MLKEM768) with strict certificate verification for NAS/Cloud/Ollama HTTPS connections.
func ModernTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP384,
		},
	}
}
