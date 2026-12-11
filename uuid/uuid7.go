package uuid7_utils

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"
)

var (
	ErrInvalidUUIDv7       = errors.New("invalid UUIDv7")
	ErrTimestampOutOfRange = errors.New("UUIDv7 timestamp out of range")
)

const maxTimestamp = 0xFFFFFFFFFFFF

// Uuidv7 generates a new UUIDv7.
func Uuidv7() ([16]byte, error) {
	var value [16]byte

	// Generate random bytes.
	if _, err := rand.Read(value[:]); err != nil {
		return value, err
	}

	// Current Unix timestamp in milliseconds.
	timestamp := time.Now().UnixMilli()

	if timestamp < 0 || timestamp > maxTimestamp {
		return [16]byte{}, ErrTimestampOutOfRange
	}

	ts := uint64(timestamp)

	// Write 48-bit timestamp (big-endian).
	value[0] = byte(ts >> 40)
	value[1] = byte(ts >> 32)
	value[2] = byte(ts >> 24)
	value[3] = byte(ts >> 16)
	value[4] = byte(ts >> 8)
	value[5] = byte(ts)

	// Set UUID version 7.
	value[6] = (value[6] & 0x0F) | 0x70

	// Set RFC 9562 variant.
	value[8] = (value[8] & 0x3F) | 0x80

	return value, nil
}

// Uuidv7String generates a new UUIDv7 string.
func Uuidv7String() (string, error) {
	value, err := Uuidv7()
	if err != nil {
		return "", err
	}

	return Uuidv7ToString(value), nil
}

// Uuidv7ToString converts UUID bytes to a standard UUID string.
func Uuidv7ToString(u [16]byte) string {
	var result [36]byte

	hex.Encode(result[0:8], u[0:4])
	result[8] = '-'

	hex.Encode(result[9:13], u[4:6])
	result[13] = '-'

	hex.Encode(result[14:18], u[6:8])
	result[18] = '-'

	hex.Encode(result[19:23], u[8:10])
	result[23] = '-'

	hex.Encode(result[24:36], u[10:16])

	return string(result[:])
}

// Uuidv7FromString validates and decodes a UUIDv7 string.
// Accepts standard UUID notation and unpadded URL-safe Base64.
func Uuidv7FromString(s string) ([16]byte, error) {
	var u [16]byte

	switch len(s) {
	case 36:
		// Validate hyphen positions.
		if s[8] != '-' || s[13] != '-' ||
			s[18] != '-' || s[23] != '-' {
			return u, ErrInvalidUUIDv7
		}

		// Remove hyphens.
		var compact [32]byte

		copy(compact[0:8], s[0:8])
		copy(compact[8:12], s[9:13])
		copy(compact[12:16], s[14:18])
		copy(compact[16:20], s[19:23])
		copy(compact[20:32], s[24:36])

		if _, err := hex.Decode(u[:], compact[:]); err != nil {
			return [16]byte{}, ErrInvalidUUIDv7
		}

	case 22:
		// Decode unpadded URL-safe Base64.
		n, err := base64.RawURLEncoding.Decode(u[:], []byte(s))
		if err != nil || n != 16 {
			return [16]byte{}, ErrInvalidUUIDv7
		}

	default:
		return u, ErrInvalidUUIDv7
	}

	if !isUUIDv7(u) {
		return [16]byte{}, ErrInvalidUUIDv7
	}

	return u, nil
}

// IsValidUuidv7 reports whether s represents a valid UUIDv7.
func IsValidUuidv7(s string) bool {
	_, err := Uuidv7FromString(s)
	return err == nil
}

// isUUIDv7 validates the UUID version and variant bits.
func isUUIDv7(u [16]byte) bool {
	return u[6]>>4 == 7 && u[8]&0xC0 == 0x80
}
