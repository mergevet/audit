package roles

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	// TOTPDefaultDigits is the default code length.
	TOTPDefaultDigits = 6
	// TOTPDefaultPeriod is the default time step in seconds.
	TOTPDefaultPeriod = 30
	// TOTPMaxSkew caps clock-skew tolerance (in steps) accepted by VerifyTOTP.
	TOTPMaxSkew = 10
)

// TOTPOptions controls TOTP generation and verification.
type TOTPOptions struct {
	Digits int
	Period int
	Skew   int
	At     time.Time
}

// DecodeBase32Secret decodes a base32 TOTP secret. Whitespace, hyphens and
// missing padding are tolerated; the base32 alphabet is standard (A-Z, 2-7).
func DecodeBase32Secret(secret string) ([]byte, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(secret) {
		if unicode.IsSpace(r) || r == '-' {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimRight(b.String(), "=")
	if cleaned == "" {
		return nil, errors.New("totp secret is empty")
	}
	if rem := len(cleaned) % 8; rem != 0 {
		cleaned += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid base32 totp secret: %w", err)
	}
	if len(key) == 0 {
		return nil, errors.New("totp secret is empty")
	}
	return key, nil
}

func normalizeDigits(digits int) (int, error) {
	if digits == 0 {
		return TOTPDefaultDigits, nil
	}
	if digits != 6 && digits != 8 {
		return 0, fmt.Errorf("totp digits must be 6 or 8, got %d", digits)
	}
	return digits, nil
}

func normalizePeriod(period int) (int, error) {
	if period == 0 {
		return TOTPDefaultPeriod, nil
	}
	if period < 0 {
		return 0, fmt.Errorf("totp period must be positive, got %d", period)
	}
	return period, nil
}

// HOTP computes an HMAC-SHA1 one-time password for the given counter value.
func HOTP(secret []byte, counter uint64, digits int) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("totp secret is empty")
	}
	digits, err := normalizeDigits(digits)
	if err != nil {
		return "", err
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	modulus := uint32(1)
	for i := 0; i < digits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%modulus), nil
}

// TOTPAt computes the code for the key at the given instant.
func TOTPAt(secret []byte, at time.Time, digits, period int) (string, error) {
	period, err := normalizePeriod(period)
	if err != nil {
		return "", err
	}
	seconds := at.Unix()
	counter := uint64(0)
	if seconds > 0 {
		counter = uint64(seconds / int64(period))
	}
	return HOTP(secret, counter, digits)
}

// GenerateTOTPWithPeriod decodes a base32 secret and returns a TOTP code.
func GenerateTOTPWithPeriod(secret string, at time.Time, digits, period int) (string, error) {
	key, err := DecodeBase32Secret(secret)
	if err != nil {
		return "", err
	}
	return TOTPAt(key, at, digits, period)
}

// GenerateTOTP returns a TOTP code with the standard 30 second period.
func GenerateTOTP(secret string, at time.Time, digits int) (string, error) {
	return GenerateTOTPWithPeriod(secret, at, digits, TOTPDefaultPeriod)
}

// VerifyTOTP checks a user supplied code against the current step and an
// optional symmetric skew window. The comparison is constant time.
func VerifyTOTP(secret, code string, opts TOTPOptions) bool {
	digits, err := normalizeDigits(opts.Digits)
	if err != nil {
		return false
	}
	period, err := normalizePeriod(opts.Period)
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	if len(code) != digits {
		return false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return false
		}
	}
	key, err := DecodeBase32Secret(secret)
	if err != nil {
		return false
	}
	skew := opts.Skew
	if skew < 0 {
		skew = -skew
	}
	if skew > TOTPMaxSkew {
		skew = TOTPMaxSkew
	}
	steps := opts.At.Unix() / int64(period)
	for offset := -int64(skew); offset <= int64(skew); offset++ {
		counter := steps + offset
		if counter < 0 {
			continue
		}
		candidate, err := HOTP(key, uint64(counter), digits)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// ValidateTOTP checks a code at the given time without skew tolerance.
func ValidateTOTP(secret, code string, at time.Time, digits int) bool {
	return VerifyTOTP(secret, code, TOTPOptions{Digits: digits, Period: TOTPDefaultPeriod, At: at})
}
