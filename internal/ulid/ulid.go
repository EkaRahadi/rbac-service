package ulid

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
)

var (
	mu      sync.Mutex
	entropy = ulid.Monotonic(rand.Reader, 0)
)

// New returns a monotonically-increasing ULID as a 26-char string.
func New() string {
	mu.Lock()
	defer mu.Unlock()
	return ulid.MustNew(ulid.Timestamp(time.Now()), entropy).String()
}

// Validate returns an error if s is not a valid 26-char ULID.
func Validate(s string) error {
	if len(s) != 26 {
		return fmt.Errorf("ulid: expected 26 chars, got %d", len(s))
	}
	if _, err := ulid.ParseStrict(s); err != nil {
		return fmt.Errorf("ulid: %w", err)
	}
	return nil
}
