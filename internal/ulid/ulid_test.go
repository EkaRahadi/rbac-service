package ulid_test

import (
	"testing"

	"github.com/EkaRahadi/rbac-service/internal/ulid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew_ProducesValidULID(t *testing.T) {
	id := ulid.New()
	assert.Len(t, id, 26, "ULID must be 26 characters")
	assert.NoError(t, ulid.Validate(id))
}

func TestNew_Monotonic(t *testing.T) {
	const n = 1000
	ids := make([]string, n)
	for i := range ids {
		ids[i] = ulid.New()
	}
	for i := 1; i < n; i++ {
		assert.GreaterOrEqual(t, ids[i], ids[i-1],
			"ULID at index %d (%s) must be >= index %d (%s)", i, ids[i], i-1, ids[i-1])
	}
}

func TestValidate_RejectsInvalid(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"empty", ""},
		{"too short", "AAAAAAAAAAAAAAAAAAAAAAAAAA"[:25]},
		{"too long", "AAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		// Crockford base32 excludes I, L, O, U; '0' is not in the alphabet.
		{"invalid char 0", "0AAAAAAAAAAAAAAAAAAAAAAAA"},
		// All-spaces is wrong length and chars
		{"spaces", "                          "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ulid.Validate(tc.input)
			require.Error(t, err, "Validate(%q) should return error", tc.input)
		})
	}
}
