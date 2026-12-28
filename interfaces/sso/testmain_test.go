package sso_test

import (
	"os"
	"testing"

	"github.com/yangwb1123/snaplink/infrastructure/defaultimpl"
	"golang.org/x/crypto/bcrypt"
)

// TestMain uses the same test-only bcrypt work factor as test/main_test.go.
// The high-concurrency token tests exercise real client-secret validation;
// DefaultCost makes twenty parallel comparisons exceed their one-second
// watchdogs on hosted runners under the race detector.
func TestMain(m *testing.M) {
	defaultimpl.SetBcryptCost(bcrypt.MinCost)
	os.Exit(m.Run())
}
