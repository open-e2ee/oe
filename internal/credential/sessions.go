package credential

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

var (
	// ErrSessionChanged means that another command replaced or removed the
	// session, so the caller must not store or use its own result.
	ErrSessionChanged = errors.New("another oe command changed the stored session")
	// ErrSessionBusy means that another command held the lock for the whole wait.
	ErrSessionBusy = errors.New("another oe command is changing the stored session")
	// ErrSessionLock means that this user has no usable lock directory.
	ErrSessionLock = errors.New("lock the stored session")
	// ErrSessionEnded is in the error of an exchange when the service refused
	// the session for good. Rotate then removes the session.
	ErrSessionEnded = errors.New("the session ended")
)

const (
	sessionLockWait  = 30 * time.Second
	sessionLockRetry = 50 * time.Millisecond
)

// Sessions owns each write of the stored session of a profile. The commands of
// one OS user share it across directories and processes.
//
// A profile has two advisory locks. The refresh lock covers the use of a
// refresh token, which the service accepts once, so it stays held during that
// request. The write lock covers one read, check and write of the store. A
// logout and a login take only the write lock, so an open request never delays
// them. A caller that needs both takes the refresh lock first. A read of a
// session takes no lock and uses no file.
//
// The lock files and removal mark hold no credentials. A pending refresh
// stores only a fingerprint until the command saves the replacement. The
// names of these files are a hash of the profile.
type Sessions struct {
	store Store
	wait  time.Duration
}

func NewSessions(store Store) *Sessions {
	return &Sessions{store: store, wait: sessionLockWait}
}

// NewGeneration identifies the session that a login or a switch creates.
func NewGeneration() string { return rand.Text() }

// SameSession reports whether a and b are one session, before or after a
// refresh. The claims find a session that an oe without generations stored.
func SameSession(a, b Credential) bool {
	return a.Generation == b.Generation && ClaimsOf(a.AccessToken) == ClaimsOf(b.AccessToken)
}

func sameTokens(a, b Credential) bool {
	return SameSession(a, b) && a.AccessToken == b.AccessToken && a.RefreshToken == b.RefreshToken
}

// markRefresh records only a fingerprint under the refresh lock. If the
// issuer rotates the token but the process cannot save its replacement, the
// next process must sign in again. A new login has a different token.
func markRefresh(profile, token string) (func(), error) {
	path, err := sessionFile(profile, "refreshing")
	if err != nil {
		return nil, err
	}
	previous, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	fingerprint := sha256.Sum256([]byte(token))
	if bytes.Equal(previous, fingerprint[:]) {
		return nil, ErrSessionEnded
	}
	if err := os.WriteFile(path, fingerprint[:], 0o600); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	return func() { _ = os.Remove(path) }, nil
}

// Rotate runs exchange with the stored session while no other command can use
// its refresh token, and stores the result. held is the session that the
// caller read earlier: another session gives ErrSessionChanged, and none gives
// ErrNotFound. An exchange that returns its argument writes nothing.
//
// A logout or a login can end during exchange. It wins: Rotate discards the
// result, or the failure, and returns ErrSessionChanged. The result keeps the
// stored protection bypass, and it keeps the generation unless exchange sets one.
// Only a transient exchange failure returns a credential alongside the error,
// after verifying that the same token pair is still current.
func (s *Sessions) Rotate(ctx context.Context, profile string, held Credential, exchange func(Credential) (Credential, error)) (Credential, error) {
	release, err := s.lock(ctx, profile, "refresh")
	if err != nil {
		return Credential{}, err
	}
	defer release()
	current, err := s.store.Get(profile)
	if err == nil && current.AccessToken == "" {
		err = ErrNotFound
	}
	if err != nil {
		return Credential{}, err
	}
	if !SameSession(held, current) {
		return Credential{}, ErrSessionChanged
	}
	clear, err := markRefresh(profile, current.RefreshToken)
	if err != nil {
		return Credential{}, err
	}
	next, exchangeErr := exchange(current)
	if exchangeErr == nil && sameTokens(next, current) {
		clear()
		return current, nil
	}
	if exchangeErr != nil && !errors.Is(exchangeErr, ErrSessionEnded) {
		clear()
	}
	// The service may have accepted the refresh token, so a cancelled command
	// still stores the reply. The wait for the lock stays bounded.
	unlock, err := s.lock(context.WithoutCancel(ctx), profile, "write")
	if err != nil {
		// Not ErrSessionBusy: a second run cannot send the same token.
		return Credential{}, errors.Join(exchangeErr, fmt.Errorf("store the refreshed session: %v", err))
	}
	defer unlock()
	stored, err := s.store.Get(profile)
	if errors.Is(err, ErrNotFound) || err == nil && !sameTokens(stored, current) {
		clear()
		return Credential{}, ErrSessionChanged
	}
	if err != nil {
		return Credential{}, errors.Join(exchangeErr, err)
	}
	discard := func(reason error) error {
		if err := markRemoval(profile); err != nil {
			return errors.Join(reason, err)
		}
		if err := DeleteSession(s.store, profile); err != nil {
			return errors.Join(reason, err)
		}
		clear()
		return reason
	}
	if errors.Is(exchangeErr, ErrSessionEnded) {
		return Credential{}, discard(exchangeErr)
	}
	if exchangeErr != nil {
		return stored, exchangeErr
	}
	next.ProtectionBypass = stored.ProtectionBypass
	if next.Generation == "" {
		// Only an explicit switch may move this command to another organization.
		// A successful exchange spent the previous token. Keep neither token
		// pair if the issuer changed a known identity during an ordinary refresh.
		before, after := ClaimsOf(stored.AccessToken), ClaimsOf(next.AccessToken)
		if before.User != "" && before.User != after.User || before.Organization != "" && before.Organization != after.Organization {
			return Credential{}, discard(ErrSessionChanged)
		}
		next.Generation = stored.Generation
	}
	next.Source = "keychain"
	if err := s.store.Set(profile, next); err != nil {
		return Credential{}, err
	}
	clear()
	return next, nil
}

// Login is the state of a profile when a login started.
type Login struct {
	removal string
	session Credential
}

// BeginLogin records the state that CommitLogin compares. It holds no lock
// after it returns, so a person can approve the login at any time.
func (s *Sessions) BeginLogin(ctx context.Context, profile string) (Login, error) {
	release, err := s.lock(ctx, profile, "write")
	if err != nil {
		return Login{}, err
	}
	defer release()
	removal, err := lastRemoval(profile)
	if err != nil {
		return Login{}, err
	}
	session, err := s.store.Get(profile)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Login{}, err
	}
	return Login{removal: removal, session: session}, nil
}

// CommitLogin stores value as a new session. It returns ErrSessionChanged
// after a removal, another login or a switch since BeginLogin. A successful
// refresh of the same session is safe. A value with no
// protection bypass keeps the stored one.
func (s *Sessions) CommitLogin(ctx context.Context, profile string, login Login, value Credential) (Credential, error) {
	release, err := s.lock(context.WithoutCancel(ctx), profile, "write")
	if err != nil {
		return Credential{}, err
	}
	defer release()
	removal, err := lastRemoval(profile)
	if err != nil {
		return Credential{}, err
	}
	if removal != login.removal {
		return Credential{}, ErrSessionChanged
	}
	stored, err := s.store.Get(profile)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Credential{}, err
	}
	if err == nil && stored.AccessToken != "" && (login.session.AccessToken == "" || !SameSession(login.session, stored)) {
		return Credential{}, ErrSessionChanged
	}
	if value.ProtectionBypass == "" {
		value.ProtectionBypass = strings.TrimSpace(stored.ProtectionBypass)
	}
	value.Generation, value.Source = NewGeneration(), "keychain"
	if err := s.store.Set(profile, value); err != nil {
		return Credential{}, err
	}
	return value, nil
}

// Logout removes the session and the protection bypass of profile. It also
// marks the logout, because a login that started with no session sees no
// other trace of it. A login reply must not restore a removed session.
func (s *Sessions) Logout(ctx context.Context, profile string) error {
	release, err := s.lock(ctx, profile, "write")
	if err != nil {
		return err
	}
	defer release()
	if err := markRemoval(profile); err != nil {
		return err
	}
	return s.store.Delete(profile)
}

// An empty store can hide a newer login that expired or signed out while
// another login was waiting for approval. Record removals under the write lock.
func markRemoval(profile string) error {
	path, err := sessionFile(profile, "removed")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(rand.Text()), 0o600); err != nil {
		return fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	return nil
}

func lastRemoval(profile string) (string, error) {
	path, err := sessionFile(profile, "removed")
	if err != nil {
		return "", err
	}
	mark, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	return string(mark), nil
}

// lock waits for one lock of profile until ctx ends or the wait is over. The
// OS releases the lock of a process that ends.
func (s *Sessions) lock(ctx context.Context, profile, name string) (func(), error) {
	path, err := sessionFile(profile, name+".lock")
	if err != nil {
		return nil, err
	}
	waitCtx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	file := flock.New(path)
	locked, err := file.TryLockContext(waitCtx, sessionLockRetry)
	switch {
	case locked:
		return func() { _ = file.Unlock() }, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case waitCtx.Err() != nil:
		return nil, ErrSessionBusy
	}
	return nil, fmt.Errorf("%w: %w", ErrSessionLock, err)
}

// sessionFile is one state file of profile in the private directory of the OS
// user, which it creates when it is missing.
func sessionFile(profile, suffix string) (string, error) {
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	directory = filepath.Join(directory, "open-e2ee", "sessions")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSessionLock, err)
	}
	name := sha256.Sum256([]byte(profile))
	return filepath.Join(directory, hex.EncodeToString(name[:])+"."+suffix), nil
}

// Claims are the claims of a WorkOS access token that the CLI reads without a
// request. The control API verifies the token. The CLI decodes the claims only
// to tell sessions apart, to key an operation and to report the organization
// ID. A token that is not a JWT has none.
type Claims struct {
	User         string `json:"sub"`
	Organization string `json:"org_id"`
}

func ClaimsOf(token string) Claims {
	var claims Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Claims{}
	}
	return claims
}
