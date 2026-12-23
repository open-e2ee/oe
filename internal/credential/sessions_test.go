package credential

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const lockedProfile = "https://control.example.test/private-profile"

// isolatedSessions keeps the lock files in a temporary configuration directory.
func isolatedSessions(t *testing.T, store Store) (*Sessions, string) {
	t.Helper()
	home := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(name, home)
	}
	return NewSessions(store), home
}

func TestSessionLockWaitIsBounded(t *testing.T) {
	store := NewMemory()
	held := Credential{AccessToken: "access-old", RefreshToken: "refresh-old"}
	if err := store.Set(lockedProfile, held); err != nil {
		t.Fatal(err)
	}
	holder, _ := isolatedSessions(t, store)
	waiter := NewSessions(store)
	waiter.wait = 20 * time.Millisecond
	_, err := holder.Rotate(t.Context(), lockedProfile, held, func(current Credential) (Credential, error) {
		_, err := waiter.Rotate(t.Context(), lockedProfile, held, func(Credential) (Credential, error) {
			t.Error("two commands used one refresh token")
			return current, nil
		})
		if !errors.Is(err, ErrSessionBusy) {
			t.Errorf("the second command returned %v, want ErrSessionBusy", err)
		}
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSessionFilesArePrivateAndHoldNoCredential(t *testing.T) {
	store := NewMemory()
	sessions, home := isolatedSessions(t, store)
	login, err := sessions.BeginLogin(t.Context(), lockedProfile)
	if err != nil {
		t.Fatal(err)
	}
	value, err := sessions.CommitLogin(t.Context(), lockedProfile, login, Credential{
		AccessToken: "secret-access", RefreshToken: "secret-refresh", ProtectionBypass: "secret-bypass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Rotate(t.Context(), lockedProfile, value, func(Credential) (Credential, error) {
		return Credential{AccessToken: "secret-access-2", RefreshToken: "secret-refresh-2"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := sessions.Logout(t.Context(), lockedProfile); err != nil {
		t.Fatal(err)
	}
	files := 0
	err = filepath.WalkDir(home, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == "sessions" && os.PathSeparator == '/' && info.Mode().Perm() != 0o700 {
				t.Errorf("the lock directory has the mode %v", info.Mode())
			}
			return nil
		}
		files++
		if os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
			t.Errorf("%s has the mode %v", entry.Name(), info.Mode())
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, private := range []string{"secret", "control.example", "private-profile", value.Generation} {
			if strings.Contains(entry.Name()+string(content), private) {
				t.Errorf("%s names %q", entry.Name(), private)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files != 3 {
		t.Errorf("the profile has %d files, want two locks and the removal mark", files)
	}
}

// brokenStore refuses each read while broken is set.
type brokenStore struct {
	*Memory
	broken bool
}

func (s *brokenStore) Get(profile string) (Credential, error) {
	if s.broken {
		return Credential{}, errors.New("the entry is not readable")
	}
	return s.Memory.Get(profile)
}

func TestSpentRefreshCannotRunAgainAfterAStoreFailure(t *testing.T) {
	store := &brokenStore{Memory: NewMemory()}
	session, _ := isolatedSessions(t, store)
	old := Credential{AccessToken: "old", RefreshToken: "once"}
	if err := store.Set(lockedProfile, old); err != nil {
		t.Fatal(err)
	}
	_, err := session.Rotate(t.Context(), lockedProfile, old, func(Credential) (Credential, error) {
		store.broken = true
		return Credential{AccessToken: "new", RefreshToken: "rotated"}, nil
	})
	if err == nil {
		t.Fatal("reported success without saving a rotated token")
	}
	store.broken = false
	_, err = NewSessions(store).Rotate(t.Context(), lockedProfile, old, func(Credential) (Credential, error) {
		t.Error("the next command presented a spent refresh token")
		return old, nil
	})
	if !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("expected a new sign-in, got %v", err)
	}
}

func TestLateLoginCannotRestoreAReplacedAndExpiredSession(t *testing.T) {
	sessions, _ := isolatedSessions(t, NewMemory())
	earlier, err := sessions.BeginLogin(t.Context(), lockedProfile)
	if err != nil {
		t.Fatal(err)
	}
	active, err := sessions.CommitLogin(t.Context(), lockedProfile, earlier, Credential{AccessToken: "new", RefreshToken: "new-refresh"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sessions.Rotate(t.Context(), lockedProfile, active, func(Credential) (Credential, error) {
		return Credential{}, ErrSessionEnded
	})
	if !errors.Is(err, ErrSessionEnded) {
		t.Fatal(err)
	}
	_, err = sessions.CommitLogin(t.Context(), lockedProfile, earlier, Credential{AccessToken: "late"})
	if !errors.Is(err, ErrSessionChanged) {
		t.Errorf("late login after the newer session ended: %v", err)
	}
}

func TestLoginPreservesAnUnreadableSession(t *testing.T) {
	for _, atStart := range []bool{true, false} {
		store := &brokenStore{Memory: NewMemory(), broken: atStart}
		sessions, _ := isolatedSessions(t, store)
		login, err := sessions.BeginLogin(t.Context(), lockedProfile)
		if err != nil && !atStart {
			t.Fatal(err)
		}
		// A second terminal writes a new value while this one has lost read access.
		if setErr := store.Set(lockedProfile, Credential{AccessToken: "new-login"}); setErr != nil {
			t.Fatal(setErr)
		}
		if err == nil {
			store.broken = true
			_, err = sessions.CommitLogin(t.Context(), lockedProfile, login, Credential{AccessToken: "late-login"})
		}
		if err == nil {
			t.Error("login ignored an unreadable session")
		}
		if stored, err := store.Memory.Get(lockedProfile); err != nil || stored.AccessToken != "new-login" {
			t.Error("the late login replaced another session")
		}
	}
}

func TestLogoutRequiresCoordination(t *testing.T) {
	store := NewMemory()
	sessions, _ := isolatedSessions(t, store)
	if err := store.Set(lockedProfile, Credential{AccessToken: "new-login"}); err != nil {
		t.Fatal(err)
	}
	// Use a file where oe needs a directory. This works for root too.
	directory, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "open-e2ee"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := sessions.Logout(t.Context(), lockedProfile); !errors.Is(err, ErrSessionLock) {
		t.Errorf("missing lock error: %v", err)
	}
	if stored, err := store.Get(lockedProfile); err != nil || stored.AccessToken != "new-login" {
		t.Error("a failed logout modified the keychain")
	}
}
