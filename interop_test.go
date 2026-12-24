package passport_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/lavluda/passport"
)

// PASSPORT_AUTOLOAD names the vendor/autoload.php of a PHP project with Laravel
// Passport. PHP and Go then check the tokens of each other.
func TestPHPInterop(t *testing.T) {
	autoload := os.Getenv("PASSPORT_AUTOLOAD")
	if autoload == "" {
		t.Skip("PASSPORT_AUTOLOAD is not set")
	}
	php := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("php", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	ctx, keys := newApp(t, nil).Context(), newKeys(t)
	private, public := filepath.Join(t.TempDir(), "private"), filepath.Join(t.TempDir(), "public")
	for path, text := range map[string]string{private: keys.private, public: keys.public} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := keys.passport()

	token, err := p.Verify(ctx, php("testdata/interop.php", "sign", autoload, private))
	if err != nil || token.ID != "php-token" || token.ClientID != "7" || token.UserID != "42" || !slices.Equal(token.Scopes, []string{"read"}) {
		t.Errorf("token of PHP: %+v, %v", token, err)
	}

	text, err := p.Sign(ctx, passport.AccessToken{ID: "go-token", ClientID: "7", UserID: "42", Scopes: []string{"read"}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if got := php("testdata/interop.php", "verify", autoload, public, text); got != `["go-token","7","42",["read"]]` {
		t.Errorf("PHP read %s", got)
	}
}
