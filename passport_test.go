package passport_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/lavluda/passport"
)

type keyPair struct {
	key             *rsa.PrivateKey
	private, public string
}

func newKeys(t *testing.T) keyPair {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	return keyPair{key, encode("PRIVATE KEY", private), encode("PUBLIC KEY", public)}
}

func (k keyPair) passport() *passport.Passport {
	return passport.New(passport.Options{PublicKey: k.public, PrivateKey: k.private})
}

func (k keyPair) sign(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	text, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(k.key)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// newApp starts an application on an empty in-memory database.
func newApp(t *testing.T, routes func(*routing.Router, *config.Config)) *laraveltest.Client {
	t.Helper()
	app := laraveltest.New(t, laravel.Options{Drivers: []db.Driver{sqlite.Driver}, Routes: laravel.Routes{Bare: routes}},
		laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}))
	for _, statement := range []string{
		"create table oauth_access_tokens (id text primary key, user_id integer, client_id text not null, name text, scopes text, revoked boolean not null, created_at timestamp, updated_at timestamp, expires_at datetime)",
		"create table oauth_clients (id text primary key, provider text, grant_types text not null, revoked boolean not null, created_at timestamp)",
	} {
		if _, err := db.Exec(app.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	return app
}

func addClient(t *testing.T, ctx context.Context, id string, provider any, grants string, revoked bool) {
	t.Helper()
	if err := db.Table("oauth_clients").Insert(ctx, db.Values{
		"id": id, "provider": provider, "grant_types": grants, "revoked": revoked, "created_at": date.Now(ctx),
	}); err != nil {
		t.Fatal(err)
	}
}

func addToken(t *testing.T, ctx context.Context, p *passport.Passport, token passport.AccessToken, revoked bool) string {
	t.Helper()
	token.ExpiresAt = date.Now(ctx).Add(time.Hour)
	text, err := p.Sign(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Table("oauth_access_tokens").Insert(ctx, db.Values{
		"id": token.ID, "client_id": token.ClientID, "revoked": revoked,
	}); err != nil {
		t.Fatal(err)
	}
	return text
}

func TestSignAndVerify(t *testing.T) {
	ctx, keys := newApp(t, nil).Context(), newKeys(t)
	// Keys in an .env file have \n in place of new lines.
	p := passport.New(passport.Options{
		PublicKey:  strings.ReplaceAll(keys.public, "\n", `\n`),
		PrivateKey: strings.ReplaceAll(keys.private, "\n", `\n`),
	})
	want := passport.AccessToken{ID: "one", ClientID: "7", UserID: "42", Scopes: []string{"read"}, ExpiresAt: time.Now().Add(time.Hour).Truncate(time.Second)}
	text, err := p.Sign(ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Verify(ctx, text)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != want.ID || got.ClientID != want.ClientID || got.UserID != want.UserID || !slices.Equal(got.Scopes, want.Scopes) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// Without a user, the subject is the client, as in league/oauth2-server.
	want.UserID = ""
	if text, err = p.Sign(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err = p.Verify(ctx, text); err != nil || got.UserID != "7" {
		t.Errorf("client token: %+v, %v", got, err)
	}

	if _, err := newKeys(t).passport().Verify(ctx, text); !errors.Is(err, passport.ErrInvalid) {
		t.Errorf("other key: %v", err)
	}
	head, rest, _ := strings.Cut(text, ".")
	if _, err := p.Verify(ctx, head+".x"+rest); !errors.Is(err, passport.ErrInvalid) {
		t.Errorf("changed token: %v", err)
	}
}

func TestVerifyClaims(t *testing.T) {
	ctx, keys := newApp(t, nil).Context(), newKeys(t)
	p, now := keys.passport(), time.Now().Unix()
	hmacToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"aud": "1", "jti": "a", "exp": now + 60}).SignedString([]byte(keys.public))
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{"aud": "1", "jti": "a", "exp": now + 60}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		token string
		want  error
	}{
		"audience list":   {keys.sign(t, jwt.MapClaims{"aud": []string{"1"}, "jti": "a", "exp": now + 60}), nil},
		"fractional time": {keys.sign(t, jwt.MapClaims{"aud": "1", "jti": "a", "nbf": float64(now) - 0.5, "exp": float64(now) + 60.25}), nil},
		"expired":         {keys.sign(t, jwt.MapClaims{"aud": "1", "jti": "a", "exp": now - 10}), passport.ErrExpired},
		"not yet valid":   {keys.sign(t, jwt.MapClaims{"aud": "1", "jti": "a", "nbf": now + 60, "exp": now + 90}), passport.ErrNotYetValid},
		"public key hmac": {hmacToken, passport.ErrInvalid},
		"unsigned":        {unsigned, passport.ErrInvalid},
		"no exp":          {keys.sign(t, jwt.MapClaims{"aud": "1", "jti": "a"}), passport.ErrInvalid},
		"text exp":        {keys.sign(t, jwt.MapClaims{"aud": "1", "jti": "a", "exp": "soon"}), passport.ErrInvalid},
		"no jti":          {keys.sign(t, jwt.MapClaims{"aud": "1", "exp": now + 60}), passport.ErrInvalid},
		"no aud":          {keys.sign(t, jwt.MapClaims{"jti": "a", "exp": now + 60}), passport.ErrInvalid},
		"empty aud":       {keys.sign(t, jwt.MapClaims{"aud": []string{}, "jti": "a", "exp": now + 60}), passport.ErrInvalid},
		"empty":           {"", passport.ErrInvalid},
		"garbage":         {"a.b.c", passport.ErrInvalid},
	} {
		if token, err := p.Verify(ctx, c.token); !errors.Is(err, c.want) || (err == nil) != (token != nil) {
			t.Errorf("%s: %+v, %v", name, token, err)
		}
	}
}

func TestMissingKeys(t *testing.T) {
	ctx := newApp(t, nil).Context()
	for _, p := range []*passport.Passport{passport.New(passport.Options{}), passport.New(passport.Options{PublicKey: "x", PrivateKey: "x"})} {
		if _, err := p.Verify(ctx, "a.b.c"); !errors.Is(err, passport.ErrKey) {
			t.Errorf("Verify: %v", err)
		}
		if _, err := p.Sign(ctx, passport.AccessToken{}); !errors.Is(err, passport.ErrKey) {
			t.Errorf("Sign: %v", err)
		}
	}
}

func TestAuthenticate(t *testing.T) {
	ctx, p := newApp(t, nil).Context(), newKeys(t).passport()
	addClient(t, ctx, "open", nil, `["authorization_code"]`, false)
	addClient(t, ctx, "users", "users", `["password"]`, false)
	addClient(t, ctx, "revoked", nil, `["password"]`, true)
	addClient(t, ctx, "9", nil, `["client_credentials"]`, false)
	addClient(t, ctx, "10", nil, `["password"]`, false)

	for name, c := range map[string]struct {
		clientID, userID, provider string
		revoked                    bool
		want                       error
		wantUser                   string
	}{
		"any provider":       {clientID: "open", userID: "1", provider: "admins", wantUser: "1"},
		"same provider":      {clientID: "users", userID: "1", provider: "users", wantUser: "1"},
		"other provider":     {clientID: "users", userID: "1", provider: "admins", want: passport.ErrClient},
		"revoked token":      {clientID: "open", userID: "1", revoked: true, want: passport.ErrRevoked},
		"revoked client":     {clientID: "revoked", userID: "1", want: passport.ErrClient},
		"unknown client":     {clientID: "none", userID: "1", want: passport.ErrClient},
		"client credentials": {clientID: "9"},
		"user equals client": {clientID: "10", userID: "10", wantUser: "10"},
	} {
		text := addToken(t, ctx, p, passport.AccessToken{ID: name, ClientID: c.clientID, UserID: c.userID}, c.revoked)
		token, err := p.Authenticate(ctx, text, c.provider)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		} else if err == nil && token.UserID != c.wantUser {
			t.Errorf("%s: user %q, want %q", name, token.UserID, c.wantUser)
		}
	}

	unknown, err := p.Sign(ctx, passport.AccessToken{ID: "not stored", ClientID: "open", UserID: "1", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Authenticate(ctx, unknown, "users"); !errors.Is(err, passport.ErrRevoked) {
		t.Errorf("token that is not stored: %v", err)
	}
}

func TestIssuePersonalToken(t *testing.T) {
	app, keys := newApp(t, nil), newKeys(t)
	ctx := app.Context()
	p := passport.New(passport.Options{PublicKey: keys.public, PrivateKey: keys.private, PersonalTokenLifetime: 48 * time.Hour})
	addClient(t, ctx, "other", nil, `["password"]`, false)
	addClient(t, ctx, "admins", "admins", `["personal_access"]`, false)
	addClient(t, ctx, "old", nil, `["personal_access"]`, true)
	if _, err := p.IssuePersonalToken(ctx, "5", "phone"); !errors.Is(err, passport.ErrNoPersonalClient) {
		t.Fatalf("no client: %v", err)
	}
	addClient(t, ctx, "personal", nil, `["personal_access"]`, false)
	if _, err := p.IssuePersonalToken(ctx, "", "phone"); err == nil {
		t.Fatal("a token without a user")
	}

	issued, err := p.IssuePersonalToken(ctx, "5", "phone", "read", "write")
	if err != nil {
		t.Fatal(err)
	}
	token, err := p.Authenticate(ctx, issued.JWT, "users")
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := token.IntUserID(); !ok || id != 5 || token.ID != issued.Token.ID || token.ClientID != "personal" || !slices.Equal(token.Scopes, []string{"read", "write"}) {
		t.Errorf("token: %+v", token)
	}
	row, err := db.Table("oauth_access_tokens").WhereEq("id", issued.Token.ID).First[struct {
		UserID    int64     `db:"user_id"`
		Name      string    `db:"name"`
		Scopes    string    `db:"scopes"`
		ExpiresAt time.Time `db:"expires_at"`
	}](ctx)
	if err != nil || row.UserID != 5 || row.Name != "phone" || row.Scopes != `["read","write"]` || !row.ExpiresAt.Equal(token.ExpiresAt) {
		t.Errorf("row: %+v, %v", row, err)
	}

	plain, err := p.IssuePersonalToken(ctx, "5", "phone")
	if err != nil {
		t.Fatal(err)
	}
	if scopes, err := db.Table("oauth_access_tokens").WhereEq("id", plain.Token.ID).Value[string](ctx, "scopes"); err != nil || scopes != "[]" {
		t.Errorf("no scopes: %q, %v", scopes, err)
	}

	app.Travel(49 * time.Hour)
	if _, err := p.Authenticate(ctx, issued.JWT, "users"); !errors.Is(err, passport.ErrExpired) {
		t.Errorf("after the lifetime: %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	p := newKeys(t).passport()
	app := newApp(t, func(r *routing.Router, _ *config.Config) {
		r.Middleware(passport.Middleware{Passport: p, Provider: "users"}).Get("/me", func(r *web.Request) *web.Response {
			return web.Text("user " + passport.FromContext(r.Context()).UserID)
		})
	})
	ctx := app.Context()
	addClient(t, ctx, "1", nil, `["client_credentials","password"]`, false)
	user := addToken(t, ctx, p, passport.AccessToken{ID: "a", ClientID: "1", UserID: "5"}, false)
	client := addToken(t, ctx, p, passport.AccessToken{ID: "b", ClientID: "1"}, false)

	app.WithToken(user).Get("/me").AssertOK().AssertSee("user 5")
	app.Get("/me").AssertStatus(http.StatusUnauthorized).AssertSee("Unauthenticated.")
	app.WithToken("garbage").Get("/me").AssertStatus(http.StatusUnauthorized)
	app.WithToken(client).Get("/me").AssertStatus(http.StatusUnauthorized)
	if passport.FromContext(ctx) != nil {
		t.Error("a token without a request")
	}
}

func TestIntUserID(t *testing.T) {
	for id, want := range map[string]bool{"5": true, "": false, "0": false, "-1": false, "5a": false, "99999999999999999999": false} {
		if _, ok := (&passport.AccessToken{UserID: id}).IntUserID(); ok != want {
			t.Errorf("%q: %v", id, ok)
		}
	}
	var none *passport.AccessToken
	if _, ok := none.IntUserID(); ok {
		t.Error("nil token")
	}
}
