// Package passport lets a go.laravel.com application share the access tokens of
// Laravel Passport with a PHP application: it checks and issues the RS256 tokens
// that Passport stores in oauth_access_tokens and oauth_clients.
//
// The package reads no environment variables. A Passport value is safe for use by
// many goroutines, so build it once when the application starts.
package passport

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/str"
)

var (
	// ErrInvalid reports a malformed token or a wrong signature.
	ErrInvalid = errors.New("passport: the token is malformed or its signature is not valid")
	// ErrExpired reports a token after its expiry time.
	ErrExpired = errors.New("passport: the token has expired")
	// ErrNotYetValid reports a token before its start time.
	ErrNotYetValid = errors.New("passport: the token is not valid yet")
	// ErrRevoked reports a token that is revoked or not in the database.
	ErrRevoked = errors.New("passport: the token has been revoked")
	// ErrClient reports a client that is unknown, revoked, or for another provider.
	ErrClient = errors.New("passport: the client of the token is not active for this provider")
	// ErrNoPersonalClient reports that no client can issue personal access tokens.
	ErrNoPersonalClient = errors.New("passport: no personal access client exists")
	// ErrKey reports a key that is missing or not an RSA key.
	ErrKey = errors.New("passport: the key is missing or invalid")
)

// Options configure New.
type Options struct {
	// PublicKey is the RSA public key in PEM form, to check tokens. A literal \n
	// is read as a new line, as Passport does for keys in an .env file.
	PublicKey string
	// PrivateKey is the RSA private key in PEM form, to sign tokens. A service
	// that only checks tokens needs none.
	PrivateKey string
	// Connection names the database connection with the oauth tables; empty means
	// the default one.
	Connection string
	// PersonalTokenLifetime is how long a personal access token is valid; zero
	// means one year, as in Passport.
	PersonalTokenLifetime time.Duration
}

// Passport checks and issues tokens.
type Passport struct {
	publicKey   *rsa.PublicKey
	privateKey  *rsa.PrivateKey
	publicErr   error
	privateErr  error
	connection  string
	personalTTL time.Duration
}

// New returns a Passport. A missing or invalid key is no error here: each method
// that needs the key returns ErrKey, so that an application without keys starts.
func New(options Options) *Passport {
	p := &Passport{connection: options.Connection, personalTTL: options.PersonalTokenLifetime}
	if p.personalTTL == 0 {
		p.personalTTL = 365 * 24 * time.Hour
	}
	if key, err := jwt.ParseRSAPublicKeyFromPEM(pemText(options.PublicKey)); err != nil {
		p.publicErr = fmt.Errorf("%w: public key: %w", ErrKey, err)
	} else {
		p.publicKey = key
	}
	if key, err := jwt.ParseRSAPrivateKeyFromPEM(pemText(options.PrivateKey)); err != nil {
		p.privateErr = fmt.Errorf("%w: private key: %w", ErrKey, err)
	} else {
		p.privateKey = key
	}
	return p
}

func pemText(key string) []byte {
	return []byte(strings.ReplaceAll(key, `\n`, "\n"))
}

// AccessToken is the content of a Passport access token.
type AccessToken struct {
	// ID is the primary key in oauth_access_tokens (the jti claim).
	ID string
	// ClientID is the primary key in oauth_clients (the aud claim).
	ClientID string
	// UserID is the user (the sub claim). Sign takes an empty one for a token
	// without a user, and writes the client id in its place, as Passport does.
	// Authenticate gives an empty one for such a token.
	UserID string
	// Scopes are the granted scopes. The scope "*" means all of them.
	Scopes []string
	// ExpiresAt is the end of the validity, in whole seconds.
	ExpiresAt time.Time
}

// IntUserID returns the user id of an application with integer ids. It reports
// false for a nil token, a token without a user, and an id that is not positive.
func (t *AccessToken) IntUserID() (int64, bool) {
	if t == nil {
		return 0, false
	}
	id, err := strconv.ParseInt(t.UserID, 10, 64)
	return id, err == nil && id > 0
}

type claims struct {
	jwt.RegisteredClaims
	Scopes []string `json:"scopes"`
}

// Sign returns the signed text of a token. It does not write to the database.
func (p *Passport) Sign(ctx context.Context, token AccessToken) (string, error) {
	if p.privateErr != nil {
		return "", p.privateErr
	}
	subject := token.UserID
	if subject == "" {
		subject = token.ClientID
	}
	scopes := token.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	now := date.Now(ctx).Unix()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"aud":    token.ClientID,
		"jti":    token.ID,
		"iat":    now,
		"nbf":    now,
		"exp":    token.ExpiresAt.Unix(),
		"sub":    subject,
		"scopes": scopes,
	}).SignedString(p.privateKey)
	if err != nil {
		return "", fmt.Errorf("passport: sign the token: %w", err)
	}
	return signed, nil
}

// Verify checks the signature and the times of a token. It does not read the
// database, so it accepts a revoked token, and UserID can be a client id. Use
// Authenticate to let a request in.
func (p *Passport) Verify(ctx context.Context, token string) (*AccessToken, error) {
	if p.publicErr != nil {
		return nil, p.publicErr
	}
	var c claims
	_, err := jwt.ParseWithClaims(token, &c,
		func(*jwt.Token) (any, error) { return p.publicKey, nil },
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return date.Now(ctx) }),
	)
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return nil, ErrExpired
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return nil, ErrNotYetValid
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	case c.ID == "" || len(c.Audience) == 0 || c.Audience[0] == "":
		return nil, fmt.Errorf("%w: no jti or aud claim", ErrInvalid)
	}
	return &AccessToken{ID: c.ID, ClientID: c.Audience[0], UserID: c.Subject, Scopes: c.Scopes, ExpiresAt: c.ExpiresAt.Time}, nil
}

// Authenticate is Verify, and checks that the token and its client are not
// revoked. A client that belongs to a user provider is only good for that
// provider, a name from config/auth.php of the PHP application.
//
// The subject of a client credentials token is the client. UserID is empty then,
// so that the id of a client is never taken for the id of a user.
//
// Authenticate does not check the scopes, or that the user still exists.
func (p *Passport) Authenticate(ctx context.Context, token, provider string) (*AccessToken, error) {
	access, err := p.Verify(ctx, token)
	if err != nil {
		return nil, err
	}
	conn := p.db(ctx)
	live, err := db.Table("oauth_access_tokens").WhereEq("id", access.ID).WhereEq("revoked", false).Exists(conn)
	if err != nil {
		return nil, fmt.Errorf("passport: read the token: %w", err)
	}
	if !live {
		return nil, ErrRevoked
	}
	client, err := db.Table("oauth_clients").Select("provider", "grant_types").
		WhereEq("id", access.ClientID).WhereEq("revoked", false).First[clientRow](conn)
	if db.IsNotFound(err) {
		return nil, ErrClient
	}
	if err != nil {
		return nil, fmt.Errorf("passport: read the client: %w", err)
	}
	if client.Provider != nil && *client.Provider != "" && *client.Provider != provider {
		return nil, ErrClient
	}
	if access.UserID == access.ClientID && strings.Contains(client.GrantTypes, `"client_credentials"`) {
		access.UserID = ""
	}
	return access, nil
}

type clientRow struct {
	Provider   *string `db:"provider"`
	GrantTypes string  `db:"grant_types"`
}

// IssuedToken is a new token with its signed text.
type IssuedToken struct {
	// JWT is the text that the client sends as a bearer token.
	JWT string
	// Token is the content of the token.
	Token AccessToken
}

// IssuePersonalToken creates and stores a personal access token, as
// $user->createToken($name, $scopes) does. It uses the newest active personal
// access client without a provider.
func (p *Passport) IssuePersonalToken(ctx context.Context, userID, name string, scopes ...string) (*IssuedToken, error) {
	if userID == "" {
		return nil, errors.New("passport: a personal access token needs a user id")
	}
	conn := p.db(ctx)
	clientID, err := db.Table("oauth_clients").
		WhereEq("revoked", false).
		WhereNull("provider").
		Where("grant_types", "like", `%"personal_access"%`).
		OrderByDesc("created_at").
		OrderByDesc("id").
		Value[string](conn, "id")
	if db.IsNotFound(err) {
		return nil, ErrNoPersonalClient
	}
	if err != nil {
		return nil, fmt.Errorf("passport: find the personal access client: %w", err)
	}

	// The columns of Passport store whole seconds.
	now := date.Now(ctx).UTC().Truncate(time.Second)
	issued := &IssuedToken{Token: AccessToken{
		ID: str.Random(80), ClientID: clientID, UserID: userID, Scopes: scopes, ExpiresAt: now.Add(p.personalTTL),
	}}
	if issued.JWT, err = p.Sign(ctx, issued.Token); err != nil {
		return nil, err
	}
	scopeText := []byte("[]")
	if len(scopes) > 0 {
		if scopeText, err = json.Marshal(scopes); err != nil {
			return nil, fmt.Errorf("passport: encode the scopes: %w", err)
		}
	}
	if err := db.Table("oauth_access_tokens").Insert(conn, db.Values{
		"id":         issued.Token.ID,
		"user_id":    userID,
		"client_id":  clientID,
		"name":       name,
		"scopes":     string(scopeText),
		"revoked":    false,
		"created_at": now,
		"updated_at": now,
		"expires_at": issued.Token.ExpiresAt,
	}); err != nil {
		return nil, fmt.Errorf("passport: store the token: %w", err)
	}
	return issued, nil
}

func (p *Passport) db(ctx context.Context) context.Context {
	if p.connection == "" {
		return ctx
	}
	return db.Connection(ctx, p.connection)
}
