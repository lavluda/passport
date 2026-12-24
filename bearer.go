package passport

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"go.laravel.com/web"
)

// Bearer authenticates the bearer token of a request. It returns nil without an
// error when the request has no token, when the token is refused, or when it has no
// user. The reason for a refusal goes to the log, without the token.
func (p *Passport) Bearer(r *web.Request, provider string) (*AccessToken, error) {
	text := r.BearerToken()
	if text == "" {
		return nil, nil
	}
	token, err := p.Authenticate(r.Context(), text, provider)
	for _, refusal := range []error{ErrInvalid, ErrExpired, ErrNotYetValid, ErrRevoked, ErrClient, ErrKey} {
		if errors.Is(err, refusal) {
			slog.WarnContext(r.Context(), "a bearer token was refused", "error", err)
			return nil, nil
		}
	}
	if err != nil || token.UserID == "" {
		return nil, err
	}
	return token, nil
}

// Middleware lets a request through only with a valid bearer token of a user, and
// answers 401 as Laravel does for a JSON request otherwise. Read the token with
// FromContext.
type Middleware struct {
	Passport *Passport
	// Provider is the user provider of the guard, see Authenticate.
	Provider string
}

// Handle implements the middleware of go.laravel.com/web.
func (m Middleware) Handle(r *web.Request, next web.Next) *web.Response {
	token, err := m.Passport.Bearer(r, m.Provider)
	if err != nil {
		return web.Fail(err)
	}
	if token == nil {
		return web.JSON(map[string]string{"message": "Unauthenticated."}).WithStatus(http.StatusUnauthorized)
	}
	return next(r.WithContext(context.WithValue(r.Context(), contextKey{}, token)))
}

type contextKey struct{}

// FromContext returns the token that Middleware accepted, or nil.
func FromContext(ctx context.Context) *AccessToken {
	token, _ := ctx.Value(contextKey{}).(*AccessToken)
	return token
}
