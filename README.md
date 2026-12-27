# passport

[![CI](https://github.com/lavluda/passport/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/lavluda/passport/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/lavluda/passport.svg)](https://pkg.go.dev/github.com/lavluda/passport)
[![Version](https://img.shields.io/github/v/tag/lavluda/passport?label=version&sort=semver)](https://github.com/lavluda/passport/tags)
[![Go version](https://img.shields.io/github/go-mod/go-version/lavluda/passport)](https://github.com/lavluda/passport/blob/main/go.mod)
[![License](https://img.shields.io/github/license/lavluda/passport)](https://github.com/lavluda/passport/blob/main/LICENSE)
[![Open issues](https://img.shields.io/github/issues/lavluda/passport)](https://github.com/lavluda/passport/issues)

**Laravel Passport compatible access tokens for go.laravel.com.**

[Install](#install) · [Quick start](#quick-start) · [What is checked](#what-is-checked) · [Compatibility](#compatibility) · [License](#license)

Shares the access tokens of [Laravel Passport](https://github.com/laravel/passport)
between a PHP application and a [go.laravel.com](https://go.laravel.com) application:
each one accepts the bearer tokens that the other issued.

## Install

```sh
go get github.com/lavluda/passport
```

Requires Go 1.27 or later.

## Quick start

```go
tokens := passport.New(passport.Options{
	PublicKey:  publicPEM,  // to check tokens
	PrivateKey: privatePEM, // to issue tokens
	Connection: "oauth",    // the database connection, empty for the default one
})

// Protect routes, for the user provider "users" of config/auth.php:
route.Middleware(passport.Middleware{Passport: tokens, Provider: "users"}).Get("/me", me)

func me(r *web.Request) *web.Response {
	token := passport.FromContext(r.Context())
	return web.JSON(map[string]any{"user_id": token.UserID, "scopes": token.Scopes})
}

// As $user->createToken('phone', ['read'])->accessToken:
issued, err := tokens.IssuePersonalToken(ctx, "42", "phone", "read")
fmt.Println(issued.JWT)
```

`Bearer` does the check of the middleware in a handler, `Authenticate` takes the text of
a token. `Sign` and `Verify` work without the database, for a server that has its own
grants. Build one `Passport` when the application starts.

## What is checked

- The RS256 signature, `nbf` and `exp`. Other algorithms are refused.
- The token is in `oauth_access_tokens` and is not revoked.
- The client is in `oauth_clients`, is not revoked, and belongs to the provider or to none.
- The subject of a client credentials token is the client. Its `UserID` is empty, so that
  the id of a client is never taken for the id of a user.

Your handler must check the rest:

- The scopes. A valid token without the scope of a route is let through.
- The user. Passport for PHP refuses the token of a user that is no longer in the database.
  This package does not read the users, so look up `UserID` and refuse a missing user.

A missing or invalid key gives `ErrKey` when it is used, not when the application starts.

## Compatibility

It follows Laravel Passport 13 (`laravel/passport`, MIT license) with
`league/oauth2-server` 9 (MIT license), and works with integer and UUID ids. The
`oauth_clients` table needs the column `grant_types`, with a value in each row.

Not supported:

- The grants, routes and views of the OAuth2 server
- Refresh tokens and authorization codes. For their encryption, see
  [defuse](https://github.com/lavluda/defuse).
- The `laravel_token` cookie
- Personal access clients that belong to one provider
- Keys with a passphrase

This is not an official Laravel project and it has had no security audit.

## Tests

The tests use SQLite in memory and make their keys. To let PHP and Go check the tokens of
each other, name the autoload file of a PHP project with Passport:

```sh
PASSPORT_AUTOLOAD=/path/to/vendor/autoload.php go test ./...
```

## Contributing

Bug reports and pull requests are welcome. For a large change, please
[open an issue](https://github.com/lavluda/passport/issues) first. Run `go test ./...` before you send a pull request.

## License

[MIT](https://github.com/lavluda/passport/blob/main/LICENSE)
