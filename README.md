# thowi-mcp-auth

thowi-mcp-auth is server-side OAuth 2 for MCP servers, in pure Go and with the standard library only. It answers the authorization, token and registration endpoints, issues and validates bearer tokens, and rechecks the grant on every request.

It is not an OAuth client. It holds no policy about who may do what, no secret store and no tool execution. The application reads the grant and decides.

## Status

First ported version, taken from the authorization server of the ThowiLabs MCP together with its tests. The API may change until the first tag. License pending.

## Use

```go
srv, err := oauth.New(oauth.Config{
	PublicURL: "https://mcp.example.com",
	StateFile: "./oauth-state.json",
	AccessPIN: os.Getenv("OAUTH_ACCESS_PIN"),
})
if err != nil {
	log.Fatal(err)
}

mux := http.NewServeMux()
srv.RegisterRoutes(mux)
mux.HandleFunc("GET /mcp", func(w http.ResponseWriter, r *http.Request) {
	if err := srv.ValidateBearer(r); err != nil {
		srv.Challenge(w)
		return
	}
	grant, _ := oauth.AccessGrantFromRequest(r)
	fmt.Fprintf(w, "client=%s connection=%s\n", grant.ClientName, grant.ConnectionName)
})
log.Fatal(http.ListenAndServe(":8080", mux))
```

A runnable version of this wiring lives in `examples/server`.

## Configuration

`oauth.Config` takes the public URL, the state file path and the token lifetimes. `PublicURL` must use HTTPS outside localhost. Lifetimes default to 15 minutes for access tokens and 365 days for refresh tokens when left at zero.

- `AccessPIN` sets the approval key shown on the authorization page. It is hashed in memory and never stored. `PINMaxAttempts`, `PINWindow` and `PINLockout` limit guessing.
- `RequireSandbox` requires every grant to carry an environment. `AllowMultipleClients` lets several client IDs share the resource.
- `ClientMode` accepts `auto` (the default), `cimd`, `dcr` or `provided`. It decides how a client is discovered: `provided` only allows the predefined client from `ProvidedClientID` and `ProvidedRedirectURIs`, `dcr` only dynamic registration, `cimd` only client ID metadata documents. `SetClientMode` changes it live and saves the choice in the state file.
- `RequireClientCertificate` with `ClientCertificateDNSName` requires an mTLS client certificate.

## Routes

`RegisterRoutes` mounts the endpoints on a standard mux:

- `GET /.well-known/oauth-authorization-server` and the `/mcp` variant: server metadata.
- `GET /.well-known/oauth-protected-resource` and the `/mcp` variant: resource metadata.
- `GET /oauth/authorize` and `POST /oauth/authorize`: the approval step, with PKCE.
- `POST /oauth/register`: dynamic client registration, with the client metadata document fetched under strict limits.
- `POST /oauth/token`: authorization code, refresh token and client credentials grants.

## Páginas personalizables

Los tres diálogos del flujo tienen plantilla propia y se pueden reemplazar desde `Config`: `AuthorizePage`, `AuthorizeCompletePage` y `AuthorizeHandoffPage`. Si un campo queda vacío, se usa la página integrada.

La página de autorización recibe SessionID, CSRF, PINEnabled, Error, ClientName, ClientIDHost y RedirectHost. La de redirección recibe Target. La de confirmación no recibe datos.

La plantilla propia debe conservar los campos del formulario: `authorization_session`, `csrf`, `pin` y `decision`. Los encabezados de seguridad, la validación del CSRF y del PIN y el límite de intentos quedan en la librería y no cambian.

## Grants

`ValidateBearer` checks the token and then rechecks the grant: the environment and the connection behind it must still exist, unexpired and at the same revision. Rotating or revoking either one stops old tokens at once, without a token list to consult.

`AccessGrantFromRequest` returns the grant for the request: environment and sandbox IDs, owner user ID, kind, connection ID and name, client name, expiry and whether it is permanent.

Connections and environments are managed with `CreateConnection`, `RevokeConnection`, `RotateConnection`, `CreateEnvironment`, `RevokeEnvironment`, `RotateEnvironment`, `CreateSandboxEnvironment` and `CreateMasterEnvironment`. Refresh tokens rotate on use, and a superseded refresh token is rejected.

State lives in one JSON file, written atomically with private permissions, opened with `OpenStore`. The file holds clients, sessions, codes and tokens only.

## Package mtls

`mtls.EnsureOpenAICABundle` refreshes the OpenAI client CA bundle from the official endpoints into the given path, default `DefaultOpenAICABundle`. If the download fails, an existing valid cached bundle is accepted.

## Tests

```sh
go test ./...
go test -race ./...
```

## License

AGPLv3. See LICENSE.

Copyright (C) 2026 ThowiLabs.
