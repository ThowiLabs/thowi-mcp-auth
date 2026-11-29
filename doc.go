// Package oauth provides server-side OAuth 2 for MCP servers:
// authorization with PKCE, dynamic client registration, token issue and
// validation, and grants checked on every request. It holds no policy
// about who may do what: the application decides that from the grant
// the library returns.
package oauth
