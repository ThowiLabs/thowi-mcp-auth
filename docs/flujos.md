# Flujos

## Endpoints

`RegisterRoutes` monta los endpoints en un mux estándar:

| Método y ruta | Qué hace |
|---|---|
| `GET /.well-known/oauth-authorization-server` y `/mcp` | Metadatos del servidor de autorización |
| `GET /.well-known/oauth-protected-resource` y `/mcp` | Metadatos del recurso protegido |
| `GET /oauth/authorize` | Crea la sesión y muestra la página de aprobación |
| `POST /oauth/authorize` | Recibe la aprobación y el PIN |
| `POST /oauth/register` | Registro dinámico de clientes |
| `POST /oauth/token` | Canje de código y refresco de tokens |

## Metadatos

El recurso protegido anuncia `resource`, `resource_name` ("MCP server"), `authorization_servers`, `scopes_supported` (`root`) y `bearer_methods_supported` (`header`).

El servidor de autorización anuncia `issuer`, `authorization_endpoint`, `token_endpoint`, `response_types_supported` (`code`), `grant_types_supported` (`authorization_code`, `refresh_token`), `code_challenge_methods_supported` (`S256`), `token_endpoint_auth_methods_supported` (`none`) y `scopes_supported` (`root`, `offline_access`). En modo `auto` o `cimd` agrega `client_id_metadata_document_supported`. En modo `auto` o `dcr` agrega `registration_endpoint`.

## Autorización

La petición lleva `response_type=code`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256`, y opcionales `resource` y `scope`. El recurso debe coincidir con la URL pública del servidor. Sin S256 o sin desafío, la petición se rechaza.

El flujo es:

1. `GET /oauth/authorize` crea la sesión (15 minutos de vida), pone la cookie CSRF y muestra la página.
2. El usuario aprueba o niega y, si el PIN está activo, escribe el PIN. El envío lleva la sesión, el CSRF, la decisión y el PIN.
3. La librería comprueba el CSRF, la decisión y el PIN. Un PIN válido de conexión o de entorno vincula el permiso a esa conexión o entorno.
4. Se emite el código (5 minutos de vida) y el navegador vuelve al cliente por la página de redirección, con el código y el estado en la URI. Si la autorización ya se canjeó, aparece la página de confirmación.

## Tokens

El endpoint acepta dos concesiones y ninguna más.

`authorization_code` lleva `code`, `redirect_uri`, `client_id`, `code_verifier` y `resource`. El verificador se comprueba contra el desafío S256 guardado. El canje emite el par de tokens y guarda el código como usado.

`refresh_token` lleva `refresh_token`, `client_id` y `resource`. El refresco emite un par nuevo y marca el anterior como reemplazado. Un token reemplazado se acepta 120 segundos más y devuelve el mismo par, para cubrir reintentos. Pasado ese plazo, su uso se rechaza.

La respuesta trae `access_token`, `token_type` (`Bearer`), `expires_in` en segundos, `refresh_token` y `scope`. `expires_in` se limita a la vida restante del token guardado.

Errores: `unsupported_grant_type` para otra concesión, `invalid_grant` para código o refresco inválido, `invalid_request` para campos faltantes y `invalid_client` cuando se exige certificado de cliente y no hay uno válido.

## Registro de clientes

`POST /oauth/register` recibe JSON con `client_name`, `redirect_uris`, `grant_types`, `response_types` y `token_endpoint_auth_method`. La concesión `authorization_code` es obligatoria. Cada URI de redirección debe ser válida (ver [Seguridad](seguridad.md)).

La respuesta es 201 con `client_id`, `client_id_issued_at`, `client_name`, `redirect_uris`, `grant_types` (`authorization_code`, `refresh_token`), `response_types` (`code`) y `token_endpoint_auth_method` (`none`). No se emite secreto de cliente: la autenticación del cliente es `none`.

El ID de cliente lo genera el servidor y el registro queda guardado en el estado. Un cliente predefinido con el mismo ID y otras URIs devuelve error en `New`.

## Documento de metadatos del cliente

En modo `cimd`, el cliente se resuelve desde su documento de metadatos. La lectura tiene límites estrictos: solo HTTPS, sin redirecciones, 10 segundos en total y 5 KiB como máximo. El host se resuelve y debe ser una IP pública. La respuesta debe ser JSON con al menos una URI de redirección válida. Los errores de lectura devuelven el tipo `Error` de `client_metadata.go`, con la causa sin exponer el contenido descargado.
