# Configuración

Toda la configuración vive en `oauth.Config` y se valida en `New`. Un valor cero toma el valor por defecto indicado.

## Campos

| Campo | Qué hace | Por defecto |
|---|---|---|
| `PublicURL` | URL pública del recurso. Debe ser absoluta. Fuera de localhost exige HTTPS. | Obligatorio |
| `StateFile` | Ruta del archivo JSON de estado. La ruta es obligatoria. | Obligatorio |
| `AccessTTL` | Vida del token de acceso. | 15 minutos |
| `RefreshTTL` | Vida del token de refresco. | 365 días |
| `CodeTTL` | Vida del código de autorización. | 5 minutos |
| `SessionTTL` | Vida de la sesión de autorización en la página. | 15 minutos |
| `RequireClientCertificate` | Exige certificado de cliente verificado en el endpoint de tokens. | `false` |
| `ClientCertificateDNSName` | Nombre DNS que debe traer el certificado de cliente. | Vacío |
| `AccessPIN` | Clave de aprobación de la página de autorización. Se guarda solo su hash en memoria. Vacío desactiva el PIN global. | Vacío |
| `PINMaxAttempts` | Intentos de PIN fallidos antes del bloqueo, por IP. | 5 |
| `PINWindow` | Ventana en la que se cuentan los intentos. | 5 minutos |
| `PINLockout` | Duración del bloqueo tras agotar los intentos. | 15 minutos |
| `MultiTenant` | Compatibilidad hacia atrás. Preferir `AllowMultipleClients`. | `false` |
| `AllowMultipleClients` | Permite varios IDs de cliente en el mismo recurso. | `false` |
| `RequireSandbox` | Exige que cada permiso lleve un entorno. | `false` |
| `ClientMode` | Modo de descubrimiento de clientes. | `auto` |
| `ProvidedClientID` | ID del cliente predefinido. | Vacío |
| `ProvidedRedirectURIs` | URIs de redirección del cliente predefinido. | Vacío |

## Modos de cliente

`ClientMode` acepta `auto`, `cimd`, `dcr` y `provided`. Un valor distinto devuelve error en `New`. El modo guardado en el archivo de estado manda sobre el de la configuración, y `SetClientMode` lo cambia en vivo y lo guarda.

- `auto`: acepta los modos configurados. Anuncia documento de metadatos de cliente y endpoint de registro.
- `cimd`: solo documentos de metadatos de cliente. Anuncia soporte de documento de metadatos, no de registro.
- `dcr`: solo registro dinámico de clientes. Anuncia el endpoint de registro.
- `provided`: solo el cliente predefinido.

## Cliente predefinido

Si se define `ProvidedClientID` o `ProvidedRedirectURIs`, ambos son obligatorios. El ID debe ser válido y cada URI debe pasar la misma validación que el registro: HTTPS, o HTTP solo en localhost. Si el ID ya existe registrado con otras URIs, `New` devuelve error.

## PIN y certificados

El PIN global se compara en tiempo constante contra su hash SHA-256. El límite de intentos es por IP y usa `X-Forwarded-For` o `X-Real-IP` solo cuando la conexión viene de loopback.

Con `RequireClientCertificate`, el endpoint de tokens exige un certificado de cliente verificado para el nombre DNS configurado. Los demás endpoints no lo exigen.
