# Permisos

## Alcances

Solo existen dos alcances: `root` y `offline_access`. Una petición sin alcance toma `root`. Un alcance distinto devuelve error. `offline_access` se acepta pero no amplía privilegios: los tokens de refresco siempre se emiten tras la aprobación del usuario.

## El permiso

`ValidateBearer` recibe la petición, lee el token del encabezado `Authorization` y devuelve error si el token no existe, venció o su permiso ya no es válido. Si el token es válido, deja el permiso en el contexto de la petición y `AccessGrantFromRequest` lo devuelve.

El permiso trae:

- `EnvironmentID` y `SandboxID`: el entorno y el sandbox del permiso, si los hay.
- `OwnerUserID`: el dueño del entorno o de la conexión.
- `Kind`: la clase del entorno (`sandbox` o `master`).
- `ConnectionID`, `ConnectionName` y `ClientName`: la conexión y el cliente vinculados.
- `Permanent`: verdadero cuando la conexión o el entorno no vencen.
- `ExpiresAt`: vencimiento del permiso.

## Revisión en cada petición

El permiso se revisa en cada petición, no solo al conectar. La revisión exige:

- La conexión existe, no está revocada ni vencida, y su revisión coincide con la del token. Rotar o revocar la conexión invalida los tokens viejos al instante.
- El entorno existe, no está revocado ni vencido, y su revisión coincide con la del token.
- Un permiso solo de conexión, sin entorno, salta la revisión de entorno. El PIN de la conexión se valida por separado.

## Conexiones

Una conexión es un PIN nombrado que identifica a un cliente sin crear entornos separados. Las funciones viven en el servidor:

- `CreateConnection(name)` crea la conexión y devuelve el resumen y el PIN. El PIN solo se muestra en ese momento.
- `CreateConnectionForOwner` y `CreateConnectionForOwnerWithTTL` agregan dueño, vigencia y permanencia.
- `RenameConnection` cambia el nombre.
- `RotateConnection` y `RotateConnectionWithTTL` cambian el PIN y suben la revisión. Los tokens viejos dejan de validar.
- `RevokeConnection` revoca. `ReactivateConnection` y `ReactivateConnectionWithTTL` reactivan con PIN nuevo.
- `BulkConnections` aplica una acción a varias. `DeleteRevokedConnection` borra una revocada.
- `ListConnections` y `HasConnections` consultan el estado.

El PIN de conexión es numérico, de 10 dígitos. Con búsqueda, el PIN se muestra con un prefijo de 6 caracteres hexadecimales y un guion, que sirve para encontrar la conexión sin exponer el PIN. En el estado solo se guarda el hash del PIN.

Al aprobar en la página, la conexión queda vinculada al cliente que autorizó. El permiso refleja esa vinculación en `ConnectionID`, `ConnectionName` y `ClientName`.

## Entornos

Un entorno es un ámbito con PIN propio, con o sin sandbox. Las funciones viven en el servidor:

- `CreateEnvironment(name, ttl)` crea un entorno simple.
- `CreateSandboxEnvironment(name, ownerUserID, sandboxID, ttl, permanent)` crea un entorno ligado a un sandbox.
- `CreateMasterEnvironment(name, ownerUserID, ttl, permanent)` crea el entorno maestro.
- `MasterEnvironment` devuelve el entorno maestro, si existe.
- `RotateEnvironment` y `RotateEnvironmentAccess` cambian el PIN y suben la revisión.
- `RevokeEnvironment` revoca. `ListEnvironments` y `HasEnvironments` consultan el estado.

La vigencia debe estar entre 1 minuto y 7 días, salvo entornos permanentes. El nombre es obligatorio y admite 80 caracteres como máximo. El PIN es numérico, de 10 dígitos, y en el estado solo se guarda su hash con sal.

Con `RequireSandbox`, cada permiso debe llevar un entorno. Sin entornos ni conexiones, el PIN global de `AccessPIN` autoriza el flujo.
