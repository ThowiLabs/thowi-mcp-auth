# Estado

## Archivo

Todo el estado vive en un archivo JSON cuya ruta define `StateFile`. La ruta es obligatoria. Si el archivo no existe, se crea vacío. El archivo guarda clientes, sesiones de autorización, códigos, tokens de acceso y de refresco, tokens de refresco reemplazados, conexiones, entornos, el ID del cliente dueño y el modo de cliente guardado.

Cada escritura es atómica: se escribe un archivo temporal en el mismo directorio y se renombra sobre el estado. El directorio queda con permiso 0700 y el archivo con 0600. En Windows, el permiso se aplica con chmod y no con una ACL privada.

El acceso en memoria está protegido por un mutex. No hay bloqueo entre procesos: un solo proceso debe ser dueño del archivo.

## Dueño y recurso

El estado guarda el cliente dueño del recurso. Si la URL pública cambia, el dueño se reinicia y los clientes registrados quedan sin dueño hasta el próximo flujo. `ResetOwner` reinicia el dueño a mano y `ReleaseStaleOwner` libera un dueño obsoleto.

## Limpieza

Las entradas vencidas se podan al acceder al estado: sesiones, códigos y tokens vencidos salen del archivo en la siguiente escritura. Los tokens de refresco reemplazados se conservan solo durante el periodo de gracia y se podan con el mismo mecanismo.

## Tokens guardados

Los tokens se guardan tal cual en el archivo, asociados a cliente, recurso, alcance, entorno y conexión, con su revisión y vencimiento. En los registros solo aparece la huella del token, nunca el valor. El PIN global de `AccessPIN` no se guarda: solo vive su hash en memoria. Los PIN de entornos y conexiones se guardan como hash, nunca en claro.
