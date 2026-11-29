# Seguridad

## PIN

El PIN global se compara en tiempo constante contra su hash SHA-256 y nunca se guarda en el archivo. Los PIN de entornos y conexiones se guardan como hash. Un PIN se muestra una sola vez, al crear o rotar su conexión o entorno. Si se pierde, se rota y se entrega el nuevo.

El límite de intentos es por IP: 5 intentos en 5 minutos y bloqueo de 15 minutos. La IP se toma de `X-Forwarded-For` o `X-Real-IP` solo cuando la conexión viene de loopback. Tras un acierto, el contador se limpia.

## CSRF y PKCE

La página de autorización usa una cookie CSRF por sesión y un campo oculto con el mismo valor, comparados en tiempo constante. Sin ambos, el flujo se rechaza y hay que reiniciarlo.

PKCE es obligatorio y solo admite S256. Sin `code_challenge` o con otro método, la autorización se rechaza. El verificador se comprueba contra el desafío guardado al canjear el código.

## Tokens

Los tokens son valores opacos. El canje de un token de refresco emite un par nuevo y marca el anterior como reemplazado. Un token reemplazado se acepta 120 segundos más, para cubrir reintentos en vuelo, y solo encadena al par que lo reemplazó. Pasado ese plazo, su uso se rechaza.

La revisión del permiso en cada petición hace que rotar o revocar una conexión o un entorno invalide los tokens viejos sin lista de revocación.

## Red y metadatos

El documento de metadatos del cliente solo se lee por HTTPS, sin redirecciones, con 10 segundos de límite total y 5 KiB de tamaño máximo. El host se resuelve y debe ser una IP pública: se rechazan IPs privadas, de loopback, de enlace local, multicast y sin especificar, además de prefijos bloqueados. La respuesta debe ser JSON válido con al menos una URI de redirección.

Las URIs de redirección aceptan HTTPS con cualquier host, o HTTP solo en localhost (`localhost`, `127.0.0.1`, `::1`). No se aceptan URIs con usuario, fragmento, formato opaco ni barras invertidas.

## Páginas

Las páginas llevan `Cache-Control: no-store`, `Pragma: no-cache`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` y una CSP que solo permite estilos en línea y envíos del propio formulario. La página de redirección además niega ancestros de marco.

## Certificados

Con `RequireClientCertificate`, el endpoint de tokens exige un certificado de cliente verificado para el nombre DNS configurado. Sin certificado válido, el endpoint devuelve `invalid_client`.

## Qué no hace la librería

La librería no decide quién puede hacer qué dentro de la aplicación. Solo autentica, emite y valida. La autorización por acción queda en la aplicación que lee el permiso.
