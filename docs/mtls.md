# mTLS

El paquete `mtls` descarga y mantiene el paquete de certificados de CA de cliente de OpenAI para conectores mTLS. Es opcional y no lo usa el paquete `oauth`.

## Uso

```go
refreshed, err := mtls.EnsureOpenAICABundle(ctx, mtls.DefaultOpenAICABundle)
```

`DefaultOpenAICABundle` es `/var/lib/thowi-mcp-auth/openai-client-ca.pem`. Se puede pasar otra ruta.

## Comportamiento

La función descarga la CA raíz y la CA de conectores desde los endpoints oficiales de OpenAI, comprueba que la cadena es válida y escribe el paquete de forma atómica con permiso 0644. Devuelve verdadero si el paquete se refrescó desde la red.

Si la descarga falla y existe un paquete en caché válido, se acepta la caché y la función devuelve falso sin error. Así un corte transitorio no impide el arranque. Si no hay descarga ni caché válida, devuelve error.

El cliente HTTP usa 15 segundos de límite. Cada respuesta acepta 512 KiB como máximo.
