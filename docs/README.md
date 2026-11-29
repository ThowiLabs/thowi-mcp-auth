# Documentación

Documentación detallada de thowi-mcp-auth. El README es la entrada rápida. Estos archivos describen cada parte con sus reglas y valores.

- [Configuración](configuracion.md): todos los campos de `Config`, valores por defecto y validación.
- [Flujos](flujos.md): metadatos, autorización, tokens y registro de clientes.
- [Permisos](permisos.md): alcances, permisos, conexiones y entornos.
- [Páginas](paginas.md): las tres plantillas del flujo y el contrato del formulario.
- [Estado](estado.md): el archivo de estado, permisos y limpieza.
- [Seguridad](seguridad.md): PIN, CSRF, PKCE, límites y reglas de red.
- [mTLS](mtls.md): el paquete de la CA de cliente de OpenAI.

La librería solo usa la librería estándar de Go. No guarda secretos en el repositorio ni en el código.
