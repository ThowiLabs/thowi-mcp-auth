# Páginas

El flujo de autorización usa tres páginas HTML servidas por la librería. Las tres se pueden reemplazar con plantillas propias desde `Config`. Si un campo queda vacío, se usa la página integrada.

## Campos

| Campo en `Config` | Página | Datos que recibe |
|---|---|---|
| `AuthorizePage` | Aprobación, con campo de PIN | SessionID, CSRF, PINEnabled, Error, ClientName, ClientIDHost, RedirectHost |
| `AuthorizeCompletePage` | Confirmación tras autorizar | Ninguno |
| `AuthorizeHandoffPage` | Redirección de vuelta al cliente | Target |

## Contrato del formulario

La plantilla propia de aprobación debe conservar los campos del formulario. Si falta uno, el paso de aprobación no puede leer la respuesta:

- `authorization_session`: ID de la sesión, campo oculto.
- `csrf`: token CSRF, campo oculto.
- `pin`: el PIN, campo de contraseña. Solo se muestra cuando `PINEnabled` es verdadero.
- `decision`: `approve` o `deny`, en los botones.

La plantilla de redirección debe llevar al navegador a `Target`. La integrada usa un refresco inmediato y un enlace con el mismo destino.

## Qué queda en la librería

Cambiar la plantilla no cambia el comportamiento. La librería sigue poniendo los encabezados de seguridad (`no-store`, `X-Frame-Options: DENY`, CSP restrictiva), validando el CSRF con comparación en tiempo constante, validando el PIN y aplicando el límite de intentos por IP.

## Ejemplo

```go
page, err := template.New("authorize").Parse(`<h1>Autorizar</h1>
{{if .Error}}<p>{{.Error}}</p>{{end}}
<form method="post" action="/oauth/authorize">
<input type="hidden" name="authorization_session" value="{{.SessionID}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .PINEnabled}}<input type="password" name="pin" required>{{end}}
<button name="decision" value="approve">Autorizar</button>
<button name="decision" value="deny">Cancelar</button>
</form>`)
if err != nil {
	log.Fatal(err)
}

srv, err := oauth.New(oauth.Config{
	PublicURL:     "https://mcp.example.com",
	StateFile:     "./oauth-state.json",
	AuthorizePage: page,
})
```

El ejemplo muestra la forma mínima. Los textos, el diseño y los nombres de los botones los decide la plantilla.
