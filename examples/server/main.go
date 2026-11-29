// Command server mounts the thowi-mcp-auth OAuth server and one
// protected endpoint. Configuration comes from the environment; no
// secret is written in code.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/ThowiLabs/thowi-mcp-auth"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	srv, err := oauth.New(oauth.Config{
		PublicURL: env("OAUTH_PUBLIC_URL", "http://localhost:8080"),
		StateFile: env("OAUTH_STATE_FILE", "./oauth-state.json"),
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
}
