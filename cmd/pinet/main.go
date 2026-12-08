package main

import (
	"log"
	"net/http"
	"time"

	"pinet/internal/api"
)

func main() {
	// Development-only endpoint: never bind to external interfaces without authentication.
	server := &http.Server{Addr: "127.0.0.1:8080", Handler: api.NewHandler(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("development API listening on http://%s", server.Addr)
	log.Fatal(server.ListenAndServe())
}
