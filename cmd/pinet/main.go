package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"time"

	"pinet/adapters/sqlite"
	"pinet/internal/api"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	dbPath := flag.String("db", "", "optional SQLite settings database path (development only)")
	flag.Parse()
	if *dbPath != "" {
		store, err := sqlite.Open(context.Background(), *dbPath)
		if err != nil {
			return err
		}
		defer store.Close()
		log.Print("SQLite settings store initialized")
	}
	// Development-only endpoint: never bind to external interfaces without authentication.
	server := &http.Server{Addr: "127.0.0.1:8080", Handler: api.NewHandler(), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("development API listening on http://%s", server.Addr)
	return server.ListenAndServe()
}
