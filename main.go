package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"certrelay/internal/auth"
	"certrelay/internal/deploy"
	"certrelay/internal/issuer"
)

//go:embed web/index.html web/style.css web/app.js web/favicon.ico
var assets embed.FS

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func secret(name string) (string, error) {
	value, filename := os.Getenv(name), os.Getenv(name+"_FILE")
	if filename == "" {
		return value, nil
	}
	if value != "" {
		return "", fmt.Errorf("set just one of %s and %s_FILE", name, name)
	}
	body, err := os.ReadFile(filename)
	return strings.TrimRight(string(body), "\r\n"), err
}

func run() error {
	dataDir := envDefault("CERTRELAY_DATA_DIR", "./data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	secure, err := strconv.ParseBool(envDefault("CERTRELAY_SECURE_COOKIE", "true"))
	if err != nil {
		return errors.New("invalid CERTRELAY_SECURE_COOKIE")
	}
	staging, err := strconv.ParseBool(envDefault("CERTRELAY_STAGING", "true"))
	if err != nil {
		return errors.New("invalid CERTRELAY_STAGING")
	}
	acceptTerms, err := strconv.ParseBool(envDefault("CERTRELAY_ACME_ACCEPT_TERMS", "false"))
	if err != nil {
		return errors.New("invalid CERTRELAY_ACME_ACCEPT_TERMS")
	}
	password, err := secret("CERTRELAY_ADMIN_PASSWORD")
	if err != nil {
		return err
	}
	token, err := secret("CF_DNS_API_TOKEN")
	if err != nil {
		return err
	}
	email := os.Getenv("CERTRELAY_ADMIN_EMAIL")
	login, err := auth.New(dataDir, email, password, secure)
	if err != nil {
		return err
	}
	ssh, err := deploy.Open(dataDir)
	if err != nil {
		return err
	}
	environment := "production"
	if staging {
		environment = "staging"
	}
	db, snapshot, err := openStore(filepath.Join(dataDir, environment+".sqlite"))
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := &application{
		db: db, state: snapshot, ctx: ctx, ssh: ssh, dataDir: dataDir, environment: environment,
		issuer: issuer.Client{DataDir: dataDir, Email: envDefault("CERTRELAY_ACME_EMAIL", email), Token: strings.TrimSpace(token), Staging: staging, AcceptTerms: acceptTerms},
	}
	mux := http.NewServeMux()
	login.Register(mux)
	app.register(mux, login.Require)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	web, err := fs.Sub(assets, "web")
	if err != nil {
		return err
	}
	mux.Handle("GET /{$}", http.FileServerFS(web))
	mux.Handle("GET /style.css", http.FileServerFS(web))
	mux.Handle("GET /app.js", http.FileServerFS(web))
	mux.Handle("GET /favicon.ico", http.FileServerFS(web))
	server := &http.Server{
		Addr: envDefault("CERTRELAY_ADDR", ":8080"), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 65 * time.Second, IdleTimeout: 75 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
			w.Header().Set("Cache-Control", "no-store")
			mux.ServeHTTP(w, r)
		}),
	}
	go app.schedule()
	go func() {
		<-ctx.Done()
		deadline, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_ = server.Shutdown(deadline)
	}()
	log.Printf("CertRelay listening on %s (%s)", server.Addr, environment)
	err = server.ListenAndServe()
	stop()
	app.workers.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
