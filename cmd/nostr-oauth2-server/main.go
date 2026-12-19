package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
	"github.com/mlekudev/gitea-nostr-auth/internal/handler"
	"github.com/mlekudev/gitea-nostr-auth/internal/nostr"
	"github.com/mlekudev/gitea-nostr-auth/internal/oauth2"
	"github.com/mlekudev/gitea-nostr-auth/pkg/version"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return
	}
	var (
		cfg    *config.Config
		source string
		err    error
	)
	cfg, err = config.Load(*configPath)
	if err != nil {
		// Try environment variables if config file not found
		if !os.IsNotExist(err) {
			log.Fatalf("failed to load config: %v", err)
		}
		if cfg, err = config.FromEnv(); err != nil {
			log.Fatalf("failed to load config from environment: %v", err)
		}
		source = "environment"
	} else {
		source = *configPath
	}

	if err := cfg.Validate(); err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}
	proxies, err := cfg.TrustedProxyNets()
	if err != nil {
		log.Fatalf("invalid configuration: %v", err)
	}
	if len(proxies) == 0 {
		log.Printf(
			"WARNING: server.trusted_proxies is empty; rate limits key on the peer " +
				"address, so behind a reverse proxy every client shares one bucket",
		)
	}

	store := oauth2.NewMemoryStore()
	fetcher, err := nostr.NewFetcher(
		cfg.Nostr.FallbackRelays,
		cfg.Nostr.AllowPrivateRelays,
		cfg.Nostr.MaxUserRelays,
		cfg.Nostr.AllowedRelayHosts,
	)
	if err != nil {
		log.Fatalf("invalid relay configuration: %v", err)
	}
	signer, err := oauth2.NewSigner(cfg.OAuth2.SigningKey)
	if err != nil {
		log.Fatalf("failed to create id_token signer: %v", err)
	}

	router := handler.NewRouter(cfg, store, fetcher, signer, proxies)

	srv := &http.Server{
		Addr:              cfg.Server.Address(),
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	log.Printf(
		"Starting nostr-oauth2-server on %s (config from %s)", srv.Addr, source,
	)
	log.Printf("Base URL: %s", cfg.Server.BaseURL)
	log.Printf(
		"Fallback relays: %s", strings.Join(cfg.Nostr.FallbackRelays, ", "),
	)
	if cfg.Nostr.AllowPrivateRelays {
		log.Printf("WARNING: nostr.allow_private_relays is enabled; relay hosts are not restricted to public addresses")
	}

	if err := srv.ListenAndServe(); err != nil && !errors.Is(
		err, http.ErrServerClosed,
	) {
		log.Fatalf("server error: %v", err)
	}
}
