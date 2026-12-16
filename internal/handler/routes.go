package handler

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/mlekudev/gitea-nostr-auth/internal/config"
	"github.com/mlekudev/gitea-nostr-auth/internal/nostr"
	"github.com/mlekudev/gitea-nostr-auth/internal/oauth2"
)

func NewRouter(
	cfg *config.Config,
	store oauth2.Store,
	fetcher *nostr.Fetcher,
	signer *oauth2.Signer,
	trustedProxies []*net.IPNet,
) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.Recoverer)
	r.Use(securityHeaders(strings.HasPrefix(cfg.Server.BaseURL, "https://")))
	r.Use(requestLog)

	h := &Handler{
		cfg:            cfg,
		store:          store,
		fetcher:        fetcher,
		signer:         signer,
		trustedProxies: trustedProxies,
		authorizeLimit: newLimiter(30, time.Minute),
		verifyLimit:    newLimiter(30, time.Minute),
		tokenLimit:     newLimiter(60, time.Minute),
		userinfoLimit:  newLimiter(120, time.Minute),
	}

	// OIDC discovery and keys
	r.Get("/.well-known/openid-configuration", h.OIDCDiscovery)
	r.Get("/.well-known/jwks.json", h.JWKS)

	// OAuth2 endpoints
	r.Get("/authorize", h.limited(h.authorizeLimit, h.Authorize))
	r.With(limitBody(64<<10)).Post("/verify", h.limited(h.verifyLimit, h.Verify))
	r.With(limitBody(16<<10)).Post("/token", h.limited(h.tokenLimit, h.Token))
	r.Get("/userinfo", h.limited(h.userinfoLimit, h.UserInfo))

	return r
}

type Handler struct {
	cfg            *config.Config
	store          oauth2.Store
	fetcher        *nostr.Fetcher
	signer         *oauth2.Signer
	trustedProxies []*net.IPNet

	authorizeLimit *limiter
	verifyLimit    *limiter
	tokenLimit     *limiter
	userinfoLimit  *limiter
}
