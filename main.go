package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	issuer       = "https://authentik.tail858f03.ts.net/application/o/testcli/"
	clientID     = "EG5guxMAVtK7AAywNlHldCvraqs1uxDCygbi8ByN"
	callbackAddr = "127.0.0.1:8765"
	redirectURL  = "http://" + callbackAddr + "/callback"
)

func main() {
	log.SetFlags(0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		log.Fatalf("Cannot load the OIDC configuration: %v", err)
	}
	token, err := login(ctx, provider)
	if err != nil {
		log.Fatalf("Login failed: %v", err)
	}
	if err := inspect(ctx, provider, token); err != nil {
		log.Fatalf("Invalid token: %v", err)
	}
}

// login runs the authorization code flow with PKCE and returns the access token.
func login(ctx context.Context, provider *oidc.Provider) (string, error) {
	config := oauth2.Config{
		ClientID:    clientID,
		Endpoint:    provider.Endpoint(),
		RedirectURL: redirectURL,
		Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
	}
	// A public client has no secret, so the client ID goes in the request body.
	config.Endpoint.AuthStyle = oauth2.AuthStyleInParams

	state := rand.Text()
	verifier := oauth2.GenerateVerifier()

	listener, err := net.Listen("tcp", callbackAddr)
	if err != nil {
		return "", err
	}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second}
	defer func() {
		// Shutdown lets the browser receive its response before the program exits.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	codes := make(chan string, 1)
	failures := make(chan error, 1)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		// Old browser tabs can still send callbacks that belong to an earlier login.
		if r.URL.Path != "/callback" || query.Get("state") != state {
			http.Error(w, "This request does not belong to the current login.", http.StatusBadRequest)
			return
		}
		fmt.Fprintln(w, "You can close this window.")
		if code := query.Get("code"); code != "" {
			select {
			case codes <- code:
			default:
			}
			return
		}
		select {
		case failures <- fmt.Errorf("%s %s", query.Get("error"), query.Get("error_description")):
		default:
		}
	})
	go func() { _ = server.Serve(listener) }()

	url := config.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier))
	fmt.Printf("Log in using your browser:\n%s\n\n", url)
	if err := openBrowser(url); err != nil {
		fmt.Println("Could not open a browser; open the URL above yourself.")
	}

	select {
	case <-ctx.Done():
		return "", errors.New("timed out waiting for the browser")
	case err := <-failures:
		return "", err
	case code := <-codes:
		token, err := config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
		if err != nil {
			return "", err
		}
		return token.AccessToken, nil
	}
}

// inspect verifies the token and prints its header, claims and expiry time.
func inspect(ctx context.Context, provider *oidc.Provider, token string) error {
	// Authentik access tokens are JWTs with the client ID as audience, so the ID
	// token verifier can check the signature, issuer, audience and expiry.
	verified, err := provider.Verifier(&oidc.Config{
		ClientID:             clientID,
		SupportedSigningAlgs: []string{oidc.RS256},
	}).Verify(ctx, token)
	if err != nil {
		return err
	}

	parts := strings.Split(token, ".")
	for i, name := range []string{"Header", "Claims"} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return err
		}
		var text bytes.Buffer
		if err := json.Indent(&text, raw, "", "  "); err != nil {
			return err
		}
		fmt.Printf("%s:\n%s\n\n", name, &text)
	}

	fmt.Printf("Token is valid until %s\n", verified.Expiry.Local().Format(time.DateTime))
	return nil
}

func openBrowser(url string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Run()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
