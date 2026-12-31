# Authentik OIDC Login Probe

Minimal Go example for testing Authentik OIDC login (PKCE) and inspecting the JWT.

## Usage

```bash
go run .
```

The program opens your browser, waits for the login, verifies the access token (signature, issuer, audience and expiry)
and prints its header, claims and expiry time.
It does not store or print the raw token.

## Authentik setup

Authentik is self-hosted on Kubernetes, using the official Helm chart and
[these manifests](https://github.com/wim-vdw/argocd-k8s-resources/tree/main/manifests/authentik/overlays/prod).  
It is exposed over HTTPS through a Tailscale ingress at `https://authentik.<tailnet>.ts.net`, so the machine running
this program must be connected to the same tailnet.

## Configuration

Change the constants at the top of `main.go` to use another Authentik application. The provider in Authentik needs:

- Client type: Public
- Redirect URI (strict): `http://127.0.0.1:8765/callback`
- Signing key: an RSA key (RS256)
- Scopes: `openid`, `profile`, `email`

The `groups` claim lists the user's Authentik groups and comes from the `profile` scope.
