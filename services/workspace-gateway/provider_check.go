package main

import (
	"context"
	"net/http"
	"time"

	"shared/sealed"
)

const testProviderPath = aiPath + "/test"

// The form selects only an ID. Bind each credential to its own HTTPS origin.
// Bob and Kiro have no discovery endpoint here, so probe without a credential.
type providerProbe struct {
	kind, endpoint   string
	store            apiKeyStore
	reachabilityOnly bool
}

func (g *gateway) probes() map[string]providerProbe {
	return map[string]providerProbe{
		"anthropic":  {sealed.AnthropicKey, "https://api.anthropic.com/v1/models", g.anthropic, false},
		"openai":     {sealed.OpenAIKey, "https://api.openai.com/v1/models", g.openai, false},
		"openrouter": {sealed.OpenRouterKey, "https://openrouter.ai/api/v1/key", g.openrouter, false},
		"bob":        {sealed.BobKey, "https://api.us-east.bob.ibm.com/", g.bob, true},
		"kiro":       {sealed.KiroKey, "https://runtime.us-east-1.kiro.dev/", g.kiro, true},
	}
}

func (g *gateway) keyActivity(user string) map[string]time.Time {
	reg, ok := g.reg.(*pgRegistry)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rows, err := reg.db.Query(ctx, `SELECT kind,last_used FROM api_keys WHERE user_id=$1 AND last_used IS NOT NULL`, user)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string]time.Time{}
	probes := g.probes()
	for rows.Next() {
		var kind string
		var when time.Time
		if rows.Scan(&kind, &when) != nil {
			return nil
		}
		for id, p := range probes {
			if p.kind == kind {
				out[id] = when
			}
		}
	}
	return out
}

func (g *gateway) testProvider(w http.ResponseWriter, r *http.Request, email string) {
	id := r.PostFormValue("provider")
	p, ok := g.probes()[id]
	store, configured := p.store.(*pgAPIKeys)
	if !ok || !configured || store.kind != p.kind {
		page(w, http.StatusForbidden, "Provider unavailable.")
		return
	}
	sr := w.(settingsResponse)
	sr.provider = id
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	ws, err := g.reg.Lookup(ctx, email)
	if err != nil || ws == nil || ws.Status != statusReady {
		g.render(sr, email, ws, "A ready workspace is required.")
		return
	}
	var ciphertext []byte
	err = store.db.QueryRow(ctx, `SELECT ciphertext FROM api_keys WHERE user_id=$1 AND kind=$2`, ws.User, p.kind).Scan(&ciphertext)
	if err != nil {
		g.render(sr, email, ws, "Could not find the saved key.")
		return
	}
	var key []byte
	if !p.reachabilityOnly {
		key, err = store.box.Open(p.kind, ws.User, ciphertext)
		if err != nil || len(key) == 0 {
			g.render(sr, email, ws, "Could not read the saved key.")
			return
		}
	}
	notice, problem := p.check(ctx, key, nil)
	g.renderNotice(sr, email, ws, problem, notice)
}

func (p providerProbe) check(ctx context.Context, key []byte, transport http.RoundTripper) (string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint, nil)
	if err != nil {
		return "", "Provider unavailable."
	}
	if !p.reachabilityOnly {
		if p.kind == sealed.AnthropicKey {
			req.Header.Set("x-api-key", string(key))
			req.Header.Set("anthropic-version", "2023-06-01")
		} else {
			req.Header.Set("Authorization", "Bearer "+string(key))
		}
	}
	// Never forward authentication headers through redirects or display remote errors.
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", "Could not reach the provider. Try again later."
	}
	defer resp.Body.Close()
	if p.reachabilityOnly {
		return "Provider reachable from Deckhand. Key validity was not checked.", ""
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return "Provider accepted the saved key.", ""
	case http.StatusUnauthorized:
		return "", "Provider rejected the key. Check or replace it."
	case http.StatusForbidden:
		return "", "Provider denied this check. Verify the key’s permissions."
	default:
		return "", "Connection test inconclusive. Try again later."
	}
}
