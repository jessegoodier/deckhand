package main

import (
	"html/template"
	"net/http"
	"time"
)

type cloudProvider struct {
	Name, Path string
}

// List only providers the user may open. Each handler checks its own grant again.
func (g *gateway) cloudProviders(r *http.Request) []cloudProvider {
	var providers []cloudProvider
	if g.mayUseAWS(r) {
		providers = append(providers, cloudProvider{"AWS", awsPath})
	}
	return providers
}

// POST handlers render their result in place. Keep the relevant disclosure open,
// including when a key or license fails validation.
var providerForms = map[string]string{
	platformPath + "/bob": "bob", bobLicensePath: "bob", platformPath + "/kiro": "kiro",
	platformPath + "/openrouter": "openrouter", platformPath + "/anthropic": "anthropic", platformPath + "/openai": "openai",
}

type aiProvider struct {
	ID, Name, Tool, KeyURL, Placeholder, Removal string
	Saved                                        time.Time
}

func (g *gateway) aiProviders(ws *workspace) []aiProvider {
	if ws == nil {
		ws = &workspace{}
	}
	var providers []aiProvider
	if g.anthropic != nil {
		providers = append(providers, aiProvider{"anthropic", "Anthropic", "Claude Code", "https://console.anthropic.com/settings/keys", "sk-ant-…", "Claude will stop using this API key.", ws.AnthropicKeySaved})
	}
	if g.openai != nil {
		providers = append(providers, aiProvider{"openai", "OpenAI", "Codex", "https://platform.openai.com/api-keys", "sk-proj-…", "Codex will stop using this API key.", ws.OpenAIKeySaved})
	}
	if g.openrouter != nil {
		providers = append(providers, aiProvider{"openrouter", "OpenRouter", "Paperclip, Pi and compatible tools", "https://openrouter.ai/settings/keys", "sk-or-v1-…", "Your tools will stop using this OpenRouter key.", ws.OpenRouterKeySaved})
	}
	if g.kiro != nil {
		providers = append(providers, aiProvider{"kiro", "Kiro", "Kiro CLI and Quark", "https://app.kiro.dev", "ksk_…", "Kiro CLI may ask you to sign in again.", ws.KiroKeySaved})
	}
	if g.bob != nil {
		providers = append(providers, aiProvider{"bob", "Bob", "IBM Bob Shell", "https://bob.ibm.com/admin/apikeys", "", "Bob needs a key to access its API.", ws.BobKeySaved})
	}
	return providers
}

var aiPage = template.Must(template.New("providers").Funcs(template.FuncMap{"rotations": func() []int { return []int{0, 60, 120, 180, 240, 300} }}).Parse(pageHead + `<title>AI Providers · deckhand</title>
{{if .Refresh}}{{if .ActiveProvider}}<meta http-equiv="refresh" content="3;url=` + aiPath + `">{{else}}<meta http-equiv="refresh" content="3">{{end}}{{end}}
<style>
.mark{display:grid;place-items:center;flex:none;width:42px;height:42px;border-radius:12px;background:var(--bg-inset);color:var(--accent)}
.mark svg{width:26px;height:26px}#anthropic .mark{color:var(--attention)}#openai .mark{color:var(--fg)}#kiro .mark{color:var(--success)}
.provider{padding:0;overflow-wrap:anywhere;margin-bottom:12px;border-radius:10px}
.provider[open],.provider:hover{border-color:var(--accent)}
.provider summary{display:flex;align-items:center;gap:12px;padding:16px;color:var(--fg);list-style:none}
.provider summary::-webkit-details-marker{display:none}
.provider summary::after{content:"";width:7px;height:7px;border:solid var(--fg-muted);border-width:0 2px 2px 0;transform:rotate(45deg);margin:0 4px 4px 0}
.provider[open] summary::after{transform:rotate(225deg);margin-bottom:0}
.provider summary b{font-size:16px}
.provider .pill{margin-left:auto;white-space:nowrap}
.provider-body{padding:16px;border-top:1px solid var(--border);background:var(--bg);border-radius:0 0 10px 10px}
.provider-body p:first-child{margin-top:0}
.provider-body h3{font-size:14px;margin:0}
.provider-body .danger-zone{margin:16px 0 0}
.provider-body .row button{margin-left:auto}
@media(max-width:500px){.provider summary{padding:12px;gap:8px}.provider .pill{padding:0 6px}.provider summary .small{display:none}}
</style>{{.Nav}}` + settingsSide + `
<h1>AI Providers</h1>
{{if .Providers}}
<p class="desc">Keys are encrypted and shared across your workspaces. You can replace or remove them, but you can’t view them again.</p>
{{if not .Status}}<p class="box">You don't have a workspace yet. <a href="` + setupPath + `">Create a workspace</a> to save keys.</p>
{{else if ne .Status "ready"}}<p class="box">You can manage keys once your workspace is ready.</p>{{end}}
<div class="row"><h2>API keys</h2><span class="muted" style="margin-left:auto">{{.SavedKeys}} of {{len .Providers}} saved</span></div>
<p class="desc small">Last used records when Deckhand supplied a key to an outgoing request, even if the provider rejected it. Times are approximate.</p>
{{range .Providers}}
<details class="box provider" id="{{.ID}}"{{if eq $.ActiveProvider .ID}} open{{end}}>
<summary><span class="mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round">
{{if eq .ID "anthropic"}}<path d="M2 26 10 6h3l8 20M6 19h11M21 6l8 20" stroke-width="4"/>
{{else if eq .ID "openai"}}{{range $i := rotations}}<path transform="rotate({{$i}} 16 16)" d="M16 9l7 4v8a7 7 0 0 1-12 5"/>{{end}}
{{else if eq .ID "openrouter"}}<path d="M2 16h5c8 0 9-10 16-10h6m-5-4 5 4-5 4M7 16c8 0 9 10 16 10h6m-5-4 5 4-5 4"/>
{{else if eq .ID "kiro"}}<path d="M5 27V14a11 11 0 0 1 22 0v13l-6-3-5 4-5-4zM12 13v4m8-4v4"/>
{{else}}<rect x="4" y="9" width="24" height="18" rx="6"/><path d="M16 4v5m-5 7v3m10-3v3"/>{{end}}</svg></span><span><b>{{.Name}}</b><br><span class="muted small">{{.Tool}}</span></span>
{{if .Saved.IsZero}}<span class="pill muted">No key</span>{{else}}<span class="pill ready">Key saved</span>{{end}}</summary>
<div class="provider-body">
{{if eq .ID "anthropic"}}<p>Use Claude in Quark, T3 Code or Paperclip. Workspaces with Bedrock keep using it unless you override it.</p>
<p>Have a Claude subscription? Run <code>claude auth login</code> in your workspace.</p>
{{else if eq .ID "openai"}}<p>Use Codex in Quark, T3 Code or Paperclip. For a ChatGPT subscription, run <code>codex login --device-auth</code> in your workspace.</p>
{{else if eq .ID "openrouter"}}<p>Set a placeholder like <code>sk-or-placeholder</code> in Paperclip or <code>OPENROUTER_API_KEY</code>. Deckhand replaces it on requests to OpenRouter.</p>
{{else if eq .ID "kiro"}}<p>Requires Kiro Pro or higher with API keys enabled. Usage is billed to your Kiro subscription. If you signed in with <code>kiro-cli login</code>, run <code>kiro-cli logout</code> to switch to the key.</p>
{{else if eq .ID "bob"}}<p>Choose the <b>Inference</b> scope when creating your key.</p>
{{if $.Status}}<div class="box">
<h3>License</h3>
<p>Bob Shell requires the IBM license agreement. License files:</p>
<ul>
<li><a href="` + platformPath + `/static/vendor/bob-license/license.txt" target="_blank" rel="noopener noreferrer" aria-label="license.txt (opens in a new tab)">license.txt&nbsp;↗</a></li>
<li><a href="` + platformPath + `/static/vendor/bob-license/non_ibm_license.txt" target="_blank" rel="noopener noreferrer" aria-label="non_ibm_license.txt (opens in a new tab)">non_ibm_license.txt&nbsp;↗</a></li>
<li><a href="` + platformPath + `/static/vendor/bob-license/notices.txt" target="_blank" rel="noopener noreferrer" aria-label="notices.txt (opens in a new tab)">notices.txt&nbsp;↗</a></li>
</ul>
{{if not $.BobLicenseAccepted.IsZero}}<p class="row"><span class="pill ready">Accepted</span> <span class="muted">{{$.BobLicenseAccepted.UTC.Format "2006-01-02 15:04 UTC"}}</span></p>
{{else if eq $.Status "ready"}}<form method="post" action="` + bobLicensePath + `"><input type="hidden" name="license" value="{{$.BobLicense}}">
<label class="check"><input type="checkbox" name="accept" value="yes" required> I accept the IBM license agreement</label>
<button class="btn primary">Accept</button></form>
{{else}}<p class="muted">You can accept it once your workspace is ready.</p>{{end}}
</div>
{{end}}
{{end}}
<p><a href="{{.KeyURL}}" target="_blank" rel="noopener noreferrer">Get a key from {{.Name}} ↗</a></p>
{{if not .Saved.IsZero}}<p class="muted small">Saved {{.Saved.UTC.Format "2006-01-02 15:04 UTC"}} · Last used for workspace requests {{with index $.LastUsed .ID}}{{.UTC.Format "2006-01-02 15:04 UTC"}}{{else}}— no activity recorded{{end}}</p>
<form method="post" action="` + testProviderPath + `"><input type="hidden" name="provider" value="{{.ID}}">
<button class="btn">Test connection</button> <span class="muted small">{{if or (eq .ID "bob") (eq .ID "kiro")}}Checks gateway reachability only.{{else}}Checks the saved key without running a model.{{end}}</span></form><hr style="border:0;border-top:1px solid var(--border);margin:18px 0">{{end}}
{{if eq $.Status "ready"}}
<form method="post" action="` + platformPath + `/{{.ID}}">
<div class="field"><label for="{{.ID}}key">{{.Name}} API key</label><input id="{{.ID}}key" name="key" type="password" required maxlength="512" autocomplete="off" placeholder="{{.Placeholder}}"></div>
<button class="btn primary">{{if .Saved.IsZero}}Save key{{else}}Replace key{{end}}</button></form>
{{if not .Saved.IsZero}}
<form class="box danger-zone row" method="post" action="` + platformPath + `/{{.ID}}">
<input type="hidden" name="remove" value="1"><span class="muted small">{{.Removal}}</span><button class="btn danger">Remove key</button></form>
{{end}}{{end}}
</div></details>
{{end}}
<script>
function openProvider() {
 const card = document.getElementById(location.hash.slice(1));
 if (card && card.matches("details.provider")) { card.open = true; card.scrollIntoView(); }
}
openProvider();
window.addEventListener("hashchange",openProvider);
</script>
{{else}}<p class="box muted">No AI providers are enabled for this team.</p>{{end}}
</div></div>` + pageEnd))

var cloudPage = template.Must(template.New("cloud").Parse(pageHead + `<title>Cloud Providers · deckhand</title>{{.Nav}}` + settingsSide + `
<h1>Cloud Providers</h1>
<p class="desc">Manage cloud sign-ins and choose which profiles each workspace can use.</p>
<div class="tiles">
{{range .CloudProviders}}<a class="box" href="{{.Path}}"><strong>{{.Name}}</strong><span class="muted">Sign-ins, profiles and workspace access</span><b>Manage access →</b></a>
{{else}}<div class="box"><strong>No providers available</strong><span class="muted">Ask your team administrator about cloud access.</span></div>{{end}}
<div class="box"><strong>Google Cloud</strong><span class="pill muted">Coming soon</span></div>
<div class="box"><strong>Microsoft Azure</strong><span class="pill muted">Coming soon</span></div>
</div></div></div>` + pageEnd))
