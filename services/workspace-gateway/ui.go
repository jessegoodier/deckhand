package main

// Shared look for every deckhand page (AGENTS.md: all of them live under /deckhand/): the GitHub-dark (Primer) palette
// and wheel logo of the landing page (website/public/index.html, favicon.svg), laid out like GitHub's settings pages.

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strings"

	"rsc.io/qr"
	"workspace-gateway/internal/theme"
)

// deckhand's own pages. Everything else on the host is the user's Quark, which owns /settings/* and friends.
const (
	platformPath    = theme.PlatformPath
	dashboardPath   = theme.DashboardPath       // the signed-in user's home: their workspaces and updates (dashboard.go)
	updatePath      = dashboardPath + "/update" // review and confirm a workspace update (dashboard.go)
	settingsPath    = theme.SettingsPath        // the signed-in user's workspace setup
	cloudPath       = settingsPath + "/cloud-providers"
	aiPath          = settingsPath + "/ai-providers"
	advancedPath    = settingsPath + "/advanced" // Quark app pairing, extra workspaces; deckhand_admins only (onboard.go)
	adminPath       = platformPath + "/admin"    // admin.go
	groupsPath      = adminPath + "/groups"      // groups.go (resourcesPath: resources.go)
	githubAdminPath = adminPath + "/github"      // github_app.go
	githubPath      = platformPath + "/github/connect"
	// The probe in the chart. Not a page, so it keeps its name when the pages move: old and new releases both answer it.
	healthPath = "/deckhand/healthz"
)

const (
	logoSVG  = theme.Logo
	pageHead = theme.Head
	pageEnd  = theme.End
)

var pageBar = string(navBar("", false, false))

// Only static paths, labels and SVG paths belong in this shared navigation.
func navBar(current string, admin, wide bool) template.HTML {
	var nav strings.Builder
	link := func(path, label, icon string) {
		active := ""
		if current == path {
			active = ` aria-current="page"`
		}
		nav.WriteString(`<a href="` + path + `"` + active + `><svg aria-hidden="true" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round"><path d="` + icon + `"/></svg>` + label + `</a>`)
	}
	nav.WriteString("<h2>Personal</h2>")
	link(dashboardPath, "Dashboard", "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z")
	link(settingsPath, "Settings", "M3 7h5m4 0h9M3 17h9m4 0h5M8 4h4v6H8zM12 14h4v6h-4z")
	nav.WriteString("<h2>Connections</h2>")
	link(aiPath, "AI Providers", "M10 3q0 9 8 9-8 0-8 9 0-9-8-9 8 0 8-9zM19 2v6m-3-3h6")
	link(cloudPath, "Cloud Providers", "M7 19a5 5 0 0 1-1-10 7 7 0 0 1 13 2 4 4 0 0 1-1 8z")
	if admin {
		nav.WriteString("<h2>Administration</h2>")
		link(advancedPath, "Advanced settings", "M3 4h18v16H3zM7 9l3 3-3 3m6 0h4")
		link(adminPath, "Workspaces", "M2 4h20v13H2zM12 17v4m-5 0h10")
		link(resourcesPath, "Resources", "M2 12h5l3-8 4 16 3-8h5")
		link(groupsPath, "Groups", "M4 20v-2a5 5 0 0 1 10 0v2M9 4a3.5 3.5 0 1 0 .01 0M16 5a3 3 0 0 1 0 6m1 3q4 1 4 6")
		link(githubAdminPath, "GitHub App", "M6 9v6m0-9a2 2 0 1 0 .01 0M6 16a2 2 0 1 0 .01 0M18 5a2 2 0 1 0 .01 0M18 9q0 6-10 8")
	}
	cls := "wrap"
	if wide {
		cls = "wrap wide"
	}
	//nolint:gosec // static nav paths, labels, logoSVG and cls constants only
	return template.HTML(`</head><body>
<header class="top"><a class="brand" href="` + dashboardPath + `">` + logoSVG + `deckhand</a>
<input class="menu-toggle" id="menu-toggle" type="checkbox" aria-controls="navigation"><label class="menu-label" for="menu-toggle">☰ Menu</label>
<nav id="navigation" class="topnav" aria-label="deckhand">` + nav.String() + `</nav></header>
<main class="` + cls + `">`)
}

// adminBar is navBar for admin pages: the full admin nav and a wider column.
func adminBar(current string) string { return string(navBar(current, true, true)) }

// shell writes a small standalone page (errors, GitHub connect results); bodyHTML must already be escaped.
func shell(w http.ResponseWriter, code int, title, bodyHTML string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	t := html.EscapeString(title)
	fmt.Fprintf(w, "%s<title>%s · deckhand</title>%s<div style=\"max-width:640px;margin:0 auto\"><h1>%s</h1>%s"+
		"<p class=\"muted\"><a href=\"%s\">Back to settings</a></p></div>%s",
		pageHead, t, pageBar, t, bodyHTML, settingsPath, pageEnd)
}

// qrSVG renders s as an inline SVG QR code, the same payload `quark pair` prints in the terminal.
func qrSVG(s string) template.HTML {
	c, err := qr.Encode(s, qr.M)
	if err != nil {
		return ""
	}
	var b strings.Builder
	q := 4 // quiet zone, in modules
	fmt.Fprintf(&b, `<svg viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="Pairing QR code"><path fill="#000" d="`,
		c.Size+2*q, c.Size+2*q)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+q, y+q)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String()) //nolint:gosec // only digits and fixed SVG path markup; s never reaches output as text
}
