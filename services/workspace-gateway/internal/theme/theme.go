// Package theme shares the gateway page shell with the host-side kind startup screen.
package theme

// PlatformPath is the prefix of every page and form the gateway serves itself. Build paths from it, never spell it out:
// this is the only place in the gateway that names it. To move it again, see AGENTS.md.
const PlatformPath = "/deckhand"
const DashboardPath = PlatformPath + "/dashboard"
const SettingsPath = PlatformPath + "/settings"

const Logo = `<svg viewBox="0 0 32 32" width="32" height="32" fill="none" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#79c0ff"/><stop offset="1" stop-color="#d2a8ff"/></linearGradient></defs><rect width="32" height="32" rx="7" fill="#161b22"/><g transform="translate(16 16)" stroke="url(#lg)" stroke-linecap="round"><circle r="9.75" stroke-width="2"/><circle r="2.75" stroke-width="1.75"/><path stroke-width="1.75" d="M0-2.75V-14M0 2.75V14M-2.75 0H-14M2.75 0H14M-1.95-1.95-9.9-9.9M1.95 1.95 9.9 9.9M1.95-1.95 9.9-9.9M-1.95 1.95-9.9 9.9"/></g></svg>`

const pageCSS = `<style>
:root{color-scheme:dark;--bg:#0d1117;--bg-subtle:#161b22;--bg-inset:#010409;--border:#30363d;--border-muted:#21262d;
--fg:#e6edf3;--fg-muted:#8d96a0;--accent:#4493f8;--success:#3fb950;--attention:#d29922;--danger:#f85149;
--btn:#238636;--btn-hover:#2ea043;
--font:-apple-system,BlinkMacSystemFont,"Segoe UI","Noto Sans",Helvetica,Arial,sans-serif;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 var(--font)}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
summary{cursor:pointer;color:var(--accent)}
code,.mono{font-family:var(--mono);font-size:12px}code{background:rgba(110,118,129,.4);padding:.2em .4em;border-radius:6px}
body{padding-left:236px}
.top{position:fixed;inset:0 auto 0 0;width:236px;overflow:auto;padding:28px 16px;background:var(--bg-inset);border-right:1px solid var(--border-muted);z-index:5}
.brand{display:flex;align-items:center;gap:12px;color:var(--fg);font-weight:650;font-size:19px;letter-spacing:-.5px;padding:0 10px}.brand:hover{text-decoration:none}
.topnav h2{font-size:11px;letter-spacing:1.3px;text-transform:uppercase;color:var(--fg-muted);margin:30px 12px 9px}
.topnav a{color:var(--fg);display:flex;align-items:center;gap:12px;padding:11px 12px;border-radius:8px;margin:3px 0;font-weight:500}
.topnav svg{color:var(--fg-muted);flex:none}
.topnav a:hover,.topnav a[aria-current]{background:var(--bg-subtle);text-decoration:none}
.topnav a[aria-current]{box-shadow:inset 3px 0 var(--accent);font-weight:600}
.topnav a[aria-current] svg{color:var(--accent)}
.wrap{max-width:1090px;margin:0 auto;padding:40px clamp(20px,4vw,60px)}.wrap.wide{max-width:1480px}
.shortcuts{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:0 0 24px}
.shortcuts a{border-radius:7px;padding:6px 10px;background:var(--bg-subtle);color:var(--fg)}
.shortcuts a:hover{color:var(--accent)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(195px,100%),1fr));gap:14px;margin-bottom:26px}
.tiles .box{margin:0;display:flex;flex-direction:column;gap:8px;align-items:flex-start;padding:20px;overflow-wrap:anywhere}
.tiles a.box:hover{border-color:var(--accent);text-decoration:none}
.tiles strong{color:var(--fg);font-size:18px;letter-spacing:-.3px}
.wrap .box,.wrap .card{border-radius:12px}.wrap .card{padding:20px}.wrap .btn{border-radius:8px}
.wrap .tiles a.box span:last-child{margin-top:auto}.wrap .box:has(table.ws){overflow-x:auto}
.wrap h1{font-weight:600;font-size:28px;letter-spacing:-.7px;border:0;margin:0 0 20px}
.wrap section>h2{font-weight:550;border:0}
:focus-visible{outline:2px solid var(--accent);outline-offset:3px}
.user{display:flex;align-items:center;gap:12px;margin-bottom:24px}
.avatar{flex:none;width:48px;height:48px;border-radius:50%;display:grid;place-items:center;font-weight:600;font-size:20px;
color:#0d1117;background:linear-gradient(135deg,#79c0ff,#d2a8ff)}
.user b{display:block;font-size:16px;overflow-wrap:anywhere}.user span{color:var(--fg-muted);font-size:12px}
h1{font-size:24px;font-weight:400;margin:0 0 16px;padding-bottom:8px;border-bottom:1px solid var(--border-muted)}
section{margin-bottom:32px;scroll-margin-top:16px}
section>h2{font-size:20px;font-weight:400;margin:0 0 8px;padding-bottom:8px;border-bottom:1px solid var(--border-muted)}
.desc{color:var(--fg-muted);margin:0 0 16px}
.box{border:1px solid var(--border);border-radius:6px;background:var(--bg-subtle);padding:16px;margin-bottom:16px}
.box>:first-child{margin-top:0}.box>:last-child{margin-bottom:0}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.btn{display:inline-flex;align-items:center;gap:6px;padding:5px 16px;border-radius:6px;font:500 14px/20px var(--font);cursor:pointer;
color:var(--fg);background:#21262d;border:1px solid rgba(240,246,252,.1)}
.btn:hover{background:#30363d;border-color:#8b949e;text-decoration:none}
.btn.primary{background:var(--btn);color:#fff;border-color:rgba(240,246,252,.1)}.btn.primary:hover{background:var(--btn-hover)}
.btn.danger{color:var(--danger)}.btn.danger:hover{background:#da3633;color:#fff;border-color:#f85149}
form{margin:0}form.inline{display:inline}
label{display:block;font-weight:600;margin:0 0 6px}.field{margin-bottom:16px}
input,select,textarea{font:14px/20px var(--font);color:var(--fg);background:var(--bg);border:1px solid var(--border);border-radius:6px;
padding:5px 12px;width:100%;max-width:440px}
textarea{max-width:100%;min-height:96px;resize:vertical}
input[type=checkbox]{width:auto;max-width:none;margin:0;accent-color:var(--accent)}
.check{display:flex;align-items:center;gap:8px;font-weight:500;cursor:pointer;margin-bottom:12px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:-1px;border-color:var(--accent)}
select{width:auto}
.flash{padding:16px;border:1px solid;border-radius:6px;margin-bottom:24px}
.flash.err{color:#ffdcd7;background:rgba(248,81,73,.1);border-color:rgba(248,81,73,.4)}
.flash.ok{color:#aff5b4;background:rgba(46,160,67,.15);border-color:rgba(46,160,67,.4)}
.pill{display:inline-flex;align-items:center;gap:6px;padding:0 10px;border:1px solid;border-radius:999px;font-size:12px;font-weight:500;line-height:22px}
.pill::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor}
.pill.ready{color:var(--success)}.pill.creating{color:var(--attention)}.pill.failed{color:var(--danger)}
.pill.creating::before{animation:pulse 1.2s ease-in-out infinite}@keyframes pulse{50%{opacity:.25}}
.muted{color:var(--fg-muted)}.small{font-size:12px}
.step{display:inline-grid;place-items:center;width:24px;height:24px;margin-right:8px;border:1px solid var(--border);border-radius:50%;
font-size:13px;font-weight:600;color:var(--fg-muted);vertical-align:2px}.shortcuts .step{width:20px;height:20px;font-size:11px;vertical-align:1px}
.done{color:var(--success);font-weight:600;margin-left:6px}
.tag{margin-left:8px;padding:0 8px;border:1px solid var(--border);border-radius:999px;font-size:12px;color:var(--fg-muted);vertical-align:3px}
.pair{display:flex;flex-wrap:wrap;gap:24px;align-items:flex-start}
.qr{flex:none;background:#fff;padding:12px;border-radius:6px;line-height:0}.qr svg{width:200px;height:200px}
.pair .steps{flex:1;min-width:240px}.pair ol{margin:0 0 16px;padding-left:20px}.pair li{margin-bottom:6px}
.danger-zone{border-color:rgba(248,81,73,.4)}
ul.plain{margin:0 0 16px;padding-left:20px}ul.plain li{margin-bottom:8px}
footer{border-top:1px solid var(--border-muted);color:var(--fg-muted);font-size:12px;padding:24px 32px;text-align:center}
.wrap .admin{grid-template-columns:minmax(0,1fr)}
.admin>*,.admin .card,.admin .cols>*{min-width:0}
.admin .desc,.admin .card{overflow-wrap:anywhere}
.admin .scroll{overflow-wrap:normal}
.admin .chart{overflow-x:auto}
@media(max-width:760px){
.wrap .admin .kv,.wrap .admin dl{grid-template-columns:minmax(0,1fr)}
.wrap .admin .kv dt,.wrap .admin dl dt{margin-top:8px}
.wrap .admin .box{overflow-wrap:anywhere}
.wrap .admin button{white-space:normal}
}
 .menu-toggle,.menu-label{display:none}
@media(max-width:900px){
body{padding:0}.top{position:static;width:100%;padding:14px 16px 6px;border-bottom:1px solid var(--border)}
.brand{padding:0}.top{display:grid;grid-template-columns:1fr auto;align-items:center;padding-bottom:14px}
.top .menu-toggle{display:block;position:absolute;right:16px;width:84px;height:40px;opacity:0;cursor:pointer}
.menu-label{display:block;border:1px solid var(--border);border-radius:8px;padding:8px 14px;margin:0;cursor:pointer}
.menu-toggle:focus-visible+.menu-label{outline:2px solid var(--accent)}
.topnav{grid-column:1/-1}.topnav h2{margin-top:16px}
.menu-toggle:not(:checked)~.topnav{display:none}
.topnav a{padding:9px}
.wrap{padding:22px 16px}.wrap h1{font-size:24px}.box:has(table.ws){overflow-x:auto}}
</style>`

// A page is Head, its <title> (and any other head elements), Bar, the content, End.
const Head = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">` + pageCSS

const Bar = `</head><body>
<header class="top"><a class="brand" href="` + DashboardPath + `">` + Logo + `deckhand</a>
<nav class="topnav" aria-label="deckhand"><a href="` + DashboardPath + `">Dashboard</a><a href="` + SettingsPath + `">Settings</a></nav></header>
<main class="wrap">`

const End = `</main><footer><a href="` + DashboardPath + `">deckhand</a></footer></body></html>
`
