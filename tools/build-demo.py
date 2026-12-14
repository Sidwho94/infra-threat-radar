import re, sys
src, rt, out = (sys.argv[1:4] + [None]*3)[:3]
src = src or "artifact/index.html"; rt = rt or "src/demo-runtime.js"; out = out or "index.html"
with open(src, encoding="utf-8") as f: s = f.read()
with open(rt, encoding="utf-8") as f: r = f.read()
assert not re.search(r"</script[\s/>]", r, re.I), "demo-runtime.js must not contain a closing </script> tag"
css = """
.demo-pill{position:fixed;left:12px;bottom:12px;z-index:9999;display:flex;align-items:center;gap:8px;padding:6px 8px 6px 10px;border-radius:999px;
  background:#1f1300;color:#ffd58a;border:1px solid #6b4a00;font:500 12px/1.2 system-ui,sans-serif;box-shadow:0 4px 14px rgba(0,0,0,.35);max-width:calc(100vw - 24px)}
.demo-pill b{background:#ffb020;color:#1f1300;border-radius:999px;padding:2px 7px;font-weight:700;letter-spacing:.02em}
.demo-pill button{font:inherit;color:#1f1300;background:#ffd58a;border:0;border-radius:999px;padding:3px 9px;cursor:pointer}
.demo-pill button:focus-visible{outline:2px solid #fff;outline-offset:2px}
@media print{.demo-pill{display:none}}
"""
def rep(a, b):
    global s
    assert s.count(a) == 1, a; s = s.replace(a, b)
rep("\n</style>\n", "\n" + css + "</style>\n")
rep("\n<script>\n", "\n<script>\n" + r + "\n</script>\n<script>\n")
rep("const c = window.claude;", "const c = window.DEMO_CLAUDE || window.claude;")
rep("<title>Infra Threat Radar</title>", "<title>Infra Threat Radar · Demo</title>") if "<title>Infra Threat Radar</title>" in s else None
meta = '<meta name="claude:search" content="Demo of an infrastructure security radar for a fictional company. A radar scope and lists show security advisories, breaches and vendor status matched against an IT inventory of firewalls, Wi-Fi, endpoint agents and SaaS apps, each with a verdict such as Affects us or Check now. All data is fictional and changes stay in the browser.">'
rep("<title>Infra Threat Radar · Demo</title>", "<title>Infra Threat Radar · Demo</title>\n" + meta)
s = s.replace('document.title = "Infra Threat Radar" + (owner ? " · " + owner : "");', 'document.title = "Infra Threat Radar · Demo" + (owner ? " · " + owner : "");')
with open(out, "w", encoding="utf-8", newline="\n") as f: f.write(s)
