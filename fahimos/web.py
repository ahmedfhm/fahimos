from http.server import BaseHTTPRequestHandler,HTTPServer
import html
import secrets
import time
from urllib.parse import parse_qs
from .catalog import CONTROLS,REFS,GUIDE,title
from .reports import formats,bundle

CSS="""*{box-sizing:border-box}body{margin:0 auto;max-width:76rem;padding:3vw;background:#101b1a;color:#ecf2e9;font:16px/1.6 system-ui}header{font:600 1rem monospace;color:#43d5a5;letter-spacing:.14em}nav{display:flex;flex-wrap:wrap;gap:1.4em;padding:1em 0;border-bottom:1px solid #728982}a{color:#69dacf}h1{font-size:clamp(2rem,4vw,3rem);margin:.55em 0}article{padding:1em 0;border-bottom:1px solid #64756f}small{font:14px monospace}body.paper{background:#fff;color:#212625;max-width:76ch}body.paper a{color:#155a89}button,input{font:inherit;padding:.45em}"""
def serve(ws,lang,open_browser=False):
    code=secrets.token_urlsafe(16)
    session=secrets.token_urlsafe(32)
    expires=time.monotonic()+120
    deadline=time.monotonic()+3600
    csrf=secrets.token_urlsafe(32)
    used=False
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def page(self,body,status=200,ctype="text/html; charset=utf-8",cookie=False):
            self.send_response(status)
            self.send_header("Content-Type",ctype)
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("Cache-Control","no-store")
            self.send_header("Referrer-Policy","no-referrer")
            if cookie: self.send_header("Set-Cookie",f"sid={session}; HttpOnly; SameSite=Strict; Path=/")
            self.end_headers()
            self.wfile.write(body if isinstance(body,bytes) else body.encode())
        def host_ok(self):
            return self.headers.get("Host")==host
        def do_POST(self):
            nonlocal used
            if self.path=="/task":
                if not (self.host_ok() and used and time.monotonic()<deadline and self.headers.get("Cookie")=="sid="+session and self.headers.get("Origin")=="http://"+host):
                    return self.page("Forbidden",403)
                try:
                    size=int(self.headers.get("Content-Length","0"))
                    if not 0<size<=8192:raise ValueError("Invalid length")
                    form=parse_qs(self.rfile.read(size).decode())
                    def field(k):return form[k][0]
                    if not secrets.compare_digest(field("csrf"),csrf):return self.page("Forbidden",403)
                    ws.update(field("audit"),field("control"),int(field("version")),"operator",field("reason"),{"state":field("state")})
                except (KeyError,ValueError) as err:return self.page(html.escape(str(err)),409)
                self.send_response(303)
                self.send_header("Location","/audit")
                self.end_headers()
                return
            if not self.host_ok() or self.path!="/pair" or self.headers.get("Origin")!="http://"+host or used or time.monotonic()>expires:
                return self.page("Forbidden",403)
            try: length=int(self.headers.get("Content-Length","0"))
            except ValueError: length=0
            if not 0<length<250:return self.page("Invalid request",400)
            entered=parse_qs(self.rfile.read(length).decode("ascii","ignore")).get("code",[""])[0]
            if not secrets.compare_digest(entered,code):return self.page("Forbidden",403)
            used=True
            self.page('<a href="/audit">Open FAHIMOS</a>',cookie=True)
        def do_GET(self):
            if not self.host_ok():return self.page("Forbidden",403)
            if not used or self.headers.get("Cookie")!="sid="+session or time.monotonic()>deadline:
                return self.page('<title>FAHIMOS</title><style>'+CSS+'</style><header>FAHIMOS</header><h1>Local workspace</h1><form action="/pair" method="post"><label>Terminal code <input name="code" autocomplete="off"></label> <button>Open</button></form>')
            try:s=ws.snapshot()
            except ValueError:return self.page("Start an audit via the terminal.")
            if self.path.startswith("/report.") and self.path[1:] in {"report.md","report.pdf","report.zip"}:
                files=formats(s,lang)
                return self.page(bundle(files) if self.path.endswith("zip") else files[self.path[1:]],ctype={"pdf":"application/pdf","md":"text/markdown","zip":"application/zip"}[self.path.split(".")[-1]])
            if self.path not in {"/","/audit","/docs","/history"}:return self.page("Not found",404)
            esc=html.escape
            doc=self.path=="/docs"
            page=f'<!doctype html><html lang="{lang}"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>FAHIMOS</title><style>{CSS}</style><body class="{"paper" if doc else ""}"><header>FAHIMOS</header><nav><a href="/audit">Audit</a><a href="/docs">Manual</a><a href="/history">History</a><a href="/report.pdf">PDF</a><a href="/report.md">Markdown</a><a href="/report.zip">ZIP</a></nav>'
            if doc:
                page+='<h1>Compliance Manual</h1><p>'+esc(GUIDE[lang])+'</p>'+''.join(f'<article>{esc(k)} · {esc(kind)}<br><a href="{esc(url)}">{esc(name)}</a></article>' for k,(kind,name,url) in REFS.items())
            elif self.path=="/history":
                page+='<h1>History</h1>'+''.join(f'<article>{esc(e["at"])} · {esc(e["actor"])} · {esc(e["reason"])}</article>' for e in reversed(s["events"]))
            else:
                page+='<h1>'+esc(s["audit"]["scope"])+'</h1>'+''.join(f'<article><small>{t["control"]} · {esc(t["result"])} · {esc(t["state"])}</small><br>{esc(title(CONTROLS[t["control"]],lang))}</article>' for t in sorted(s["tasks"],key=lambda t:t["result"]!="fail"))
                page+='<h2>Update task</h2>'
                for t in s["tasks"]:
                    page+=f'<details><summary>{esc(t["control"])} · {esc(t["state"])}</summary><form method="post" action="/task">'
                    for k,v in {"csrf":csrf,"audit":s["audit"]["id"],"control":t["control"],"version":t["version"]}.items():
                        page+=f'<input type="hidden" name="{k}" value="{esc(str(v))}">'
                    page+='<label>Status <select name="state">'+''.join(f'<option>{k}</option>' for k in ("in_progress","blocked","in_review","done","open"))+'</select></label> <label>Reason <input required maxlength="160" name="reason"></label> <button>Save</button></form></details>'
            self.page(page)
    with HTTPServer(("127.0.0.1",0),Handler) as server:
        host="127.0.0.1:"+str(server.server_port)
        print(f"http://{host}/   Pairing code (120s): {code}   ·   Ctrl+C",flush=True)
        if open_browser:
            import webbrowser
            webbrowser.open("http://"+host+"/")
        server.serve_forever()
