#!/usr/bin/env python3
"""One-time login setup, run on your own computer:  python3 -I tools/setup-logins.py

Opens a local page. Passwords are generated once into ~/duo-budget-logins.txt (outside the repo).
One access key, for all three data repos, is encrypted in the browser with each person's
password; only the encrypted result is written to vault.json.
"""
import http.server, json, os, pathlib, secrets

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOGINS = pathlib.Path.home() / 'duo-budget-logins.txt'
PORT = 8778
USERS = [('prinstone', 'Prinstone', 'p1'), ('aishwarya', 'Aishwarya', 'p2')]


def passwords():
    if not LOGINS.exists():
        abc = 'abcdefghjkmnpqrstuvwxyz23456789'
        text = ''.join(f"{u} {'-'.join(''.join(secrets.choice(abc) for _ in range(4)) for _ in range(4))}\n" for u, _, _ in USERS)
        with os.fdopen(os.open(LOGINS, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
            f.write(text)
    return dict(line.split() for line in LOGINS.read_text().splitlines() if line.strip())


PAGE = """<!DOCTYPE html><meta charset="utf-8"><title>Set up logins</title>
<style>body{font:16px/1.5 system-ui;max-width:640px;margin:40px auto;padding:0 16px}fieldset{margin:20px 0;border-radius:16px;padding:16px}
input{width:100%;height:44px;font:inherit;box-sizing:border-box}code{background:#eee;padding:2px 8px;border-radius:6px;font-size:18px}button{height:48px;padding:0 24px;font:inherit}
@media(prefers-color-scheme:dark){body{background:#111;color:#eee}code{background:#333}}</style>
<h1>Set up logins</h1><p>Paste one GitHub access key. It works for both logins. It stays on this computer apart from a check with GitHub.</p>
<form id="f"></form><p id="msg" role="status"></p>
<script>
const USERS=__USERS__,$=i=>document.getElementById(i),b64=x=>btoa(String.fromCharCode(...new Uint8Array(x)));
$('f').innerHTML=USERS.map(u=>`<p><b>${u.user}</b> password: <code>${u.password}</code></p>`).join('')
  +'<fieldset><label>Access key: must open duo-budget-p1, duo-budget-p2 and duo-budget-shared<input type="password" id="key" autocomplete="off"></label></fieldset><button>Save logins</button>';
async function call(key,path,body){return (await fetch('https://api.github.com/repos/prinstoneantony/duo-budget-'+path,{method:body?'PUT':'GET',cache:'no-store',headers:{Authorization:'Bearer '+key},body})).status}
async function check(key){
  for(const [repo,file] of [['p1','data.json'],['p2','data.json'],['shared','p1.json'],['shared','p2.json']]){
    const path=repo+'/contents/'+file;
    if(await call(key,path)!==200)return `it can't open duo-budget-${repo}; tick it`;
    // A wrong version id answers 409 if writing is allowed, so nothing is changed.
    if(await call(key,path,JSON.stringify({message:'check',content:'e30=',sha:'0'.repeat(40)}))!==409)return 'Contents must be Read and write';
  }
}
$('f').onsubmit=async e=>{
  e.preventDefault();$('msg').textContent='Checking...';
  const key=$('key').value.trim();if(!key){$('msg').textContent='Paste the key.';return}
  const problem=await check(key);if(problem){$('msg').textContent=`That key: ${problem}. Nothing was saved.`;return}
  const vault={iterations:600000,users:{}};
  for(const u of USERS){
    const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),enc=new TextEncoder();
    const k=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:vault.iterations},await crypto.subtle.importKey('raw',enc.encode(u.password),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt']);
    vault.users[u.user]={name:u.name,slot:u.slot,salt:b64(salt),iv:b64(iv),data:b64(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,enc.encode(key)))};
  }
  const r=await fetch('/save',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(vault)});
  if(r.ok){$('f').reset();$('msg').textContent='Saved both logins. Tell Claude "done" so they can be published.'}
  else $('msg').textContent='Could not save.';
};
</script>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, status, body=b'', kind='text/html; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def local(self):  # refuse other host names, so a web page cannot reach this server by DNS tricks
        return self.headers.get('Host') == f'127.0.0.1:{PORT}'

    def do_GET(self):
        if not self.local() or self.path != '/':
            return self.reply(404)
        pw = passwords()
        users = [{'user': u, 'name': n, 'slot': s, 'password': pw[u]} for u, n, s in USERS]
        self.reply(200, PAGE.replace('__USERS__', json.dumps(users)).encode())

    def do_POST(self):
        if not self.local() or self.path != '/save' or self.headers.get('Content-Type') != 'application/json':
            return self.reply(404)
        new = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        target = ROOT / 'vault.json'
        target.write_text(json.dumps(new, indent=1))
        self.reply(200)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    passwords()
    http.server.ThreadingHTTPServer(('127.0.0.1', PORT), Handler).serve_forever()
