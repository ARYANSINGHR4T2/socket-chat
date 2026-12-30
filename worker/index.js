// Only pairing and connection choices pass through this worker. There is no chat endpoint.
const baseHeaders = {
  'Cache-Control':'private, no-store, max-age=0',
  'Referrer-Policy':'no-referrer',
  'X-Content-Type-Options':'nosniff',
  'X-Robots-Tag':'noindex, nofollow',
  'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' wss://itty.ws; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}
const reply=(data,status=200)=>Response.json(data,{status,headers:baseHeaders})
const fail=(status=400)=>reply({error:status===410?'unavailable':'request'},status)
const enc=new TextEncoder()
async function fingerprint(value){
  const bytes=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(value)))
  return Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('')
}
const fields={
  create:['room','owner','offer'],
  claim:['room','guest'],
  answer:['room','guest','answer'],
  poll:['room','owner'],
  route:['room','token','choice'],
  close:['room','token']
}
const limits=new Map()
function tooFrequent(request,action,now){
  if(action!=='create')return false
  const ip=request.headers.get('cf-connecting-ip')
  if(!ip)return false
  if(limits.size>=2048)limits.clear()
  let entry=limits.get(ip)
  if(!entry||entry.until<=now){
    entry={hits:0,until:now+60000}
    limits.set(ip,entry)
  }
  return ++entry.hits>12
}
async function body(request){
  if(!request.body||Number(request.headers.get('content-length'))>24576)return null
  const reader=request.body.getReader(), decoder=new TextDecoder()
  let total=0,str=''
  while(true){
    const {done,value}=await reader.read()
    if(done)break
    total+=value.byteLength
    if(total>24576){await reader.cancel();return null}
    str+=decoder.decode(value,{stream:true})
  }
  try{return JSON.parse(str+decoder.decode())}catch{return null}
}
async function negotiate(request,action,db){
  if(request.method!=='POST'||!Object.hasOwn(fields,action))return fail(404)
  if(request.headers.get('sec-fetch-site')==='cross-site'||request.headers.get('content-type')?.split(';')[0]!=='application/json')return fail(403)
  const now=Date.now()
  if(tooFrequent(request,action,now))return fail(429)
  const data=await body(request)
  if(!data||Object.keys(data).length!==fields[action].length)return fail()
  for(const field of fields[action]){
    const val=data[field]
    const valid=field==='choice'?/^(wait|relay|direct)$/:field==='answer'||field==='offer'?/^[a-zA-Z0-9_-]{128,22000}$/:/^[A-Za-z0-9_-]{32}$/
    if(typeof val!=='string'||!valid.test(val))return fail()
  }
  const room=await fingerprint(data.room)
  const key=await fingerprint(data.owner||data.guest||data.token)
  const query=(sql,...args)=>db.prepare(sql).bind(...args)
  if(action==='create'){
    const expires=now+600000
    const result=await db.batch([
      query('DELETE FROM pairing WHERE expires<=?',now),
      query('INSERT OR IGNORE INTO pairing (room,owner_digest,offer,expires) SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM pairing)<300',room,key,data.offer,expires)
    ])
    return result[1].meta.changes===1?reply({ttl:600}):fail(429)
  }
  if(action==='claim'){
    // Claim the only guest slot atomically. Link previews never make this request.
    const row=await query('UPDATE pairing SET guest_digest=?,expires=? WHERE room=? AND guest_digest IS NULL AND expires>? RETURNING offer',key,now+180000,room,now).first()
    return row?reply({offer:row.offer}):fail(410)
  }
  if(action==='answer'){
    const result=await query('UPDATE pairing SET answer=?,offer=NULL WHERE room=? AND guest_digest=? AND answer IS NULL AND expires>?',data.answer,room,key,now).run()
    return result.meta.changes===1?reply({ready:true}):fail(410)
  }
  if(action==='poll'){
    const row=await query('SELECT answer,guest_digest IS NOT NULL AS claimed FROM pairing WHERE room=? AND owner_digest=? AND expires>?',room,key,now).first()
    return row?reply({answer:row.answer,claimed:!!row.claimed}):fail(410)
  }
  if(action==='route'){
    // Decide a single transport even if ICE finishes while the second person
    // accepts the relay. Bits 1 and 2 record independent approvals, 4 locks direct.
    const auth=' WHERE room=? AND (owner_digest=? OR guest_digest=?) AND expires>? AND answer IS NOT NULL'
    const args=[room,key,key,now]
    let row
    if(data.choice==='wait'){
      row=await query('SELECT route FROM pairing'+auth,...args).first()
    }else{
      const vote=data.choice==='direct'?'4':'route | CASE WHEN owner_digest=? THEN 1 ELSE 2 END'
      if(data.choice==='relay')args.unshift(key)
      row=await query('UPDATE pairing SET route=CASE WHEN route IN (3,4) THEN route ELSE ('+vote+') END'+auth+' RETURNING route',...args).first()
    }
    return row?reply({route:row.route}):fail(410)
  }
  await query('DELETE FROM pairing WHERE room=? AND (owner_digest=? OR guest_digest=?)',room,key,key).run()
  return reply({closed:true})
}
export default {
  async fetch(request,env){
    const path=new URL(request.url).pathname
    if(path.startsWith('/pair/')){
      try{return await negotiate(request,path.slice(6),env.DB)}catch{return fail(503)}
    }
    if(!['GET','HEAD'].includes(request.method))return fail(405)
    const send=(type,data)=>new Response(request.method==='HEAD'?null:data,{headers:{...baseHeaders,'Content-Type':type+'; charset=utf-8'}})
    if(path==='/')return send('text/html',page)
    if(path==='/room.js')return send('text/javascript',client)
    if(path==='/style.css')return send('text/css',style)
    if(path==='/mark.svg')return send('image/svg+xml',mark)
    return fail(404)
  }
}
const mark=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40" fill="none"><rect width="40" height="40" rx="12" fill="#f0f3f3"/><g stroke="#090a0c" stroke-width="3.5" stroke-linecap="round"><path d="M9 23v-6m7 13V10m8 17V7m7 15v-7"/></g></svg>`

const page=`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content">
<meta name="theme-color" content="#0a0b0d">
<title>Socket Chat · Two-person rooms</title>
<meta name="description" content="Start a two-person chat with a single-use invite. Chat directly or use an optional encrypted relay.">
<link rel="icon" href="/mark.svg">
<link rel="stylesheet" href="/style.css">
<script src="/room.js" defer></script>
</head>
<body>
<svg aria-hidden="true" width="0" height="0" class="symbols" xmlns="http://www.w3.org/2000/svg">
 <symbol id="info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 7.5v.1"/></symbol>
 <symbol id="add" viewBox="0 0 24 24"><path d="M5 12h14M12 5v14"/></symbol>
 <symbol id="copy" viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="3"/><path d="M4 15c-1 0-1.4-1-1.4-2V5c0-1.4 1-2.4 2.4-2.4h8c1 0 2 .4 2 1.4"/></symbol>
 <symbol id="close" viewBox="0 0 24 24"><path d="m6 6 12 12M6 18 18 6"/></symbol>
 <symbol id="link" viewBox="0 0 24 24"><path d="M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2m-3-4a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2"/></symbol>
 <symbol id="chat" viewBox="0 0 24 24"><path d="M20 14a4 4 0 0 1-4 4H9l-5 3V8a4 4 0 0 1 4-4h8a4 4 0 0 1 4 4z"/><path d="M8 9h8m-8 4h5"/></symbol>
 <symbol id="share" viewBox="0 0 24 24"><circle cx="6" cy="12" r="3"/><circle cx="18" cy="5" r="3"/><circle cx="18" cy="19" r="3"/><path d="m9 10.5 6-4m-6 7 6 4"/></symbol>
 <symbol id="lock" viewBox="0 0 24 24"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/></symbol>
 <symbol id="check" viewBox="0 0 24 24"><path d="m4 12 5 5L20 6"/></symbol>
</svg>
<header><div class="frame nav">
  <div class="brand"><img src="/mark.svg" width="34" height="34" alt="">Socket Chat</div>
  <div class="actions"><button id="help"><svg><use href="#info"/></svg><span>How it works</span></button><button id="end" class="outline" hidden>End chat</button></div>
</div></header>
<main class="frame" id="entry">
 <section id="welcome">
  <div class="eyebrow" id="status">Two-person chat</div>
  <h1 id="headline" tabindex="-1">One link.<br><span>Two people.</span></h1>
  <p id="description">Share a single-use link to chat across devices. When either person leaves, the chat clears for both.</p>
  <div id="waiting" hidden>
    <label for="invite">Room invite</label>
    <div class="invite"><svg><use href="#link"/></svg><input spellcheck="false" id="invite" autocomplete="off" readonly aria-label="Room invite"></div>
    <div class="actions"><button class="primary" id="copyLink"><svg><use href="#copy"/></svg><span>Copy link</span></button><button class="outline" id="shareLink" hidden><svg><use href="#share"/></svg>Share</button></div>
    <div class="expiry">Invite expires in <time id="expires">10:00</time></div>
  </div>
  <div class="actions"><button class="primary" id="start"><svg><use href="#add"/></svg><span>Create room</span></button><button id="relay" class="primary" hidden>Use relay</button><button id="cancel" hidden>Cancel room</button></div>
  <div class="hint" id="warning">Invite someone you trust. A direct connection can reveal your IP address to the other person.</div>
  <button id="mobile" hidden>Having trouble on mobile data?</button>
  <p id="notice" role="status"></p>
  <noscript>Turn on JavaScript to start a browser chat.</noscript>
 </section>
 <div id="art" aria-hidden="true"><canvas id="waves"></canvas></div>
</main>
<footer class="frame" id="foot"><span><svg><use href="#lock"/></svg>Encrypted in transit</span><span>No message history</span></footer>
<main class="room" id="room" hidden>
 <section class="roomTop">
   <div class="peerIcon" aria-hidden="true"><svg><use href="#chat"/></svg></div>
   <div><h2 id="peerName">Guest</h2><div class="sub" id="presence">Connected</div></div>
   <time id="elapsed">00:00</time>
 </section>
 <div class="scroll" id="scroll">
   <section id="openNote"><svg><use href="#lock"/></svg><h2>You're connected.</h2><p>Just the two of you. Leaving or reloading clears the conversation for both.</p></section>
   <div role="log" aria-label="Conversation" aria-live="polite" id="messages"></div>
 </div>
 <section class="bottom">
   <div id="typing" role="status"></div>
   <form id="composer" autocomplete="off">
     <textarea rows="1" aria-label="Message" maxlength="2000" id="message" placeholder="Write a message" enterkeyhint="send" autocomplete="off" spellcheck="false"></textarea>
     <button type="submit" id="send" disabled>Send</button>
   </form>
   <p id="fine" role="status">Closing this tab ends the chat for both people.</p>
 </section>
</main>
<dialog id="about" aria-labelledby="explained">
  <div class="dialogHead"><h2 id="explained">How it works</h2><button aria-label="Close" id="dismiss"><svg><use href="#close"/></svg></button></div>
  <h3>One guest per room</h3><p>Send the link privately. The first person to press Join room gets the other seat. Invites expire in ten minutes. The link cannot verify someone’s identity.</p>
  <h3>Connecting two devices</h3><p>By default, the browsers try a direct WebRTC connection. Two tabs in the same browser can use a local channel. This site holds temporary, encrypted setup details and connection preferences. It keeps no chat history.</p>
  <h3>Optional relay</h3><p>If a direct connection fails, both people can choose Use relay. Each browser encrypts messages before sending them through itty.ws. The service sees your IP address, timing and encrypted traffic. It says it does not store messages. Delivery is best effort.</p>
  <h3>When you leave</h3><p>End chat or close the tab to clear both chat views. If a device loses its connection, the other browser clears when it detects the disconnect. A suspended browser may take longer.</p>
  <h3>Before you connect</h3><p>Direct setup uses Cloudflare STUN and can reveal your IP address to the other person. Anyone you chat with can copy or screenshot messages. Only share invites with people you trust.</p>
</dialog>
<dialog id="confirm" aria-labelledby="confirmTitle"><h2 id="confirmTitle">End this chat?</h2><p>Both chat windows will clear. This invite won’t work again.</p><div class="actions"><button class="outline" id="stay">Keep chatting</button><button class="primary" id="leave">End for both</button></div></dialog>
</body></html>`
const style=`
:root{font:16px/1.5 Inter,"Helvetica Neue",Arial,sans-serif;color-scheme:dark;--bg:#0a0b0d;--ink:#f2f3f4;--dim:#aaadb5;--rule:#292c32;--hint:#959ba5;--mint:#a9e4cf;--mono:ui-monospace,"SFMono-Regular",Consolas,monospace}
*{box-sizing:border-box}
[hidden]{display:none!important}
body,h1,h2,h3,p{margin:0}
body{background:var(--bg);color:var(--ink);min-height:100svh;display:flex;flex-direction:column;-webkit-font-smoothing:antialiased}
button,input,textarea{font:inherit;color:inherit;background:none;border:0;padding:0;min-width:0}
button{font-weight:500;display:inline-flex;align-items:center;justify-content:center;gap:.6rem;cursor:pointer;min-height:44px;transition:background .2s,color .2s,border-color .2s}
button:disabled{opacity:.5;cursor:default}
button:focus-visible, input:focus-visible{outline:2px solid var(--mint);outline-offset:4px}
svg{width:20px;height:20px;stroke:currentColor;stroke-linecap:round;stroke-linejoin:round;fill:none;stroke-width:1.7;flex:none}
.symbols{position:absolute;width:0;height:0}
.frame{width:min(88%,1380px);margin:0 auto}
.nav,.actions,.brand,footer,.roomTop,.dialogHead,.invite,.peerIcon,footer span{display:flex;align-items:center}
.nav,footer,.dialogHead{justify-content:space-between}
.nav{height:clamp(78px,10vh,100px);border-bottom:1px solid var(--rule)}
.brand{gap:12px;font-size:1.32rem;letter-spacing:-.045em;font-weight:600}
.actions{gap:16px;flex-wrap:wrap}
#help,#cancel{color:#c5c9cf;font-size:.95rem}
#help:hover,#cancel:hover{color:white}
#entry{position:relative;display:grid;align-items:center;grid-template-columns:44% 56%;flex:1;padding:clamp(42px,7vh,110px) 0}
#welcome{position:relative;z-index:1;max-width:540px}
#art{position:relative;pointer-events:none;aspect-ratio:1.04;width:109%;max-width:calc(100svh - 302px);justify-self:center}
canvas{display:block;height:100%;width:100%}
.eyebrow,.expiry,#elapsed,.sub{font:500 .82rem/1.5 var(--mono);letter-spacing:.065em}
.eyebrow{text-transform:uppercase;letter-spacing:.14em;display:flex;align-items:center;gap:14px;margin-bottom:1.7rem;color:#ced2d6}
.eyebrow:before{content:"";width:35px;height:1px;background:#939ba5}
h1{font-weight:500;font-size:clamp(3.45rem,7vw,7.6rem);line-height:1.01;letter-spacing:-.078em;outline:0}
h1 span{color:#969da7}
#description{font-size:clamp(1.06rem,1.35vw,1.26rem);color:#b9bec7;line-height:1.55;letter-spacing:-.016em;max-width:25em;margin:1.65rem 0 2.15rem}
.primary,#send{background:#eff1f4;color:#0b0d11;font-weight:600;padding:.92rem 1.55rem;border-radius:12px;gap:12px}
.primary:hover:not(:disabled),#send:hover:not(:disabled){background:#d9e2e7}
#start{min-width:200px;min-height:58px;font-size:1.07rem}
.outline{border:1px solid #43464b;border-radius:11px;padding:.8rem 1.15rem;color:#e1e3e6}
.outline:hover{border-color:#989ea7;background:#1e2024}
.hint,#notice,.expiry{font-size:.89rem;color:var(--hint);max-width:29em;line-height:1.5;margin-top:1.4rem}
#notice{color:var(--mint);margin-top:.8rem}
#notice:empty{display:none}
#mobile{color:var(--mint);margin-top:.45rem;min-height:44px;font-size:.92rem;text-decoration:underline;text-underline-offset:4px}
#relay{min-width:144px}
body[data-mode=connect] #description{max-width:28em;font-size:clamp(1rem,1.5vw,1.19rem)}
body[data-mode=connect] #headline{font-size:clamp(2.75rem,5vw,5.8rem)}
footer{color:var(--hint);border-top:1px solid var(--rule);padding:1.6rem 0;font-size:.91rem;gap:.6rem}
footer span{gap:.62rem}footer svg{width:17px;height:17px}
#waiting{max-width:450px}
#waiting label{font-size:.89rem;color:#c4c9d0}
.invite{gap:11px;padding:.9rem 1rem;background:#15171a;border:1px solid #393c42;border-radius:12px;margin:.45rem 0 1rem}
.invite svg{color:#9fa5ae}
.invite input{width:100%;text-overflow:ellipsis}
.expiry{margin:1rem 0 .2rem;letter-spacing:0}
#expires{color:var(--ink)}
body[data-mode="wait"] h1,body[data-mode="connect"] h1,body[data-mode="done"] h1{font-size:clamp(3rem,5.6vw,6rem)}
body[data-mode="wait"] .eyebrow,body[data-mode="connect"] .eyebrow{color:var(--mint)}
dialog{color:var(--ink);width:min(94vw,510px);padding:2rem;background:#151619;border:1px solid #35373c;border-radius:20px;max-height:87dvh;overscroll-behavior:contain}
dialog::backdrop{background:#030405ba;backdrop-filter:blur(9px)}
h2,h3{font-weight:500;letter-spacing:-.035em}
h2{font-size:1.65rem}h3{margin:1.4rem 0 .35rem;font-size:1.15rem}
dialog p,#openNote p{font-size:1rem;color:#b8bdc6;line-height:1.55}
dialog .actions{margin-top:1.75rem}
.dialogHead{padding-bottom:.6rem;border-bottom:1px solid var(--rule)}
#dismiss{width:44px}
body[data-mode="live"]{height:100dvh;min-height:0;overflow:hidden}
body[data-mode="live"] .nav{height:74px}
#end{font-size:.93rem;min-height:40px;padding:.51rem 1rem}
.room{width:min(100% - 40px,800px);display:grid;grid-template-rows:auto minmax(0,1fr) auto;flex:1;min-height:0;margin:0 auto}
.roomTop{gap:12px;padding:1.3rem 0;border-bottom:1px solid var(--rule)}
.roomTop h2{font-size:1.25rem}
.peerIcon{justify-content:center;background:#202329;border:1px solid #373b40;border-radius:50%;width:44px;height:44px}
.sub{font-size:.8rem;letter-spacing:0;color:var(--mint)}
#elapsed{margin-left:auto;color:#b9bec6;letter-spacing:.01em}
.scroll{overflow-y:auto;overscroll-behavior:contain;min-height:0;scrollbar-width:thin;scrollbar-color:#3a3c42 transparent}
#openNote{text-align:center;margin:clamp(40px,14vh,180px) auto 1.5rem;max-width:350px}
#openNote svg{width:32px;height:32px;color:#bac0cc;margin-bottom:1rem}
#openNote h2{margin-bottom:8px}
#messages{display:flex;flex-direction:column;gap:14px;padding:1.2rem .3rem .3rem}
.bubble{align-self:flex-start;max-width:79%}
.bubble.me{align-self:flex-end}
.bubble p{background:#22252b;color:#f5f5f6;border-radius:17px 17px 17px 4px;white-space:pre-wrap;overflow-wrap:anywhere;padding:.68rem 1rem;line-height:1.5}
.me p{background:#e4e8eb;color:#0e1115;border-radius:17px 17px 4px 17px}
.bubble small{display:block;color:var(--hint);font-size:.82rem;margin:.35rem .3rem 0}
.me small{text-align:right}
.bottom{padding:0 0 max(12px,env(safe-area-inset-bottom))}
#typing,#fine{font-size:.86rem;color:var(--hint)}
#typing{min-height:32px;padding:.32rem .7rem}
#fine{margin-top:.58rem;text-align:center}
#composer{display:flex;border-radius:18px;border:1px solid #373a41;padding:.58rem;align-items:flex-end;gap:.5rem;background:#15171a}
#composer:focus-within{border-color:#7b828e}
textarea{flex:1;resize:none;outline:none;min-height:44px;padding:10px;line-height:24px;max-height:140px}
#send{min-height:44px;padding:.58rem 1.2rem}
@media(max-height:850px) and (min-width:761px){#art{max-width:calc(100svh - 210px)}#entry{padding:28px 0}.nav{height:76px}footer{padding:1.2rem 0}}
@media(max-width:760px){
 .frame{width:89%}.nav,.brand,.actions{gap:10px}.brand{font-size:1.2rem}.brand img{width:31px;height:31px}
 .nav,body[data-mode="live"] .nav{height:66px}#help{font-size:.88rem}
 #entry{display:flex;flex-direction:column;justify-content:center;align-items:flex-start;padding:28px 0 38px}
 #welcome{width:100%;max-width:540px;margin:auto}
 #art{width:min(92%,430px);height:clamp(145px,27svh,255px);max-width:none;order:-1;margin:0 auto 14px}
 body:not([data-mode=home]):not([data-mode=join]) #art{display:none}
 .eyebrow{margin-bottom:1rem;font-size:.76rem}
 h1{font-size:clamp(3.35rem,13.75vw,5.2rem)}
 #description{margin:1.1rem 0 1.45rem;font-size:1.045rem;max-width:30rem}
 #start{width:100%;min-height:54px}.hint{margin-top:1rem;font-size:.88rem}
 footer{font-size:.79rem;padding:1.18rem 0}footer span{gap:.35rem}footer svg{width:15px}
 #waiting .primary{flex:1}
 dialog{padding:1.25rem}
 body[data-mode=live] #help span{display:none}
 body[data-mode=live] #help{width:38px}
 #end{padding:.45rem .75rem;font-size:.875rem}
 .room{width:calc(100% - 28px)}
 .roomTop{padding:.8rem 0}.roomTop h2{font-size:1.15rem}
 #fine{font-size:.8rem}.bottom{padding-bottom:max(.55rem,env(safe-area-inset-bottom))}
 .bubble{max-width:88%}
}
@media(max-width:365px){footer span svg{display:none}footer{font-size:.75rem}.brand{font-size:1.05rem}.brand img{width:28px;height:28px}#help span{display:none}#help{width:36px}}
@media(prefers-reduced-motion:no-preference){#welcome,.room{animation:fade .42s ease-out}@keyframes fade{from{opacity:.25;transform:translateY(6px)}to{opacity:1;transform:none}}}
`

const client=String.raw`
'use strict'
const $=id=>document.getElementById(id)
const invitePattern=/^#join=([A-Za-z0-9_-]{32})\.([A-Za-z0-9_-]{43})$/
async function fingerprint(value){
  const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))
  return encode(new Uint8Array(hash))
}
let initialHash=location.hash
let invitation=initialHash.match(invitePattern)
if(initialHash)history.replaceState(null,'',location.pathname)
let active=null
const random=n=>encode(crypto.getRandomValues(new Uint8Array(n)))
const encode=arr=>btoa(String.fromCharCode(...arr)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
const decode=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0))
const clock=seconds=>[Math.floor(seconds/60),seconds%60].map(x=>String(x).padStart(2,'0')).join(':')
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms))
const mode=()=>document.body.dataset.mode
const inviteHint='Invite someone you trust. A direct connection can reveal your IP address to the other person.'
const normalFine='Closing this tab ends the chat for both people.'
const failure='The two devices didn’t finish connecting. Keep both tabs open and in the foreground while joining a fresh room.'
const relayInfo='Both people must agree. Your browser encrypts messages before sending them through itty.ws. The relay sees your IP address and encrypted traffic. It says it keeps no message history.'
const relayFailure='The relay couldn’t reach both devices. Keep both tabs open and try a fresh room. If this keeps happening, check whether your network allows WebSockets.'
function setMode(next){
  document.body.dataset.mode=next
  const live=next==='live'
  $('room').hidden=$('end').hidden=!live
  $('entry').hidden=$('foot').hidden=live
  $('waiting').hidden=next!=='wait'
  $('start').hidden=!['home','join','done'].includes(next)
  $('cancel').hidden=!['wait','connect','create'].includes(next)
  $('cancel').textContent=next==='wait'?'Cancel room':'Cancel'
  $('notice').textContent=''
  $('relay').hidden=true
  $('mobile').hidden=!['home','done'].includes(next)
  $('warning').hidden=!['home','join'].includes(next)
  $('warning').textContent=next==='join'?'Join only if you trust the sender. The other person may see your IP address.':inviteHint
  if(!live)redraw()
}
function intro(state,label,line1,line2,summary,action){
  setMode(state)
  $('status').textContent=label
  const span=document.createElement('span')
  span.textContent=line2
  $('headline').replaceChildren(line1,document.createElement('br'),span)
  $('description').textContent=summary
  if(action){
    $('start').querySelector('span').textContent=action
    $('start').querySelector('use').setAttribute('href',state==='join'?'#link':'#add')
  }
  if(document.activeElement===document.body||!document.activeElement?.offsetWidth)$('headline').focus({preventScroll:true})
}
function home(){
  invitation=null
  intro('home','Two-person chat','One link.','Two people.','Share a single-use link to chat across devices. When either person leaves, the chat clears for both.','Create room')
}
function done(reason,failed){
  if(failed&&reason!==expiredText){
    intro('done','Connection issue','Couldn’t','connect.',reason,'Create new room')
    return
  }
  intro('done',failed?'Room unavailable':'Session ended',failed?'No active':'Chat',failed?'room.':'cleared.',reason,'Create new room')
}
const expiredText='This invite has expired, was already claimed or was closed. Ask the sender for a fresh link.'
function clockExpired(){
  done(expiredText,true)
}
function assertOpen(s){
  if(s!==active)throw new Error('cancelled')
}
function live(s){return active===s&&s.connected}
async function pair(s,action,data){
  assertOpen(s)
  const controller=new AbortController()
  const timer=setTimeout(()=>controller.abort(),10000)
  s.request=controller
  try{
    const response=await fetch('/pair/'+action,{
      method:'POST',credentials:'same-origin',cache:'no-store',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({room:s.room,...data}),signal:controller.signal
    })
    assertOpen(s)
    if(!response.ok)throw new Error(String(response.status))
    return await response.json()
  }finally{clearTimeout(timer);if(s.request===controller)s.request=null}
}
function dismissSetup(s){
  if(!s.room||!s.token||s.removed)return
  const data=JSON.stringify({room:s.room,token:s.token})
  s.removed=true
  fetch('/pair/close',{method:'POST',headers:{'Content-Type':'application/json'},body:data,keepalive:true,cache:'no-store'}).catch(()=>{})
}
function wipe(){
  $('messages').replaceChildren()
  $('message').value=''
  $('message').style.height=''
  $('typing').textContent=''
  $('fine').textContent=normalFine
  $('send').disabled=true
  $('invite').value=''
  $('expires').textContent='10:00'
  $('elapsed').textContent='00:00'
  $('openNote').hidden=false
  $('about').close()
  $('confirm').close()
  invitation=null
}
function end(s,reason,failed=false){
  if(!s||s!==active)return
  active=null
  clearInterval(s.tick)
  clearTimeout(s.timeout)
  clearTimeout(s.typed)
  clearTimeout(s.unreachable)
  clearInterval(s.hello)
  clearTimeout(s.retry)
  s.request?.abort()
  dismissSetup(s)
  if(s.channel){
    if(!s.relay&&s.channel.readyState==='open'){try{s.channel.send('{"type":"end"}')}catch{}}
    s.channel.onmessage=s.channel.onclose=s.channel.onerror=s.channel.onopen=null
  }
  // Clear the interface immediately. Let SCTP flush the final notice before
  // tearing down its transport when the visitor explicitly ends the call.
  const closeTransport=()=>{
    try{s.channel?.close()}catch{}
    s.localBus?.close()
    s.pc?.close()
  }
  if(s.ws){
    // Send the previously sealed leave notice synchronously, even on pagehide.
    try{if(s.bye&&s.ws.readyState===1)s.ws.send(s.bye)}catch{}
    try{s.ws.close(1000,'left')}catch{}
  }
  s.relayConfig=s.bye=s.inbox=null
  if(s.connected&&!s.local&&!s.relay&&s.channel?.readyState==='open')setTimeout(closeTransport,400)
  else closeTransport()
  s.key=null
  s.secret=''
  s.delivery.clear()
  wipe()
  if(reason==='expired')clockExpired()
  else if(reason)done(reason,failed)
  else home()
}
const lost='The connection closed. This window has cleared the conversation.'
function failSession(s,err){
  if(s!==active)return
  const msg=err.message
  if(s.relay){end(s,relayFailure,true);return}
  end(s,msg==='410'?(s.connecting?'The other person left or the connection window expired. Start a fresh room.':'expired'):msg==='429'?'Too many invites right now. Please try again in a minute.':
    s.connecting?failure:'Could not reach the room service. Check your connection and try again.',true)
}
function deadline(s,ms){
  clearTimeout(s.timeout)
  s.timeout=setTimeout(()=>{if(active===s)end(s,s.relay?relayFailure:s.connecting?failure:'expired',true)},ms)
}
function connecting(s){
  if(s.connecting||s.connected)return
  s.connecting=true
  deadline(s,165000)
  $('invite').value=''
  intro('connect','Two people','Connecting','devices…','Keep both tabs open. If a direct connection stalls, you’ll have the option to use a relay.')
}
// Web Crypto authenticates each record for its direction and purpose.
// A fresh key inside the sealed answer keeps the chat separate from the invite.
const keyFor=encoded=>crypto.subtle.importKey('raw',decode(encoded),'AES-GCM',false,['encrypt','decrypt'])
const utf8=value=>new TextEncoder().encode(value)
async function seal(key,purpose,record){
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:utf8(purpose)},key,utf8(JSON.stringify(record)))
  return encode(new Uint8Array([...iv,...new Uint8Array(encrypted)]))
}
async function unseal(key,purpose,packet){
  const bytes=decode(packet)
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes.slice(0,12),additionalData:utf8(purpose)},key,bytes.slice(12))
  return JSON.parse(new TextDecoder().decode(plain))
}
function rtcDescription(type,sdp){
  if(typeof sdp!=='string'||!sdp.startsWith('v=0')||!/^m=application /m.test(sdp)||/^m=(audio|video) /m.test(sdp))throw Error('invalid description')
  return {type,sdp}
}

async function localDescription(s,desc){
  assertOpen(s)
  const pc=s.pc
  await pc.setLocalDescription(desc)
  // Gather candidates once, including local candidates when STUN is unavailable.
  if(pc.iceGatheringState!=='complete')await new Promise(resolve=>{
    const timer=setTimeout(stop,4000)
    function stop(){
      clearTimeout(timer)
      pc.removeEventListener('icegatheringstatechange',changed)
      resolve()
    }
    function changed(){if(pc.iceGatheringState==='complete')stop()}
    pc.addEventListener('icegatheringstatechange',changed)
    changed()
  })
  assertOpen(s)
  return pc.localDescription.sdp
}
// A tab on the same origin can prove it received this exact answer before
// the host starts ICE. A different browser always proceeds with WebRTC.
async function localBus(s,answer){
  if(typeof BroadcastChannel!=='function')return null
  const name=await fingerprint('tabs.'+answer)
  assertOpen(s)
  try{return s.localBus=new BroadcastChannel('socket-'+name)}catch{return null}
}
async function offerLocal(s,answer){
  const bus=await localBus(s,answer)
  if(!bus)return
  bus.onmessage=event=>{
    if(s!==active||s.connected||s.relay)return
    if(event.data==='probe')bus.postMessage('ready')
    if(event.data==='local')useLocal(s,bus)
  }
}
async function tryLocal(s,answer){
  const bus=await localBus(s,answer)
  if(!bus)return false
  return new Promise(resolve=>{
    const timer=setTimeout(()=>{bus.close();resolve(false)},650)
    bus.onmessage=event=>{
      if(event.data!=='ready'||s!==active||s.connected)return
      clearTimeout(timer)
      bus.postMessage('local')
      useLocal(s,bus)
      resolve(true)
    }
    bus.postMessage('probe')
  })
}
function retireDirect(s){
  if(s.pc)s.pc.onconnectionstatechange=s.pc.ondatachannel=null
  if(s.channel)s.channel.onmessage=s.channel.onclose=s.channel.onerror=s.channel.onopen=null
  s.channel=null
  s.directOpen=false
  s.pc?.close()
}
function useLocal(s,bus){
  s.local=true
  retireDirect(s)
  const local={label:'chat',readyState:'open',bufferedAmount:0,
    send:data=>bus.postMessage(data),close:()=>bus.close()}
  bus.onmessage=e=>local.onmessage?.(e)
  attach(s,local)
}
function makePeer(s){
  const pc=s.pc=new RTCPeerConnection({iceServers:[{urls:['stun:stun.cloudflare.com:3478','stun:stun.cloudflare.com:443']}]})
  pc.onconnectionstatechange=()=>{
    if(s!==active||s.relay||s.local)return
    if(pc.connectionState==='failed'||pc.connectionState==='closed'){
      if(s.connected)end(s,lost)
      else s.failed=true
      return
    }
    if(!s.connected)return
    if(pc.connectionState==='disconnected'){
      $('presence').textContent='Connection interrupted'
      $('send').disabled=true
      clearTimeout(s.unreachable)
      s.unreachable=setTimeout(()=>end(s,lost),12000)
    }
    if(pc.connectionState==='connected'){
      clearTimeout(s.unreachable)
      $('presence').textContent='Connected · WebRTC'
      updateSend()
    }
  }
  return pc
}
async function bounded(task,ms=6800){
  let timer
  try{
    return await Promise.race([task,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('timeout')),ms)})])
  }finally{clearTimeout(timer)}
}
async function prepareRTC(s,remote){
  try{
    const pc=makePeer(s)
    if(s.isHost){
      attach(s,pc.createDataChannel('chat',{ordered:true}))
      return await bounded(pc.createOffer().then(offer=>localDescription(s,offer)))
    }
    pc.ondatachannel=e=>{if(!s.relay&&!s.local)attach(s,e.channel);else e.channel.close()}
    return await bounded(pc.setRemoteDescription(rtcDescription('offer',remote))
      .then(()=>pc.createAnswer()).then(answer=>localDescription(s,answer)))
  }catch{
    assertOpen(s)
    retireDirect(s)
    s.failed=true
    return ''
  }
}
async function host(s){
  const sdp=s.consent?'':await prepareRTC(s)
  const offer=await seal(s.key,'offer',{sdp,skip:s.consent,nonce:random(32)})

  const {ttl}=await pair(s,'create',{owner:s.token,offer})
  assertOpen(s)
  const until=Date.now()+ttl*1000
  deadline(s,ttl*1000)
  intro('wait',s.consent?'Relay room':'One seat open','Invite a','guest.',s.consent?
    'Share this link with one person. Keep this tab open while they tap Join room and then Use relay.':
    'Send this link to one person and keep this tab open. The link stops working as soon as someone joins.')
  $('invite').value=location.origin+'/#join='+s.room+'.'+s.secret
  s.secret=''
  copyLabel(false)
  $('shareLink').hidden=typeof navigator.share!=='function'
  s.tick=setInterval(()=>{
    if(active!==s)return
    const ms=until-Date.now()
    if(ms<=0&&!s.connecting){end(s,'expired',true);return}
    $('expires').textContent=clock(Math.max(0,Math.ceil(ms/1000)))
  },500)
  let retries=0
  while(s===active&&!s.connected){
    await pause(s.connecting?650:1800)
    assertOpen(s)
    let result
    try{result=await pair(s,'poll',{owner:s.token});retries=0}
    catch(err){
      if(err.message==='410'||++retries>=3)throw err
      continue
    }
    if(result.claimed)connecting(s)
    if(result.answer){
      const answer=await unseal(s.key,'answer',result.answer)
      assertOpen(s)
      s.relayConfig=answer.config
      if(!s.consent&&await tryLocal(s,result.answer))return
      assertOpen(s)
      if(!s.failed&&sdp&&answer.sdp){
        try{await bounded(s.pc.setRemoteDescription(rtcDescription('answer',answer.sdp)),4000)}
        catch{s.failed=true}
      }else s.failed=true
      return chooseRoute(s)
    }
  }
}
async function guest(s){
  const {offer}=await pair(s,'claim',{guest:s.token})
  assertOpen(s)
  connecting(s)
  const description=await unseal(s.key,'offer',offer)
  assertOpen(s)
  s.requested=!!description.skip
  const sdp=description.sdp&&!s.requested?await prepareRTC(s,description.sdp):''
  if(!sdp)s.failed=true
  const config=s.relayConfig={address:random(24),access:random(24),key:random(32)}
  const answer=await seal(s.key,'answer',{sdp,config})
  if(!s.requested)await offerLocal(s,answer)
  await pair(s,'answer',{guest:s.token,answer})
  if(active===s&&!s.connected)return chooseRoute(s)
}
async function begin(relayFirst){
  if(active)return
  if(!window.crypto?.subtle){
    done('This browser needs Web Crypto. Open the link in an up-to-date browser over HTTPS.',true)
    return
  }
  const isHost=!invitation
  const s=active={
    isHost,room:isHost?random(24):invitation[1],secret:isHost?random(32):invitation[2],
    token:random(24),delivery:new Map(),seq:0,connecting:false,connected:false,consent:!!relayFirst
  }
  invitation=null
  try{
    intro('create',isHost?'Preparing room':'Checking invite',isHost?'Opening':'Joining','a room…',isHost?'Your single-use link will be ready in a moment.':'Checking whether there is still a seat for you.')
    deadline(s,25000)
    s.key=await keyFor(s.secret)
    assertOpen(s)
    if(!isHost)s.secret=''
    await (isHost?host(s):guest(s))
  }catch(err){if(!s.connected)failSession(s,err)}
}
function waitingOnConsent(s){
  if(s.waiting)return
  s.waiting=true
  intro('connect','Relay selected','Waiting for',s.isHost?'your guest…':'the host…','Keep this tab open. The other person also needs to tap Use relay. No messages have been sent.')
}
function offerRelay(s){
  if(s.prompted||s.consent)return
  s.prompted=true
  intro('connect',s.requested?'The host chose a relay':'Direct connection delayed','Use a','relay?',relayInfo)
  $('relay').hidden=false
}
async function chooseRoute(s){
  s.key=null
  const slow=Date.now()+6500
  let voted=false,retries=0
  while(active===s&&!s.connected){
    if(s.consent)waitingOnConsent(s)
    else if(s.failed||Date.now()>slow||s.requested)offerRelay(s)
    const opened=s.directOpen&&s.channel?.readyState==='open'
    const choice=opened?'direct':s.consent&&!voted?'relay':'wait'
    let result
    try{result=await pair(s,'route',{token:s.token,choice});retries=0}
    catch(err){
      if(active!==s||s.connected)return
      if(err.message==='410'||++retries>=4)throw err
      await pause(700)
      continue
    }
    if(active!==s||s.connected)return
    if(choice==='relay')voted=true
    if(result.route===4&&s.channel?.readyState==='open'){
      enterChat(s)
      return
    }
    if(result.route===3&&s.consent&&voted){
      await connectRelay(s)
      return
    }
    if(result.route===1||result.route===2)offerRelay(s)
    await pause(opened?250:s.prompted||s.consent?1000:500)
  }
}
async function connectRelay(s){
  s.relay=true
  s.localBus?.close()
  retireDirect(s)
  intro('connect','Both agreed','Connecting','via relay…','Checking that both devices can send and receive encrypted messages.')
  deadline(s,28000)
  const config=s.relayConfig
  if(!config||![config.address,config.access].every(v=>/^[A-Za-z0-9_-]{32}$/.test(v))||!/^[A-Za-z0-9_-]{43}$/.test(config.key))throw Error('invalid settings')
  const key=await keyFor(config.key)
  const out=s.isHost?'host':'guest',incoming=s.isHost?'guest':'host'
  const goodbye=await seal(key,out,{kind:'end'})
  assertOpen(s)
  let counter=0,seen=0,backoff=500,sendQueue=Promise.resolve(),readQueue=Promise.resolve()
  const channel={
    label:'chat',readyState:'connecting',pending:0,
    get bufferedAmount(){return this.pending+(s.ws?.bufferedAmount||0)},
    close(){this.readyState='closed';s.ws?.close()},
    send(value){
      if(this.readyState!=='open'||s.ws?.readyState!==1)throw Error('offline')
      sendRecord(s.ws,'data',value)
    }
  }
  attach(s,channel)
  const retry=ws=>{
    if(s.ws!==ws||s!==active)return
    clearInterval(s.hello)
    s.ws=null
    try{ws.close()}catch{}
    if(s.connected){end(s,lost);return}
    s.retry=setTimeout(open,backoff)
    backoff=Math.min(4000,backoff*2)
  }
  function sendRecord(ws,kind,payload=''){
    channel.pending+=payload.length
    sendQueue=sendQueue.then(async()=>{
      if(s!==active||s.ws!==ws)return
      const record=await seal(key,out,{kind,num:++counter,payload})
      if(s.ws===ws&&s===active&&ws.readyState===1)ws.send(JSON.stringify(record))
    }).catch(()=>retry(ws)).finally(()=>{channel.pending-=payload.length})
  }
  async function read(ws,raw){
    if(typeof raw!=='string'||raw.length>50000||s!==active||s.ws!==ws)return
    const {message}=JSON.parse(raw)
    if(typeof message!=='string'||!/^[A-Za-z0-9_-]{40,46000}$/.test(message))return
    const data=await unseal(key,incoming,message)
    if(s!==active||s.ws!==ws)return
    if(data.kind==='end'){end(s,'The other person left. The conversation has been cleared.');return}
    if(!Number.isSafeInteger(data.num)||data.num<=seen)return
    seen=data.num
    if(data.kind==='hello'){
      if(!s.answered){s.answered=true;sendRecord(ws,'hello',s.challenge)}
      sendRecord(ws,'ready',data.payload)
    }else if(data.kind==='ready'&&data.payload===s.challenge&&!s.connected){
      clearInterval(s.hello)
      channel.readyState='open'
      channel.onopen()
    }else if(data.kind==='data'){
      channel.onmessage({data:data.payload})
    }
  }
  function open(){
    if(s!==active)return
    let ws
    try{ws=s.ws=new WebSocket('wss://itty.ws/c/'+config.address+'?joinKey='+config.access)}
    catch{end(s,relayFailure,true);return}
    ws.onopen=()=>{
      if(s!==active||s.ws!==ws){ws.close();return}
      s.challenge=random(16)
      const greet=()=>sendRecord(ws,'hello',s.challenge)
      greet()
      s.hello=setInterval(greet,900)
    }
    ws.onmessage=e=>{
      readQueue=readQueue.then(()=>read(ws,e.data)).catch(()=>{})
    }
    ws.onerror=ws.onclose=()=>retry(ws)
  }
  s.bye=JSON.stringify(goodbye)
  open()
}
function transmit(s,packet){
  if(!live(s)||s.channel.readyState!=='open'||s.channel.bufferedAmount>65536)return false
  try{s.channel.send(JSON.stringify(packet));return true}catch{return false}
}
function attach(s,ch){
  if(s!==active||s.channel||ch.label!=='chat'){ch.close();return}
  s.channel=ch
  s.inbox=[]
  ch.onopen=()=>{
    if(!s.local&&!s.relay){s.directOpen=true;return}
    enterChat(s)
  }
  ch.onmessage=e=>{
    if(active!==s||ch!==s.channel||typeof e.data!=='string'||e.data.length>12500)return
    if(s.connected)receive(s,e.data)
    else if(s.inbox.length<16)s.inbox.push(e.data)
  }
  ch.onclose=ch.onerror=()=>{if(s.connected)end(s,lost);else s.failed=true}
  if(ch.readyState==='open')ch.onopen()
}
function enterChat(s){
    if(s!==active||s.connected)return
    s.connected=true
    s.key=null
    s.relayConfig=null
    if(s.local)dismissSetup(s)
    clearTimeout(s.timeout);clearInterval(s.tick)
    $('invite').value=''
    s.peer=s.isHost?'Guest':'Host'
    $('peerName').textContent=s.peer
    $('presence').textContent=s.local?'Connected · Same browser':s.relay?'Connected · Encrypted relay':'Connected · WebRTC'
    if(!s.local)s.localBus?.close()
    setMode('live')
    $('message').focus({preventScroll:true})
    s.start=s.lastSeen=s.ping=Date.now()
    s.tick=setInterval(()=>{
      if(!live(s))return
      const now=Date.now()
      $('elapsed').textContent=clock(Math.floor((now-s.start)/1000))
      if(now-s.lastSeen>45000){end(s,lost);return}
      if(now-s.ping>=6500){transmit(s,{type:'ping'});s.ping=now}
    },1000)
    transmit(s,{type:'ping'})
    for(const packet of s.inbox.splice(0))receive(s,packet)
    updateSend()
}
function bubble(s,text,mine,id){
  const area=$('scroll')
  const follow=mine||area.scrollTop+area.clientHeight>=area.scrollHeight-90||!$('messages').childElementCount
  $('openNote').hidden=true
  const row=document.createElement('div')
  row.className=mine?'bubble me':'bubble'
  const paragraph=document.createElement('p')
  paragraph.textContent=text
  const meta=document.createElement('small')
  const time=new Date().toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})
  meta.textContent=(mine?'You':s.peer)+' · '+time
  if(mine){
    const status=document.createElement('span')
    status.textContent=' · Sent'
    meta.append(status)
    s.delivery.set(id,status)
  }
  row.append(paragraph,meta)
  const container=$('messages')
  container.append(row)
  if(container.childElementCount>300)container.firstChild.remove()
  if(s.delivery.size>300)s.delivery.delete(s.delivery.keys().next().value)
  if(follow)area.scrollTop=area.scrollHeight
}
function receive(s,data){
  if(!live(s)||typeof data!=='string'||data.length>12500)return
  let p
  try{p=JSON.parse(data)}catch{return}
  if(!p||typeof p.type!=='string')return
  s.lastSeen=Date.now()
  dismissSetup(s)
  if(p.type==='end'){end(s,'The other person left. The conversation has been cleared.');return}
  if(p.type==='ping'){transmit(s,{type:'pong'});return}
  if(p.type==='ack'&&s.delivery.has(p.id)){
    s.delivery.get(p.id).textContent=' · Delivered'
    s.delivery.delete(p.id)
  }
  if(p.type==='typing'){
    $('typing').textContent=p.on?s.peer+' is typing…':''
    clearTimeout(s.typed)
    s.typed=setTimeout(()=>{if(live(s))$('typing').textContent=''},2800)
  }
  if(p.type==='text'&&Number.isSafeInteger(p.id)&&typeof p.text==='string'&&p.text.length<=2000&&p.text.trim()){
    $('typing').textContent=''
    bubble(s,p.text,false,p.id)
    transmit(s,{type:'ack',id:p.id})
  }
}
function updateSend(){
  $('send').disabled=!$('message').value.trim()||!active?.connected||(!active.relay&&!active.local&&active.pc?.connectionState==='disconnected')
}
const input=$('message')
input.oninput=()=>{
  input.style.height='auto'
  input.style.height=Math.min(140,input.scrollHeight)+'px'
  updateSend()
  const s=active
  if(!s?.connected)return
  if(!input.value||!s.indicated||Date.now()-s.indicated>950){
    transmit(s,{type:'typing',on:!!input.value})
    s.indicated=input.value?Date.now():0
  }
}
input.onkeydown=event=>{
  if(event.key==='Enter'&&!event.shiftKey&&!event.isComposing){
    event.preventDefault()
    if(!$('send').disabled)$('composer').requestSubmit()
  }
}
$('composer').onsubmit=event=>{
  event.preventDefault()
  const s=active,text=input.value.trim()
  if(!s?.connected||!text||$('send').disabled)return
  const id=++s.seq
  if(!transmit(s,{type:'text',text,id})){
    $('fine').textContent='Message not sent. Check the connection and try again.'
    return
  }
  bubble(s,text,true,id)
  $('fine').textContent=normalFine
  input.value=''
  input.style.height=''
  s.indicated=0
  updateSend()
  input.focus()
}
function copyLabel(success){
  $('copyLink').querySelector('span').textContent=success?'Copied':'Copy link'
  $('copyLink').querySelector('use').setAttribute('href',success?'#check':'#copy')
}
$('copyLink').onclick=async()=>{
  const s=active
  try{
    await navigator.clipboard.writeText($('invite').value)
    if(s!==active)return
    copyLabel(true)
    setTimeout(()=>{if(active===s)copyLabel(false)},2100)
  }catch{
    $('invite').select()
    $('notice').textContent='Link selected. Use your device’s Copy command.'
  }
}
$('invite').onclick=()=>$('invite').select()
$('shareLink').onclick=async()=>{
  try{await navigator.share({title:'Join my Socket Chat room',url:$('invite').value})}
  catch(e){if(e.name!=='AbortError')$('notice').textContent='Use Copy link to share this invite.'}
}
$('start').onclick=()=>begin(false)
$('mobile').onclick=()=>{
  intro('connect','Mobile data','Skip direct','setup?',relayInfo)
  $('relay').hidden=false
}
$('relay').onclick=()=>{
  if(!active){begin(true);return}
  if(!active.connecting||active.connected)return
  active.consent=true
  waitingOnConsent(active)
}
$('cancel').onclick=()=>active?end(active):home()
$('help').setAttribute('aria-label','How it works')
$('help').onclick=()=>$('about').showModal()
$('dismiss').onclick=()=>$('about').close()
$('end').onclick=()=>$('confirm').showModal()
$('stay').onclick=()=>$('confirm').close()
$('leave').onclick=()=>end(active,'The conversation has been cleared and this invite is closed.')
window.addEventListener('offline',()=>{if(active)end(active,lost)})
window.addEventListener('pagehide',()=>{
  if(active)end(active,'The conversation has been cleared.')
  wipe()
})
window.addEventListener('pageshow',e=>{if(e.persisted){wipe();home()}})


// Two fields of fine metallic rings, with a pulse moving between them.
const canvas=$('waves'),ctx=canvas.getContext('2d')
const reduced=matchMedia('(prefers-reduced-motion: reduce)')
let frame=0,last=-100,cache
function drawGeometry(w,h,d){
  const layer=document.createElement('canvas')
  layer.width=w*d;layer.height=h*d
  const g=layer.getContext('2d')
  g.scale(d,d);g.translate(w/2,h/2)
  const scale=Math.min(w/670,h/544)
  g.scale(scale,scale)
  const bg=g.createRadialGradient(0,0,10,0,0,335)
  bg.addColorStop(0,'rgba(98,113,134,.13)');bg.addColorStop(1,'rgba(60,70,92,0)')
  g.fillStyle=bg;g.fillRect(-380,-320,760,640)
  g.strokeStyle='#282b31'
  g.lineWidth=1
  for(let i=0;i<120;i++){
    const a=i*Math.PI/60,x=Math.cos(a),y=Math.sin(a)
    const r=i%10===0?250:257
    g.beginPath();g.moveTo(x*r,y*r);g.lineTo(x*261,y*261);g.stroke()
  }
  g.rotate(-.35)
  for(let side of [1,-1]){
    g.save()
    g.scale(side,side)
    for(let j=0;j<84;j++){
      const u=j/83
      const x=28+235*u,y=17*Math.sin(u*6.28)
      const rx=11+51*Math.pow(Math.sin(Math.PI*u),.67)
      const ry=17+163*Math.pow(Math.sin(Math.PI*u*.93),.81)
      const angle=-.22+u*.88
      const silver=g.createLinearGradient(0,-ry,12,ry)
      const opacity=.35+.65*Math.sin(u*3.14)
      const tone=(color,level)=>'rgba('+color+','+opacity*level+')'
      silver.addColorStop(0,tone('244,247,255',.95))
      silver.addColorStop(.25,tone('168,181,200',.52))
      silver.addColorStop(.56,tone('90,103,122',.19))
      silver.addColorStop(.93,tone('214,223,237',.66))
      silver.addColorStop(1,tone('234,239,248',.84))
      g.save()
      g.translate(x,y);g.rotate(angle)
      g.strokeStyle=silver
      g.lineWidth=j%6===0?1.3:.85
      g.beginPath()
      g.ellipse(0,0,rx,ry,0,0,2*Math.PI)
      g.stroke()
      g.restore()
    }
    g.restore()
  }
  g.lineWidth=1.1;g.beginPath();g.moveTo(-310,0);g.lineTo(310,0)
  g.strokeStyle='#aebccb66';g.stroke()
  for(const x of [-310,310]){
    g.fillStyle='#f5faff';g.beginPath();g.arc(x,0,4.4,0,Math.PI*2);g.fill()
    g.beginPath();g.arc(x,0,11,0,Math.PI*2);g.stroke()
  }
  return layer
}
function draw(t){
  if(mode()==='live'||document.hidden||!ctx)return
  const {width:w,height:h}=canvas.getBoundingClientRect()
  if(!w||!h)return
  if(t-last>=40||!cache||reduced.matches){
    last=t
    const d=Math.min(2,devicePixelRatio||1)
    if(!cache||canvas.width!==Math.round(w*d)||canvas.height!==Math.round(h*d)){
      canvas.width=Math.round(w*d);canvas.height=Math.round(h*d)
      cache=drawGeometry(w,h,d)
    }
    ctx.setTransform(1,0,0,1,0,0)
    ctx.clearRect(0,0,canvas.width,canvas.height);ctx.drawImage(cache,0,0)
    const k=Math.min(w/670,h/544)*d
    ctx.translate(w*d/2,h*d/2);ctx.rotate(-.35);ctx.scale(k,k)
    const x=reduced.matches?0:Math.sin(t/(mode()==='home'?1750:890))*306
    const glow=ctx.createRadialGradient(x,0,0,x,0,34)
    glow.addColorStop(0,'#edffffac');glow.addColorStop(1,'#aed4ff00')
    ctx.fillStyle=glow;ctx.fillRect(x-34,-34,68,68)
    ctx.fillStyle='#fff';ctx.beginPath();ctx.arc(x,0,4,0,Math.PI*2);ctx.fill()
  }
  if(!reduced.matches)frame=requestAnimationFrame(draw)
}
function redraw(){
  cancelAnimationFrame(frame)
  cache=null
  frame=requestAnimationFrame(draw)
}
window.addEventListener('resize',redraw)
document.addEventListener('visibilitychange',redraw)
reduced.addEventListener('change',redraw)
function readInvite(){
if(invitation)intro('join','Single-use invite','Join this','room?','Connect to the person who shared this link. The chat clears for both of you when either person leaves.','Join room')
else if(initialHash)clockExpired()
else home()
initialHash=''
}
window.addEventListener('hashchange',()=>{
  if(!location.hash)return
  const hash=location.hash
  history.replaceState(null,'',location.pathname)
  if(active)return
  initialHash=hash
  invitation=hash.match(invitePattern)
  readInvite()
})
readInvite()
`

