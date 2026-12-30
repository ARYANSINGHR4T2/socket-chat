import test from 'node:test'
import assert from 'node:assert/strict'
import {runInNewContext} from 'node:vm'
import {setTimeout as pause} from 'node:timers/promises'
import app from '../worker/index.js'
import {localDB} from '../scripts/local-db.mjs'

const origin='https://socket.test'
const js=await (await app.fetch(new Request(origin+'/room.js'))).text()
async function until(condition){
  const end=Date.now()+14000
  while(!condition()){
    if(Date.now()>end)assert.fail('Timed out waiting for '+condition)
    await pause(25)
  }
}
class Element{
  style={};dataset={};value='';items=[];hidden=false
  get childElementCount(){return this.items.length}
  setAttribute(){}
  getContext(){return null}
  querySelector(){return new Element()}
  focus(){}
  close(){}
  replaceChildren(...nodes){this.items=nodes}
  append(...nodes){this.items.push(...nodes)}
}
// Both devices complete signaling but the data channel never opens.
class StalledPeer{
  iceGatheringState='complete'
  createDataChannel(){return {readyState:'connecting',label:'chat',close(){}}}
  async createOffer(){return {sdp:'v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n'}}
  async createAnswer(){return this.createOffer()}
  async setLocalDescription(sdp){this.localDescription=sdp}
  async setRemoteDescription(){}
  close(){}
}
function scenario(){
  const DB=localDB(),sockets=new Set(),wire=[],bodies=[]
  const fetch=async(path,opts)=>{
    bodies.push(opts.body)
    return app.fetch(new Request(origin+path,opts),{DB})
  }
  // Simulate the public relay's JSON envelopes. No networking in unit tests.
  class RelaySocket{
    bufferedAmount=0
    readyState=0
    constructor(url){
      this.url=url
      sockets.add(this)
      queueMicrotask(()=>{this.readyState=1;this.onopen()})
    }
    send(raw){
      wire.push(raw)
      for(const other of sockets){
        if(other!==this&&this.url===other.url){
          const data=JSON.stringify({message:JSON.parse(raw)})
          queueMicrotask(()=>other.onmessage({data}))
        }
      }
    }
    close(){this.readyState=3;sockets.delete(this);this.onclose?.()}
  }
  function device(hash=''){
    const el={messages:new Element()},events={}
    const document={body:new Element(),createElement:()=>new Element(),getElementById:id=>el[id]??=new Element(),addEventListener(){}}
    const context={document,fetch,WebSocket:RelaySocket,RTCPeerConnection:StalledPeer,
      window:{crypto,addEventListener:(id,f)=>{events[id]=f}},navigator:{},history:{replaceState(){}},
      location:{hash,origin,pathname:'/'},crypto,TextEncoder,TextDecoder,AbortController,btoa,atob,
      requestAnimationFrame(){},cancelAnimationFrame(){},matchMedia:()=>({addEventListener(){}}),
      setTimeout,clearTimeout,setInterval,clearInterval}
    runInNewContext(js,context)
    return {el,mode:()=>document.body.dataset.mode,exit:events.pagehide,
      send(value){
        el.message.value=value
        el.message.oninput()
        el.composer.onsubmit({preventDefault(){}})
      }}
  }
  return {DB,wire,bodies,sockets,device}
}
test('stalled ICE offers a relay, requires two approvals and clears on pagehide',async t=>{
  const {device,DB,wire,bodies,sockets}=scenario()
  const host=device()
  t.after(host.exit)
  host.el.start.onclick()
  await until(()=>host.mode()==='wait')
  const hash=new URL(host.el.invite.value).hash
  const guest=device(hash)
  t.after(guest.exit)
  guest.el.start.onclick()
  await until(()=>!host.el.relay.hidden&&!guest.el.relay.hidden)
  assert.equal(sockets.size,0)
  guest.el.relay.onclick()
  await until(()=>DB.sqlite.prepare('SELECT route FROM pairing').get().route===2)
  assert.equal(sockets.size,0)
  host.el.relay.onclick()
  await until(()=>host.mode()==='live'&&guest.mode()==='live')
  assert.equal(sockets.size,2)
  assert.match(host.el.presence.textContent,/Encrypted relay/)
  const networkURLs=[...sockets].map(s=>s.url)
  assert.equal(networkURLs[0],networkURLs[1])
  assert.match(networkURLs[0],/^wss:\/\/itty\.ws\/c\/[\w-]{32}\?joinKey=[\w-]{32}$/)
  for(const fragment of hash.slice(6).split('.'))assert(!networkURLs[0].includes(fragment))
  const payload='Sample text ✓'
  host.send(payload)
  guest.send('Sample reply')
  for(const browser of [host,guest]){
    await until(()=>browser.el.messages.childElementCount===2&&browser.el.messages.items[0].items[1].items[0].textContent.includes('Delivered'))
  }
  assert.equal(guest.el.messages.items[1].items[0].textContent,payload)
  assert.equal(host.el.messages.items[1].items[0].textContent,'Sample reply')
  assert(wire.every(frame=>/^[a-zA-Z0-9_-]+$/.test(JSON.parse(frame))))
  assert(![...bodies,...wire].some(frame=>frame.includes('Sample')))
  assert.equal(DB.sqlite.prepare('SELECT COUNT(*) AS n FROM pairing').get().n,0)
  const extra=device(hash)
  await extra.el.start.onclick()
  assert.equal(extra.mode(),'done')
  assert.match(extra.el.description.textContent,/already claimed/)
  guest.exit()
  await until(()=>host.mode()==='done')
  for(const browser of [host,guest])assert.equal(browser.el.messages.childElementCount,0)
  assert.equal(sockets.size,0)
})

