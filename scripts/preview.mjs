import {createServer} from 'node:http'
import app from '../worker/index.js'
import {localDB} from './local-db.mjs'
const env={DB:localDB()}
const arg=name=>process.argv[process.argv.indexOf(name)+1]
const port=Number(process.env.PORT||(process.argv.includes('--port')&&arg('--port'))||5173)
const host=process.env.HOST||(process.argv.includes('--host')&&arg('--host'))||'127.0.0.1'
createServer(async(req,res)=>{
  try{
    const opt={method:req.method,headers:req.headers}
    if(req.method==='POST'){opt.body=req;opt.duplex='half'}
    const r=await app.fetch(new Request('http://'+req.headers.host+req.url,opt),env)
    res.writeHead(r.status,Object.fromEntries(r.headers))
    res.end(Buffer.from(await r.arrayBuffer()))
  }catch{res.writeHead(500);res.end()}
}).listen(port,host,()=>console.log('Socket Chat local preview ready on '+host+' port '+port))
