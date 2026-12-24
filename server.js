const http=require('http'),fs=require('fs'),crypto=require('crypto'),{WebSocketServer}=require('ws');
const env=n=>(process.env[n]||'').trim().replace(/^["']+|["']+$/g,'').trim();
const ID=env('DISCORD_CLIENT_ID'),SECRET=env('DISCORD_CLIENT_SECRET'),BASE_URL=env('BASE_URL'),PORT=process.env.PORT||3000;
if(!ID||!SECRET||!BASE_URL){console.error('Set DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET and BASE_URL');process.exit(1)}
const base=BASE_URL.replace(/\/$/,''),redirect=base+'/auth/discord/callback',secure=base.startsWith('https')?'; Secure':'';
const sign=v=>crypto.createHmac('sha256',SECRET).update(v).digest('base64url');
const cookies=req=>Object.fromEntries((req.headers.cookie||'').split(';').map(c=>c.trim().split('=')));
const cookie=(n,v,age)=>`${n}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure}`;
const clean=r=>String(r||'').replace(/[^\w-]/g,'').slice(0,24)||'main';
function user(req){
  const [data,sig]=(cookies(req).s||'').split('.');
  if(!data||sig!==sign(data))return null;
  const u=JSON.parse(Buffer.from(data,'base64url'));return u.exp>Date.now()?u:null;
}
const server=http.createServer(async(req,res)=>{
  try{
    const url=new URL(req.url,base);
    if(url.pathname==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(fs.readFileSync(__dirname+'/index.html'))}
    if(url.pathname==='/me'){const u=user(req);res.writeHead(u?200:401);return res.end(u?u.name:'')}
    if(url.pathname==='/login'){
      const state=crypto.randomBytes(16).toString('hex')+'.'+clean(url.searchParams.get('room'));
      res.writeHead(302,{'Set-Cookie':cookie('st',state,600),Location:'https://discord.com/oauth2/authorize?'+new URLSearchParams({client_id:ID,response_type:'code',redirect_uri:redirect,scope:'identify',state})});
      return res.end();
    }
    if(url.pathname==='/auth/discord/callback'){
      const state=url.searchParams.get('state'),code=url.searchParams.get('code');
      if(!code||!state||state!==cookies(req).st){res.writeHead(400);return res.end('Login failed. Go back and try again.')}
      const tr=await fetch('https://discord.com/api/oauth2/token',{method:'POST',body:new URLSearchParams({client_id:ID,client_secret:SECRET,grant_type:'authorization_code',code,redirect_uri:redirect})});
      const t=await tr.json().catch(()=>({}));
      if(!t.access_token){
        const why='Discord login failed. Status '+tr.status+': '+(t.error||t.message||'no reason given')+' '+(t.error_description||'');
        console.error(why);res.writeHead(401,{'Content-Type':'text/plain; charset=utf-8'});return res.end(why);
      }
      const me=await(await fetch('https://discord.com/api/users/@me',{headers:{Authorization:'Bearer '+t.access_token}})).json();
      if(!me.id){res.writeHead(401,{'Content-Type':'text/plain'});return res.end('Discord login failed.')}
      const data=Buffer.from(JSON.stringify({id:me.id,name:me.username,exp:Date.now()+6048e5})).toString('base64url');
      res.writeHead(302,{'Set-Cookie':cookie('s',data+'.'+sign(data),604800),Location:'/?room='+clean(state.split('.')[1])});
      return res.end();
    }
    res.writeHead(404);res.end('Not found');
  }catch(e){console.error(e.message);res.writeHead(500);res.end('Server error')}
});
const wss=new WebSocketServer({noServer:true,maxPayload:65536}),rooms=new Map();
server.on('upgrade',(req,sock,head)=>{
  if(!user(req)||req.headers.origin!==new URL(base).origin)return sock.destroy();
  wss.handleUpgrade(req,sock,head,ws=>{
    const name=clean(new URL(req.url,base).searchParams.get('room'));
    const room=rooms.get(name)||new Map();rooms.set(name,room);
    const id=crypto.randomBytes(8).toString('hex');
    const send=m=>{const s=JSON.stringify(m);room.forEach((p,w)=>w!==ws&&w.readyState===1&&w.send(s))};
    ws.send(JSON.stringify({me:id,peers:[...room.values()]}));
    room.set(ws,{peer:id,presence:{}});
    ws.on('message',d=>{try{const patch=JSON.parse(d);Object.assign(room.get(ws).presence,patch);send({peer:id,patch})}catch{}});
    ws.on('error',()=>{});
    ws.on('close',()=>{room.delete(ws);send({left:id});if(!room.size)rooms.delete(name)});
  });
});
server.listen(PORT,()=>console.log('Running on port '+PORT));
