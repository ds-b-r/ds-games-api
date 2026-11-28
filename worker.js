const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PATCH,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization,Sec-WebSocket-Protocol",
  "Access-Control-Max-Age": "86400"
};
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json",...cors,...headers}});
const enc=s=>new TextEncoder().encode(s);
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const unb64u=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
async function passwordHash(password,salt){const key=await crypto.subtle.importKey("raw",enc(password),"PBKDF2",false,["deriveBits"]);const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:180000,hash:"SHA-256"},key,256);return b64u(bits)}
async function sign(payload,secret){const head=b64u(enc(JSON.stringify({alg:"HS256",typ:"JWT"})));const body=b64u(enc(JSON.stringify(payload)));const data=head+"."+body;const key=await crypto.subtle.importKey("raw",enc(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);const sig=await crypto.subtle.sign("HMAC",key,enc(data));return data+"."+b64u(sig)}
async function verify(token,secret){try{const [h,p,s]=token.split(".");const key=await crypto.subtle.importKey("raw",enc(secret),{name:"HMAC",hash:"SHA-256"},false,["verify"]);if(!await crypto.subtle.verify("HMAC",key,unb64u(s),enc(h+"."+p)))return null;const v=JSON.parse(new TextDecoder().decode(unb64u(p)));if(v.exp<Date.now()/1000)return null;return v}catch{return null}}
const cleanUser=r=>({id:r.id,username:r.username,inviteCode:r.invite_code,avatar:r.avatar||null});
const getUser=async(env,id)=>env.DB.prepare("SELECT id,username,invite_code,avatar FROM users WHERE id=?").bind(id).first();
async function auth(req,env){const h=req.headers.get("Authorization")||"";const t=h.startsWith("Bearer ")?h.slice(7):"";return t?verify(t,env.JWT_SECRET):null}
function rand(n=16){const a=new Uint8Array(n);crypto.getRandomValues(a);return b64u(a)}
async function uniqueCode(env){for(let i=0;i<30;i++){const c=String(10000+crypto.getRandomValues(new Uint32Array(1))[0]%90000);const x=await env.DB.prepare("SELECT id FROM users WHERE invite_code=?").bind(c).first();if(!x)return c}throw new Error("Não foi possível gerar um código exclusivo. Tente novamente.")}
async function route(req,env){
 if(req.method==="OPTIONS")return new Response(null,{headers:cors});
 const u=new URL(req.url),p=u.pathname;
 if(p==="/api/health")return json({ok:true,service:"DS Games API"});
 if(p==="/api/auth/register"&&req.method==="POST"){
  const {username,password}=await req.json();if(!/^[A-Za-z0-9_]{3,18}$/.test(username||""))return json({error:"Username: use 3 a 18 letras, números ou _."},400);
  if(typeof password!=="string"||password.length<8||password.length>100)return json({error:"A senha precisa ter de 8 a 100 caracteres."},400);
  const exists=await env.DB.prepare("SELECT id FROM users WHERE lower(username)=lower(?)").bind(username).first();if(exists)return json({error:"Esse username já está em uso."},409);
  const id=rand(18),salt=crypto.getRandomValues(new Uint8Array(16)),hash=await passwordHash(password,salt),code=await uniqueCode(env);
  try{await env.DB.prepare("INSERT INTO users(id,username,password_hash,password_salt,invite_code,created_at) VALUES(?,?,?,?,?,?)").bind(id,username,hash,b64u(salt),code,Date.now()).run()}catch{return json({error:"Username ou código já utilizado. Tente novamente."},409)}
  const token=await sign({sub:id,exp:Math.floor(Date.now()/1000)+60*60*24*30},env.JWT_SECRET);return json({token,user:cleanUser({id,username,invite_code:code})},201);
 }
 if(p==="/api/auth/login"&&req.method==="POST"){
  const {username,password}=await req.json();const r=await env.DB.prepare("SELECT * FROM users WHERE lower(username)=lower(?)").bind(username||"").first();
  if(!r||await passwordHash(password||"",unb64u(r.password_salt))!==r.password_hash)return json({error:"Username ou senha incorretos."},401);
  const token=await sign({sub:r.id,exp:Math.floor(Date.now()/1000)+60*60*24*30},env.JWT_SECRET);return json({token,user:cleanUser(r)});
 }
 const wsPath=p.match(/^\/api\/rooms\/([A-Za-z0-9_-]+)\/ws$/);
 let claims;
 if(wsPath && req.headers.get("Upgrade")==="websocket"){
  const protocols=(req.headers.get("Sec-WebSocket-Protocol")||"").split(",").map(x=>x.trim());
  claims=protocols[1]?await verify(protocols[1],env.JWT_SECRET):null;
 }else claims=await auth(req,env);
 if(!claims)return json({error:"Faça login para usar esse recurso."},401);
 const me=await getUser(env,claims.sub);if(!me)return json({error:"Conta não encontrada."},401);
 if(p==="/api/auth/me"&&req.method==="GET")return json({user:cleanUser(me)});
 if(p==="/api/profile"&&req.method==="PATCH"){
  const b=await req.json();const username=(b.username||me.username).trim();
  if(!/^[A-Za-z0-9_]{3,18}$/.test(username))return json({error:"Username inválido (3–18 letras, números ou _)."},400);
  const clash=await env.DB.prepare("SELECT id FROM users WHERE lower(username)=lower(?) AND id<>?").bind(username,me.id).first();if(clash)return json({error:"Esse username já está em uso."},409);
  let avatar=b.avatar===undefined?me.avatar:b.avatar;if(avatar&&(!(typeof avatar==="string")||avatar.length>350000||!/^data:image\/(png|jpeg|webp|gif);base64,/.test(avatar)))return json({error:"Imagem inválida ou maior que 250 KB."},400);
  if(b.password!==undefined&&(typeof b.password!=="string"||b.password.length<8||b.password.length>100))return json({error:"A nova senha precisa ter de 8 a 100 caracteres."},400);
  if(b.password){const salt=crypto.getRandomValues(new Uint8Array(16)),hash=await passwordHash(b.password,salt);await env.DB.prepare("UPDATE users SET username=?,avatar=?,password_hash=?,password_salt=? WHERE id=?").bind(username,avatar,hash,b64u(salt),me.id).run()}
  else await env.DB.prepare("UPDATE users SET username=?,avatar=? WHERE id=?").bind(username,avatar,me.id).run();
  return json({user:cleanUser(await getUser(env,me.id))});
 }
 if(p==="/api/rooms/invite"&&req.method==="POST"){
  const {code}=await req.json();if(!/^\d{5}$/.test(code||""))return json({error:"Digite um código de 5 números."},400);
  const target=await env.DB.prepare("SELECT id,username,invite_code,avatar FROM users WHERE invite_code=?").bind(code).first();if(!target)return json({error:"Código não encontrado."},404);if(target.id===me.id)return json({error:"Você não pode convidar sua própria conta."},400);
  const existing=await env.DB.prepare("SELECT id FROM rooms WHERE status='pending' AND host_id=? AND guest_id=?").bind(me.id,target.id).first();if(existing)return json({error:"Você já enviou um convite para esse jogador."},409);
  const roomId=rand(18);await env.DB.prepare("INSERT INTO rooms(id,host_id,guest_id,status,created_at) VALUES(?,?,?,'pending',?)").bind(roomId,me.id,target.id,Date.now()).run();
  return json({roomId,target:cleanUser(target)},201);
 }
 if(p==="/api/rooms/invitations"&&req.method==="GET"){
  const {results=[]}=await env.DB.prepare("SELECT r.id,u.id AS uid,u.username,u.avatar FROM rooms r JOIN users u ON u.id=r.host_id WHERE r.guest_id=? AND r.status='pending' ORDER BY r.created_at DESC").bind(me.id).all();
  return json({invitations:results.map(x=>({roomId:x.id,from:{id:x.uid,username:x.username,avatar:x.avatar}}))});
 }
 const roomMatch=p.match(/^\/api\/rooms\/([A-Za-z0-9_-]+)(?:\/(accept|leave|ws))?$/);
 if(roomMatch){
  const roomId=roomMatch[1],action=roomMatch[2];const room=await env.DB.prepare("SELECT * FROM rooms WHERE id=? AND (host_id=? OR guest_id=?)").bind(roomId,me.id,me.id).first();if(!room)return json({error:"Sala não encontrada."},404);
  if(action==="accept"&&req.method==="POST"){
   if(room.guest_id!==me.id)return json({error:"Somente o convidado pode aceitar."},403);
   if(room.status!=="pending")return json({error:"Esse convite não está mais pendente."},409);
   await env.DB.prepare("UPDATE rooms SET status='active' WHERE id=?").bind(roomId).run();
   const peer=await getUser(env,room.host_id);return json({room:{id:roomId,status:"active",peer:cleanUser(peer)}});
  }
  if(action==="leave"&&req.method==="POST"){await env.DB.prepare("UPDATE rooms SET status='closed' WHERE id=?").bind(roomId).run();return json({ok:true})}
  if(!action&&req.method==="GET"){
   if(room.status!=="active")return json({room:{id:roomId,status:room.status}});
   const peer=await getUser(env,room.host_id===me.id?room.guest_id:room.host_id);return json({room:{id:roomId,status:room.status,peer:cleanUser(peer)}});
  }
  if(action==="ws"&&req.headers.get("Upgrade")==="websocket"){
   const protocols=(req.headers.get("Sec-WebSocket-Protocol")||"").split(",").map(x=>x.trim());const token=protocols[1];const wsClaims=token?await verify(token,env.JWT_SECRET):null;
   if(!wsClaims||wsClaims.sub!==me.id)return json({error:"Sessão inválida."},401);
   if(room.status!=="active")return json({error:"A sala ainda não foi aceita."},409);
   const id=env.ROOMS.idFromName(roomId),stub=env.ROOMS.get(id);
   const headers=new Headers(req.headers);headers.set("X-DS-User",me.id);headers.set("Sec-WebSocket-Protocol","ds-game");
   return stub.fetch(new Request(req,{headers}));
  }
 }
 return json({error:"Rota não encontrada."},404);
}
export default {async fetch(req,env){try{return await route(req,env)}catch(e){return json({error:"Erro interno. Verifique a configuração do Worker."},500)}}};

export class RoomSignal {
 constructor(state,env){this.state=state;this.env=env;this.sessions=new Map()}
 async fetch(req){
  if(req.headers.get("Upgrade")!=="websocket")return new Response("WebSocket only",{status:426});
  const pair=new WebSocketPair(),client=pair[0],server=pair[1],uid=req.headers.get("X-DS-User");
  server.accept();this.sessions.set(uid,server);
  server.send(JSON.stringify({type:"peer-ready"}));
  for(const [other,ws] of this.sessions)if(other!==uid)try{ws.send(JSON.stringify({type:"peer-ready"}))}catch{}
  server.addEventListener("message",ev=>{
   if(typeof ev.data!=="string"||ev.data.length>30000)return;
   let msg;try{msg=JSON.parse(ev.data)}catch{return}
   if(!["offer","answer","ice"].includes(msg.type))return;
   for(const [other,ws] of this.sessions)if(other!==uid)try{ws.send(JSON.stringify(msg))}catch{}
  });
  const close=()=>{this.sessions.delete(uid);for(const ws of this.sessions.values())try{ws.send(JSON.stringify({type:"peer-left"}))}catch{}};
  server.addEventListener("close",close);server.addEventListener("error",close);
  return new Response(null,{status:101,webSocket:client,headers:{"Sec-WebSocket-Protocol":"ds-game"}});
 }
}
