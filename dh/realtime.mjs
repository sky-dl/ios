const encode=new TextEncoder();
export async function loginReadToken(key,id){const raw=new Uint8Array(await crypto.subtle.exportKey('raw',key)),suffix=encode.encode('\0'+id+'\0login-live'),joined=new Uint8Array(raw.length+suffix.length);joined.set(raw);joined.set(suffix,raw.length);return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',joined)))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');}
export async function sendLiveCommand(url,key,id,box){
 if(!url)return false;try{const token=await loginReadToken(key,id),r=await fetch(new URL('/room/'+id+'/command',url),{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(box),signal:AbortSignal.timeout(3000)});return r.ok;}catch{return false;}
}
export function connectLoginRealtime({url,key,id,onProgress,onResult,open}){
 let socket,stopped=false,retry,heartbeat,connected=false,attempt=0;
 async function start(){
  if(stopped||!url)return;
  try{const token=await loginReadToken(key,id),target=new URL('/room/'+id+'/stream',url);target.protocol='wss:';
   socket=new WebSocket(target.href,['sky-dh-live-v1','cap.'+token]);
   socket.onopen=()=>{connected=true;attempt=0;heartbeat=setInterval(()=>{if(socket.readyState===WebSocket.OPEN)socket.send('ping');},15000);};
   socket.onmessage=async event=>{if(stopped||event.data==='pong')return;try{const value=JSON.parse(event.data);if(value.type==='snapshot'){if(value.progress)onProgress(await open(value.progress,key,id));if(value.result)onResult(await open(value.result,key,id,'result'));}else if(value.type==='progress')onProgress(await open(value.box,key,id));else if(value.type==='result')onResult(await open(value.box,key,id,'result'));}catch{}};
   socket.onclose=()=>{connected=false;clearInterval(heartbeat);if(!stopped)retry=setTimeout(start,Math.min(15000,1500*2**Math.min(attempt++,3)));};
   socket.onerror=()=>socket.close();
  }catch{if(!stopped)retry=setTimeout(start,5000);}
 }
 void start();return {get connected(){return connected;},close(){stopped=true;clearTimeout(retry);clearInterval(heartbeat);socket?.close();}};
}
