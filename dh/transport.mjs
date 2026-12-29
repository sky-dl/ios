import {sendLiveCommand} from './realtime.mjs';
const encoder=new TextEncoder(),decoder=new TextDecoder();
export const encode64=bytes=>{let text='';for(const b of new Uint8Array(bytes))text+=String.fromCharCode(b);return btoa(text);};
export const decode64=text=>Uint8Array.from(atob(text.replace(/\s/g,'')),x=>x.charCodeAt(0));
export async function unlockAuthorization(password,box){
 if(box?.v!==1||box.iterations<100000||box.iterations>2000000)throw Error('页面授权配置无效');
 const material=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveKey']);
 const key=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations:box.iterations,salt:decode64(box.salt)},material,{name:'AES-GCM',length:256},false,['decrypt']);
 try{return decoder.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode64(box.iv),additionalData:encoder.encode('sky-dh-authorization:v1')},key,decode64(box.data)));}
 catch{throw Error('入口密码错误，或页面授权配置已更新');}
}
export function createGitHubClient(repository,token,request=fetch){
 const cached=new Map();
 return async function api(path,method='GET',body){
  const previous=cached.get(path);
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),20000);let r;
  try{r=await request('https://api.github.com/repos/'+repository+path,{method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',...(body?{'Content-Type':'application/json'}:{}),...(method==='GET'&&previous?.etag?{'If-None-Match':previous.etag}:{})},...(body?{body:JSON.stringify(body)}:{}),cache:'no-store',signal:controller.signal});}
  catch{throw Object.assign(Error(method==='GET'?'结果查询暂时无法连接，后台任务仍在继续':'提交状态暂未确认，请勿重复提交'),{retryable:method==='GET',requestUncertain:method!=='GET'});}
  finally{clearTimeout(timer);}
  if(r.status===304)return previous?.value;
  if(r.status===404)return null;
  if(!r.ok)throw Object.assign(Error(`授权请求失败（HTTP ${r.status}）`),{status:r.status,retryable:[429,502,503,504].includes(r.status)});
  const value=r.status===204?{}:await r.json();
  if(method==='GET')cached.set(path,{value,etag:r.headers.get('ETag')});else cached.delete(path);
  return value;
 };
}
export async function encryptLogin(input,publicKey){
 const sessionKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
 const iv=crypto.getRandomValues(new Uint8Array(12)),key=await crypto.subtle.importKey('jwk',publicKey,{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
 const raw=encoder.encode(JSON.stringify(input));if(raw.length>45000)throw Error('登录 JSON 过大，请移除历史日志后提交');
 const wrapped=await crypto.subtle.encrypt({name:'RSA-OAEP'},key,await crypto.subtle.exportKey('raw',sessionKey));
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},sessionKey,raw);
 return {sessionKey,envelope:{request_id:input.requestId,key:encode64(wrapped),iv:encode64(iv),data:encode64(data)}};
}
export async function openProgress(box,key,id,direction='progress'){
 return JSON.parse(decoder.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:decode64(box.iv),additionalData:encoder.encode('dh:'+direction+':'+id)},key,decode64(box.data))));
}
export async function sendCommand(api,key,id,value,realtimeUrl){
 const commandId=crypto.randomUUID(),iv=crypto.getRandomValues(new Uint8Array(12));
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode('dh:command:'+id+':'+commandId)},key,encoder.encode(JSON.stringify({...value,requestId:id,commandId})));
 const box={commandId,iv:encode64(iv),data:encode64(data)};
 if(await sendLiveCommand(realtimeUrl,key,id,box))return;
 const path='/contents/account-pages/inbox/'+id+'.json';
 for(let attempt=0;attempt<4;attempt++){
  const old=await api(path);
  try{return await api(path,'PUT',{message:'Submit encrypted login confirmation',content:encode64(encoder.encode(JSON.stringify(box))),branch:'main',...(old?.sha?{sha:old.sha}:{})});}
  catch(error){if(error.status!==409||attempt===3)throw error;}
 }
}
export function contentJson(file){return JSON.parse(decoder.decode(decode64(file.content)));}
