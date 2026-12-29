import {connectLoginRealtime} from './realtime.mjs';
import {channels,modeNames,oauthTypes,normalizeLoginInput} from './channels.mjs?v=20261229-vivo-sub1';
import {normalizeVivoSubName} from './vivo-subaccount.mjs';
import {unlockAuthorization,createGitHubClient,encryptLogin,openProgress,sendCommand,contentJson} from './transport.mjs';
import {channelScope,cancelWhenClosing} from './channel-view.mjs?v=20261229-vivo-sub1';
import {rememberedAccess} from './remember.mjs?v=2';
const $=id=>document.getElementById(id),form=$('login');
let config,client,entryPassword='';
const tasks=new Set();
const remembered=rememberedAccess();
function currentScope(){return channelScope({provider:$('provider').value,mode:$('mode').value,platform:form.elements.namedItem('platform').value,vivoSubName:$('vivo-sub-name').value});}
function refreshChannel(){
 closeResponses();
 for(const name of ['account','password','credential','token','playerId','vivoSubName'])form.elements.namedItem(name).value='';
 $('vivo-sub-name').setCustomValidity('');
 message(client?'请选择当前渠道的登录方式':'等待解锁');
}
function closeResponses(){
 for(const task of [...tasks]){if(task.closed)continue;if(cancelWhenClosing(task))task.cancel();else task.closeView();}
}
const message=(text,error=false)=>{$('status').textContent=text;$('status').dataset.error=String(error);};
const option=(value,text)=>{const o=document.createElement('option');o.value=value;o.textContent=text;return o;};
$('provider').replaceChildren(...channels.map(x=>option(x.id,x.name)));
$('oauth-type').replaceChildren(...oauthTypes.map(x=>option(x,x)));
function layout(){
 const p=channels.find(x=>x.id===$('provider').value),mode=$('mode').value;
 $('account-field').hidden=!['password','sms'].includes(mode);$('password-field').hidden=mode!=='password';
 $('credential-field').hidden=!['json','key'].includes(mode);$('oauth-fields').hidden=mode!=='oauth';$('platform-field').hidden=!p?.ios||mode==='json';
 $('vivo-sub-field').hidden=p?.id!=='vivo';$('vivo-sub-name').disabled=p?.id!=='vivo';
 $('account-label').textContent=mode==='sms'?'手机号':'账号';
 $('provider-note').textContent=p.note||'';$('provider-note').hidden=!p.note;
 $('submit').textContent=mode==='qr'?'生成二维码 / 授权页':mode==='sms'?'获取短信验证码':mode==='guest'?'创建游客并保存':'登录并保存';
}
function selectProvider(){const old=$('mode').value,modes=channels.find(x=>x.id===$('provider').value).modes;$('mode').replaceChildren(...modes.map(x=>option(x,modeNames[x])));if(modes.includes(old))$('mode').value=old;layout();}
$('provider').addEventListener('change',()=>{selectProvider();refreshChannel();});$('mode').addEventListener('change',()=>{layout();refreshChannel();});form.elements.namedItem('platform').addEventListener('change',refreshChannel);selectProvider();
const subName=$('vivo-sub-name');
subName.addEventListener('beforeinput',event=>{
 if(event.isComposing||!event.data)return;
 const next=subName.value.slice(0,subName.selectionStart)+event.data+subName.value.slice(subName.selectionEnd);
 if(/[\s\p{Cc}\p{Cf}]/u.test(event.data)||Array.from(next).length>10)event.preventDefault();
});
subName.addEventListener('paste',event=>{
 const text=event.clipboardData?.getData('text')||'';
 if(/[\s\p{Cc}\p{Cf}]/u.test(text)){
  event.preventDefault();message('小号昵称不能包含空格、回车或不可见控制字符',true);
 }
});
subName.addEventListener('input',()=>{
 try{normalizeVivoSubName(subName.value);subName.setCustomValidity('');}catch(error){subName.setCustomValidity(error.message);}
 closeResponses();
});
try{config=await(await fetch('config.json',{cache:'no-store'})).json();}catch{message('页面配置加载失败，请刷新重试',true);}
async function connectPassword(password,save=true){
 const token=await unlockAuthorization(password,config.authorization),candidate=createGitHubClient(config.repository,token);
 // Restoring a locally verified authorization must not depend on a new network
 // request. Expired repository permissions remain errors on the actual request.
 if(save){const repository=await candidate('');if(!repository?.private)throw Error('无法访问指定私有仓库，授权可能已经失效');}
 client=candidate;entryPassword=password;$('entry-password').value='';$('authorization').open=false;$('authorization').hidden=true;$('logout').hidden=false;$('submit').disabled=false;
 if(save)try{await remembered.save(config.repository,password);void navigator.storage?.persist?.().catch(()=>{});}catch{message('已解锁，但本浏览器未能保存授权，下次打开需重新解锁',true);return;}
 message('请选择渠道并提交表单');
}
if(config){message('正在恢复本浏览器授权…');try{const stored=await remembered.restore(config.repository);if(stored)await connectPassword(stored,false);else message('请输入入口密码解锁');}catch{message('本浏览器保存的入口授权无法恢复，请重新解锁',true);}}
$('access-form').addEventListener('submit',async event=>{
 event.preventDefault();const button=$('connect');button.disabled=true;
 try{
  await connectPassword($('entry-password').value);
 }catch(error){message(error.message||'解锁失败',true);}finally{button.disabled=false;}
});
$('logout').addEventListener('click',async()=>{
 for(const task of [...tasks]){if(task.active)task.cancel();else task.node.remove();}tasks.clear();client=null;entryPassword='';$('submit').disabled=true;$('authorization').hidden=false;$('authorization').open=true;$('logout').hidden=true;
 try{await remembered.forget();message('已退出并清除本机授权，CF 中的账号凭据仍保留');}catch{message('本机授权清除未完成，请清理此站点的浏览器数据',true);}
});
function createTask(input){
 const node=$('task-template').content.firstElementChild.cloneNode(true);$('tasks').replaceChildren(node);
 node.querySelector('.task-title').textContent=channels.find(x=>x.id===input.provider).name+(input.server==='China'?' · '+(input.platform==='ios'?'苹果（ios）':'安卓（ad）'):'')+' · '+modeNames[input.mode];
 const state=node.querySelector('.task-status'),confirm=node.querySelector('.confirmation'),cancel=node.querySelector('.cancel-button');
 let timer;const task={node,key:null,id:input.requestId,api:client,active:true,closed:false,confirm,fields:[],expiresAt:0,lastSha:'',scope:channelScope(input),stage:'queued',dispatching:false,cancelRequested:false,cancelSent:false};
 tasks.add(task);node.hidden=task.scope!==currentScope();cancel.hidden=false;
 const startedAt=Date.now();task.text='';task.message=(text,error=false)=>{if(task.closed)return;task.text=text;state.textContent=text;state.dataset.error=String(error);};
 task.closeView=()=>{task.closed=true;clearInterval(timer);node.querySelector('.qr-image').removeAttribute('src');for(const field of confirm.querySelectorAll('input,textarea'))field.value='';node.remove();if(!task.active)tasks.delete(task);};
 task.finish=()=>{task.active=false;task.live?.close();clearInterval(timer);confirm.hidden=true;cancel.hidden=true;node.querySelector('.qr-panel').hidden=true;const sms=node.querySelector('.manual-sms');if(sms)sms.hidden=true;if(task.closed)tasks.delete(task);};
 task.sendCancellation=async()=>{if(!task.key||!task.dispatching||task.cancelSent)return;task.cancelSent=true;try{await sendCommand(task.api,task.key,task.id,{type:'cancel'},config.realtimeUrl);}catch(error){if(!task.closed&&currentScope()===task.scope)message('取消请求未能确认：'+error.message,true);}};
 task.cancel=()=>{if(task.cancelRequested)return;task.cancelRequested=true;task.finish();task.closeView();tasks.delete(task);void task.sendCancellation();};
 task.progress=value=>{
  if(!task.active)return;task.stage=value.status;if(task.closed)return;
  task.message(value.message||({preparing:'正在准备登录…',game_login:'正在完成游戏登录…',saving:'正在加密保存凭据…'}[value.status]||'等待渠道确认…'));
  const image=node.querySelector('.qr-image'),link=node.querySelector('.authorization-link');
  if(value.qrImage?.startsWith('data:image/')){image.src=value.qrImage;image.hidden=false;}else image.hidden=true;
  let url;try{url=new URL(value.authorizationUrl);}catch{}
  if(url?.protocol==='https:'&&!url.username&&!url.password){link.href=url.href;link.hidden=false;}else link.hidden=true;
  node.querySelector('.qr-panel').hidden=image.hidden&&link.hidden;
  const sms=node.querySelector('.manual-sms'),number=String(value.manualSms?.number||''),content=String(value.manualSms?.content||'');
  if(sms){sms.hidden=!/^\+?\d{5,20}$/.test(number)||!content||content.length>160;if(!sms.hidden){sms.querySelector('.sms-number').textContent=number;sms.querySelector('.sms-content').textContent=content;sms.querySelector('a').href='sms:'+number+'?body='+encodeURIComponent(content);}}
  task.expiresAt=Number(value.expiresAt)||0;
  task.fields=(value.fields||[]).filter(x=>['code','callback','refreshToken','loginToken'].includes(x));
  for(const label of confirm.querySelectorAll('[data-field]'))label.hidden=!task.fields.includes(label.dataset.field);
  confirm.hidden=!task.fields.length&&value.status!=='verification';
  confirm.querySelector('.confirm-button').textContent=task.fields.includes('code')?'提交验证码':task.fields.includes('callback')?'提交授权结果':'完成验证，继续';
  cancel.hidden=!['qr','pending','scanned','verification','code'].includes(value.status);
 };
 timer=setInterval(()=>{node.querySelector('.qr-expiry').textContent=task.expiresAt?'剩余 '+Math.max(0,Math.ceil((task.expiresAt-Date.now())/1000))+' 秒':'';if(task.active&&task.text)state.textContent=task.text+' · 已等待 '+Math.floor((Date.now()-startedAt)/1000)+' 秒';},1000);
 confirm.addEventListener('submit',async event=>{
  event.preventDefault();if(!task.active)return;const button=confirm.querySelector('button');button.disabled=true;
  try{
   const values=Object.fromEntries(new FormData(confirm));
   const type=task.fields.includes('code')?'code':task.fields.includes('callback')?'callback':'continue';
   if(type==='code'&&!String(values.code||'').trim())throw Error('请输入验证码');
   if(type==='callback'&&!String(values.callback||'').trim())throw Error('请输入授权回调');
   if(type==='continue'&&task.fields.includes('loginToken'))values.loginToken=String(values.loginToken||'');
   await sendCommand(task.api,task.key,task.id,{type,...values},config.realtimeUrl);
   for(const field of confirm.querySelectorAll('input,textarea'))field.value='';task.message('已提交，等待渠道确认…');
  }catch(error){task.message(error.message||'确认提交失败',true);}finally{button.disabled=false;}
 });
 cancel.addEventListener('click',task.cancel);
 return task;
}
function renderLoginResult(task,value){
 if(!task.active)return;task.finish();
    if(value.error){if(value.stage==='cancelled'){task.node.remove();tasks.delete(task);return;}task.message(value.error+(value.stage?' · '+value.stage:'')+(value.protocolCode?' · '+value.protocolCode:'')+(value.upstreamStatus?' · HTTP '+value.upstreamStatus:'')+(value.message?'\n'+value.message:''),true);return;}
    if(!value.aid)throw Error('登录结果缺少 AID');
    task.node.querySelector('.result-aid').textContent=String(value.aid);
    task.node.querySelector('.result-created').textContent=value.create_time?new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).format(new Date(Number(value.create_time)*1000))+'（北京时间）':'服务器未返回';
    task.node.querySelector('.task-result').hidden=false;task.message('登录完成，凭据已加密保存');return;
   }
async function monitor(task){
 task.live=connectLoginRealtime({url:config.realtimeUrl,key:task.key,id:task.id,open:openProgress,onProgress:value=>task.progress(value),onResult:value=>renderLoginResult(task,value)});
 const deadline=Date.now()+30*60000;
 try{
  while(task.active&&Date.now()<deadline){
   await new Promise(r=>setTimeout(r,task.live?.connected?12000:2000));
   if(!task.active)return;
   let result,progress;try{[result,progress]=await Promise.all([task.api('/contents/account-pages/results/'+task.id+'.json'),task.api('/contents/account-pages/progress/'+task.id+'.json')]);}
   catch(error){if(error.retryable){if(task.active)task.message(error.message);continue;}throw error;}
   if(!task.active)return;
   if(result){renderLoginResult(task,contentJson(result));return;}
   if(progress&&progress.sha!==task.lastSha){task.lastSha=progress.sha;task.progress(await openProgress(contentJson(progress),task.key,task.id));}
  }
  if(task.active)throw Error('等待工作流结果超时，请先检查本次运行，避免重复提交。');
 }catch(error){task.finish();task.message(error.message||'任务状态读取失败',true);}
}
form.addEventListener('submit',async event=>{
 event.preventDefault();if(!client)return;const button=$('submit');button.disabled=true;let task;
 closeResponses();
 try{
  const raw=Object.fromEntries(new FormData(form));
  const input=normalizeLoginInput({...raw,requestId:crypto.randomUUID(),entryPassword});
  task=createTask(input);task.message('正在加密提交表单…');
  const encrypted=await encryptLogin(input,config.publicKey);task.key=encrypted.sessionKey;
  if(task.cancelRequested)return;
  task.dispatching=true;
  const result=await task.api('/actions/workflows/'+config.workflow+'/dispatches','POST',{ref:'main',inputs:{workflow:'dh-login',inputs_json:JSON.stringify(encrypted.envelope),site_url:location.origin+location.pathname}});
  if(result===null)throw Error('工作流不存在或授权范围不足');
  for(const name of ['password','credential','token'])form.elements.namedItem(name).value='';
  if(task.cancelRequested){await task.sendCancellation();return;}
  task.message('工作流已提交，等待启动…');void monitor(task);message('已提交，可继续添加其他账号');
 }catch(error){if(task&&error.requestUncertain&&!task.cancelRequested){task.message(error.message);void monitor(task);}else if(task){task.finish();task.message(error.message,true);}else message(error.message,true);}finally{button.disabled=!client;}
});
