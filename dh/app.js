const $=id=>document.getElementById(id),config=await(await fetch('config.json',{cache:'no-store'})).json();
let token='',busy=false;
const message=(text,error=false)=>{$('status').textContent=text;$('status').dataset.error=String(error);};
async function api(path,method='GET',body){
 const r=await fetch('https://api.github.com/repos/'+config.repository+path,{method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{}),cache:'no-store'});
 if(r.status===404)return null;
 if(!r.ok)throw Error(`GitHub 请求失败（HTTP ${r.status}），请检查私有仓库和工作流权限。`);
 return r.status===204?{}:r.json();
}
$('connect').addEventListener('click',async()=>{
 const button=$('connect');button.disabled=true;token=$('github-token').value.trim();
 try{const repo=await api('');if(!repo?.private)throw Error('无法访问指定私有仓库');$('github-token').value='';$('github-status').textContent='已连接私有仓库；授权只保留在当前页面。';$('authorization').open=false;$('submit').disabled=false;message('可以登录');}
 catch(e){token='';message(e.message,true);}finally{button.disabled=false;}
});
$('provider').addEventListener('change',()=>{const other=['json','intl-key'].includes($('provider').value);$('password-fields').hidden=other;$('credential-field').hidden=!other;});
const base64=bytes=>{let out='';for(const b of new Uint8Array(bytes))out+=String.fromCharCode(b);return btoa(out);};
async function encrypt(input){
 const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt']);
 const iv=crypto.getRandomValues(new Uint8Array(12)),publicKey=await crypto.subtle.importKey('jwk',config.publicKey,{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
 const secret=await crypto.subtle.exportKey('raw',key),wrapped=await crypto.subtle.encrypt({name:'RSA-OAEP'},publicKey,secret);
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(JSON.stringify(input)));
 return {request_id:input.requestId,key:base64(wrapped),iv:base64(iv),data:base64(data)};
}
$('login').addEventListener('submit',async event=>{
 event.preventDefault();if(busy||!token)return;busy=true;$('submit').disabled=true;$('result').hidden=true;
 try{
  const provider=$('provider').value,requestId=crypto.randomUUID();
  const input={requestId,provider,server:provider==='intl-key'?'International':'China',account:$('account').value.trim(),password:$('password').value,mode:provider==='intl-key'?'key':'password',credential:$('credential').value.trim()};
  if(provider==='intl-key')input.provider='international';
  if(provider==='json'){JSON.parse(input.credential);delete input.account;delete input.password;}
  else if(provider!=='intl-key'&&(!input.account||!input.password))throw Error('请填写账号和密码');
  const envelope=await encrypt(input);message('正在提交私有工作流…');
  const submitted=await api('/actions/workflows/'+config.workflow+'/dispatches','POST',{ref:'main',inputs:{workflow:'dh-login',inputs_json:JSON.stringify(envelope),site_url:location.origin+location.pathname}});
  if(submitted===null)throw Error('未找到登录工作流，请检查授权范围');
  $('password').value='';$('credential').value='';
  const deadline=Date.now()+15*60*1000;message('工作流已提交，正在登录并保存凭据…');
  while(Date.now()<deadline){
   await new Promise(r=>setTimeout(r,5000));
   const file=await api('/contents/account-pages/results/'+requestId+'.json');
   if(!file)continue;
   const value=JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(file.content.replace(/\s/g,'')),c=>c.charCodeAt(0))));
   if(value.error)throw Error(`${value.error}${value.stage?' · '+value.stage:''}${value.upstreamStatus?' · HTTP '+value.upstreamStatus:''}`);
   if(!value.aid||!value.create_time)throw Error('登录结果缺少 AID 或创建时间');
   $('aid').textContent=String(value.aid);$('created').textContent=new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).format(new Date(Number(value.create_time)*1000))+'（北京时间）';$('result').hidden=false;message('登录完成，凭据已加密保存');return;
  }
  throw Error('等待工作流结果超时，请先检查该次运行，避免重复提交。');
 }catch(e){message(e.message||'登录失败',true);}finally{busy=false;$('submit').disabled=!token;}
});
