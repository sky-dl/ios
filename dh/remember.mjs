const encode=new TextEncoder(),decode=new TextDecoder();
function browserStore(){
 let opening;
 function database(){return opening??=new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error('本浏览器授权存储暂不可用')),5000),request=indexedDB.open('sky-dh-access',1);
  request.onupgradeneeded=()=>{if(!request.result.objectStoreNames.contains('access'))request.result.createObjectStore('access');};
  request.onsuccess=()=>{clearTimeout(timer);const db=request.result;db.onversionchange=()=>{db.close();opening=undefined;};resolve(db);};
  request.onerror=()=>{clearTimeout(timer);opening=undefined;reject(request.error);};
  request.onblocked=()=>{clearTimeout(timer);opening=undefined;reject(Error('请关闭本页面的其他旧标签页后重试'));};
 });}
 async function operation(mode,run){const db=await database();return new Promise((resolve,reject)=>{const tx=db.transaction('access',mode),request=run(tx.objectStore('access'));let value;request.onsuccess=()=>{value=request.result;};tx.oncomplete=()=>resolve(value);tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error);});}
 return {get:()=>operation('readonly',s=>s.get('remembered')),set:value=>operation('readwrite',s=>s.put(value,'remembered')),clear:()=>operation('readwrite',s=>s.delete('remembered'))};
}
export function rememberedAccess(storage=browserStore()){
 return {
  async save(repository,password){
   const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   const iv=crypto.getRandomValues(new Uint8Array(12));
   const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encode.encode('sky-dh-remember-v1:'+repository)},key,encode.encode(password));
   await storage.set({repository,key,iv,data});
  },
  async restore(repository){
   const record=await storage.get();if(!record||record.repository!==repository)return null;
   return decode.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:record.iv,additionalData:encode.encode('sky-dh-remember-v1:'+repository)},record.key,record.data));
  },
  forget:()=>storage.clear(),
 };
}
