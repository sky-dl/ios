import {normalizeVivoSubName} from './vivo-subaccount.mjs';
export const channels=[
 {id:'netease',name:'网易',server:'China',modes:['password','sms','qr','json'],ios:true},
 {id:'vivo',name:'vivo',server:'China',modes:['password','sms','qr','json']},
 {id:'huawei',name:'华为',server:'China',modes:['qr','json']},
 {id:'m4399',name:'4399',server:'China',modes:['password','qr','json']},
 {id:'myapp_qq',name:'应用宝 QQ',server:'China',modes:['qr','json']},
 {id:'myapp_wx',name:'应用宝微信',server:'China',modes:['qr','json']},
 {id:'honor',name:'荣耀',server:'China',modes:['qr','json']},
 {id:'uc',name:'九游 UC',server:'China',modes:['qr','json']},
 {id:'bilibili',name:'哔哩哔哩',server:'China',modes:['password','sms','qr','json'],note:'游戏侧证书尚未补齐，授权成功后仍可能无法完成游戏登录。'},
 {id:'xiaomi',name:'小米',server:'China',modes:['json'],note:'使用该渠道正常登录后导出的凭据。'},
 {id:'oppo',name:'OPPO',server:'China',modes:['json'],note:'使用该渠道正常登录后导出的凭据。'},
 {id:'international',name:'国际服',server:'International',modes:['key','oauth','guest','json']},
 {id:'json',name:'其他渠道 / 自动识别 JSON',server:'China',modes:['json']},
];
export const modeNames={password:'账号密码',sms:'手机短信',qr:'扫码 / 官方网页授权',json:'登录凭据 JSON',key:'登录密钥',oauth:'OAuth 授权结果',guest:'创建游客账号'};
export const oauthTypes=['Google','Apple','Facebook','Steam','Nintendo','Sony','Huawei'];
export function normalizeLoginInput(raw){
 const provider=String(raw.provider||''),entry=channels.find(x=>x.id===provider);
 if(!entry)throw Error('请选择支持的渠道');
 const mode=String(raw.mode||entry.modes[0]);if(!entry.modes.includes(mode))throw Error('该渠道不支持所选登录方式');
 const input={...raw,provider,mode,server:entry.server,platform:entry.ios&&raw.platform==='ios'?'ios':'ad'};
 if(provider==='vivo')input.vivoSubName=normalizeVivoSubName(raw.vivoSubName);else delete input.vivoSubName;
 if(mode==='password'&&(!String(raw.account||'').trim()||typeof raw.password!=='string'||!raw.password))throw Error('请填写账号和密码');
 if(mode==='sms'&&!String(raw.account||'').trim())throw Error('请填写手机号');
 if(mode==='password'||mode==='sms')input.account=String(raw.account).trim();
 if(mode!=='password')delete input.password;
 if(!['password','sms'].includes(mode))delete input.account;
 if(!['json','key'].includes(mode))delete input.credential;
 if(mode!=='oauth'){delete input.token;delete input.authType;delete input.playerId;}
 if(mode==='json'){
  const value=typeof raw.credential==='string'?JSON.parse(raw.credential):raw.credential;
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('登录凭据必须是 JSON 对象');
  input.credential=value;
  let account=value;for(let n=0;n<5&&!account.uid&&!account.user&&!account.authinfo;n++)account=account.account||account.value||account.data||account.response||account;
  if(account.server==='International')input.server='International';
  if(account.cnCredential?.platform==='ios'||account.cnCredential?.platform==='ad')input.platform=account.cnCredential.platform;
 }
 if(mode==='key'&&!String(raw.credential||'').trim())throw Error('请填写国际服登录密钥');
 if(mode==='oauth'&&(!oauthTypes.includes(raw.authType)||!raw.playerId||!raw.token))throw Error('请填写平台、玩家 ID 和 OAuth token');
 if(String(input.account||'').length>256||String(input.password||'').length>512)throw Error('账号或密码过长');
 return input;
}
