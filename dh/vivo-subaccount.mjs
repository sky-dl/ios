/** Keep the nickname exactly as typed; never trim it into a different account. */
export function normalizeVivoSubName(value){
 if(value==null||value==='')return '';
 if(typeof value!=='string')throw Error('vivo 小号昵称必须是文本');
 const length=Array.from(value).length;
 if(length<2||length>10)throw Error('vivo 小号昵称须为 2～10 个字符');
 if(/[\s\p{Cc}\p{Cf}]/u.test(value))throw Error('vivo 小号昵称不能包含空格、回车或不可见控制字符');
 return value;
}
