const waiting=new Set(['queued','preparing','qr','pending','scanned','verification','code']);
export function channelScope(value){
 const base=[value.provider,value.mode,value.provider==='netease'&&value.mode!=='json'?value.platform:''].join('|');
 return value.provider==='vivo'&&value.vivoSubName?base+'|'+value.vivoSubName:base;
}
export function cancelWhenSwitching(task,scope){
 return task.active&&task.scope!==scope&&waiting.has(task.stage);
}
export function cancelWhenClosing(task){
 return task.active&&waiting.has(task.stage);
}
