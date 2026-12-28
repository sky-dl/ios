const waiting=new Set(['queued','preparing','qr','pending','scanned','verification','code']);
export function channelScope(value){
 return [value.provider,value.mode,value.provider==='netease'&&value.mode!=='json'?value.platform:''].join('|');
}
export function cancelWhenSwitching(task,scope){
 return task.active&&task.scope!==scope&&waiting.has(task.stage);
}
