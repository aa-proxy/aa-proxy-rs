(() => {
  'use strict';
  document.addEventListener('DOMContentLoaded', () => {
    const byId = id => document.getElementById(id);
    const output = byId('console-output'), status = byId('console-status');
    const filter = byId('console-filter'), follow = byId('console-follow');
    let controller = null, rows = [], cursor = null, runId = null, charCount = 0;
    function render() {
      const q = filter.value.toLowerCase();
      output.textContent = rows.filter(s=>!q || s.toLowerCase().includes(q)).join('\n');
      if (follow.checked) output.scrollTop = output.scrollHeight;
    }
    function consume(p) {
      if (!Array.isArray(p.entries)) return;
      if (p.reset || (runId && p.run_id !== runId)) { rows=[]; charCount=0; }
      if (p.gap) { rows.push('[history gap: older lines evicted]'); charCount += 38; }
      for (const e of p.entries) { if (typeof e.text === 'string') { rows.push(e.text); charCount += e.text.length; } }
      while (rows.length>2000 || charCount>1024*1024) charCount -= rows.shift().length;
      cursor=p.next_after; runId=p.run_id;
      status.textContent=`Live · ${p.ram_only?'RAM only':'RAM + optional file'} · dropped/evicted: ${p.dropped} · sequence: ${cursor}`;
      if (p.entries.length || p.gap || p.reset) render();
    }
    function pause() { if(controller) controller.abort(); controller=null; status.textContent='Paused'; }
    async function start() {
      pause(); const ctl = new AbortController(); controller=ctl; status.textContent='Connecting…';
      try {
        const params=new URLSearchParams({limit:'128'}); if(cursor!==null) params.set('after',String(cursor)); if(runId) params.set('run_id',runId);
        const response=await fetch('/logs/stream?'+params,{signal:ctl.signal,cache:'no-store'});
        if(!response.ok) throw Error(`${response.status}: ${await response.text()}`);
        const reader=response.body.getReader(), decoder=new TextDecoder(); let pending='';
        try {
          while(!ctl.signal.aborted) {
            const {value,done}=await reader.read(); if(done) break;
            pending+=decoder.decode(value,{stream:true});
            if(pending.length>8*1024*1024) throw Error('Oversized log frame');
            let end;
            while((end=pending.indexOf('\n\n'))>=0) {
              const event=pending.slice(0,end); pending=pending.slice(end+2);
              const data=event.split('\n').filter(l=>l.startsWith('data:')).map(l=>l.slice(5).trimStart()).join('\n');
              if(data) consume(JSON.parse(data));
            }
          }
        } finally { await reader.cancel().catch(()=>{}); }
        if(!ctl.signal.aborted) status.textContent='Disconnected — reconnect to resume';
      } catch(e) { if(!ctl.signal.aborted) status.textContent='Log stream: '+e.message; }
      finally { if(controller===ctl) controller=null; }
    }
    byId('console-start').addEventListener('click',start); byId('console-pause').addEventListener('click',pause);
    filter.addEventListener('input',render); follow.addEventListener('change',render);
    byId('console-export').addEventListener('click',async()=>{
      try {
        const response=await fetch('/logs/export',{cache:'no-store'});
        if(!response.ok) throw Error(`${response.status}: ${await response.text()}`);
        const url=URL.createObjectURL(await response.blob()); const a=document.createElement('a');
        a.href=url; a.download='aa-proxy-console.txt'; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
      } catch(e) { status.textContent='Export: '+e.message; }
    });
    document.addEventListener('dashboard-page',e=>{if(e.detail.page==='console') start(); else pause();});
    if(!byId('console-page').hidden) start();
  });
})();
