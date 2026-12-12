(() => {
  'use strict';
  document.addEventListener('DOMContentLoaded', () => {
    const byId = id => document.getElementById(id);
    const output = byId('console-output'), status = byId('console-status');
    const filter = byId('console-filter'), follow = byId('console-follow');
    const startButton = byId('console-start'), pauseButton = byId('console-pause');
    function setState(state, message) {
      const running = state === 'connecting' || state === 'live';
      const paused = state === 'paused';
      startButton.classList.toggle('secondary', !running);
      pauseButton.classList.toggle('secondary', !paused);
      startButton.setAttribute('aria-pressed', String(running));
      pauseButton.setAttribute('aria-pressed', String(paused));
      status.textContent = message;
    }
    let controller = null, rows = [], cursor = null, runId = null, charCount = 0;
    // Decode terminal SGR only. Never interpret log text as HTML or execute terminal commands.
    const palette = ['#505866','#ef7575','#70d998','#e7c76c','#6ca9ff','#d598e9','#64d2da','#d8dee9',
      '#929baa','#ff9a9a','#99efb5','#ffe293','#9cc5ff','#e9b4ff','#92eef3','#f5f7fa'];
    const levels = {TRACE:'#929baa',DEBUG:'#9cc5ff',INFO:'#70d998',WARN:'#e7c76c',ERROR:'#ef7575'};
    function indexedColor(n) {
      if (!Number.isInteger(n) || n<0 || n>255) return '';
      if(n<16) return palette[n];
      if(n>=232) { const v=8+(n-232)*10; return `rgb(${v},${v},${v})`; }
      const v=n-16, c=i=>i===0?0:55+i*40;
      return `rgb(${c(Math.floor(v/36))},${c(Math.floor(v/6)%6)},${c(v%6)})`;
    }
    function decodeLine(raw) {
      let fg='',bg='',bold=false,italic=false,underline=false,dim=false,reverse=false;
      let plain='',runs=[];
      const append = str => {
        // Keep tabs/newlines, discard other terminal control characters.
        str=str.replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g,'');
        if(!str) return;
        plain+=str;
        const style=[reverse?(bg||'#d8dee9'):fg,reverse?(fg||'#151b25'):bg,bold,italic,underline,dim];
        const prev=runs[runs.length-1];
        if(prev && prev.style.every((v,i)=>v===style[i])) prev.text+=str;
        else runs.push({text:str,style});
      };
      const sgr = params => {
        // Semicolon SGR, plus colon RGB/indexed variants used by some terminals.
        const codes=[];
        for(const part of params.split(';')) {
          if(!part.includes(':')) { codes.push(part===''?0:Number(part)); continue; }
          const p=part.split(':');
          if((p[0]==='38'||p[0]==='48') && p[1]==='2' && (p.length===5||p.length===6)) codes.push(Number(p[0]),2,...p.slice(-3).map(x=>x===''?NaN:Number(x)));
          else if((p[0]==='38'||p[0]==='48') && p[1]==='5' && p.length===3) codes.push(Number(p[0]),5,Number(p[2]));
          else codes.push(NaN);
        }
        for(let i=0;i<codes.length;i++) {
          const n=codes[i];
          if(n===0) { fg=bg=''; bold=italic=underline=dim=reverse=false; }
          else if(n===1) bold=true;
          else if(n===2) dim=true;
          else if(n===3) italic=true;
          else if(n===4) underline=true;
          else if(n===7) reverse=true;
          else if(n===22) bold=dim=false;
          else if(n===23) italic=false;
          else if(n===24) underline=false;
          else if(n===27) reverse=false;
          else if(n===39) fg='';
          else if(n===49) bg='';
          else if(n>=30 && n<=37) fg=palette[n-30];
          else if(n>=90 && n<=97) fg=palette[n-90+8];
          else if(n>=40 && n<=47) bg=palette[n-40];
          else if(n>=100 && n<=107) bg=palette[n-100+8];
          else if(n===38 || n===48) {
            const mode=codes[++i]; let color='';
            if(mode===5) color=indexedColor(codes[++i]);
            else if(mode===2) {
              const rgb=codes.slice(i+1,i+4); i+=3;
              if(rgb.length===3 && rgb.every(v=>Number.isInteger(v)&&v>=0&&v<=255)) color=`rgb(${rgb.join(',')})`;
            } else break;
            if(color) { if(n===38) fg=color; else bg=color; }
          }
        }
      };
      // Match CSI, OSC and other terminal strings. Non-SGR commands are ignored, not rendered.
      const re=/(?:\x1b\[|\x9b)([0-?]*)([ -/]*)([@-~])|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)|(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)|\x1b[ -/]*[@-Z\\-_]/g;
      let m,last=0;
      while((m=re.exec(raw))!==null) {
        append(raw.slice(last,m.index)); last=re.lastIndex;
        if(m[3]==='m' && m[2]==='' && /^[\d;:]*$/.test(m[1])) sgr(m[1]);
      }
      append(raw.slice(last));
      // RAM logger disables its own level colors. Color the actual level prefix as a fallback,
      // while retaining the embedded Rust ANSI styling for the message itself.
      const level=/^(?:(?:\[\d+ \+\d+ms\] )?\d{4}-\d{2}-\d{2}, \d{2}:\d{2}:\d{2}(?:\.\d+)?\s+)?\[(TRACE|DEBUG|INFO|WARN|ERROR)\]/.exec(plain);
      if(level) {
        const end=level[0].length,start=end-level[1].length-2;
        const colored=[]; let offset=0;
        for(const r of runs) {
          const a=Math.max(0,start-offset),b=Math.min(r.text.length,end-offset);
          if(a<b && !r.style[0]) {
            if(a>0) colored.push({text:r.text.slice(0,a),style:r.style});
            const style=r.style.slice(); style[0]=levels[level[1]]; style[2]=true;
            colored.push({text:r.text.slice(a,b),style});
            if(b<r.text.length) colored.push({text:r.text.slice(b),style:r.style});
          } else colored.push(r);
          offset+=r.text.length;
        }
        runs=colored;
      }
      return {plain,runs,size:raw.length};
    }
    function appendRow(parent,row) {
      for(const r of row.runs) {
        const [fg,bg,bold,italic,underline,dim]=r.style;
        if(!fg&&!bg&&!bold&&!italic&&!underline&&!dim) { parent.appendChild(document.createTextNode(r.text)); continue; }
        const span=document.createElement('span'); span.textContent=r.text;
        if(fg) span.style.color=fg;
        if(bg) span.style.backgroundColor=bg;
        if(bold) span.style.fontWeight='bold';
        if(italic) span.style.fontStyle='italic';
        if(underline) span.style.textDecoration='underline';
        if(dim) span.style.opacity='0.75';
        parent.appendChild(span);
      }
    }
    function render() {
      const q = filter.value.toLowerCase();
      const fragment=document.createDocumentFragment();
      let first=true;
      for(const row of rows) {
        if(q && !row.plain.toLowerCase().includes(q)) continue;
        if(!first) fragment.appendChild(document.createTextNode('\n'));
        first=false; appendRow(fragment,row);
      }
      output.replaceChildren(fragment);
      if (follow.checked) output.scrollTop = output.scrollHeight;
    }
    function consume(p) {
      if (!Array.isArray(p.entries)) return;
      if (p.reset || (runId && p.run_id !== runId)) { rows=[]; charCount=0; }
      if (p.gap) { const row=decodeLine('[history gap: older lines evicted]'); rows.push(row); charCount+=row.size; }
      for (const e of p.entries) { if (typeof e.text === 'string') { const row=decodeLine(e.text); rows.push(row); charCount+=row.size; } }
      while (rows.length>2000 || charCount>1024*1024) charCount -= rows.shift().size;
      cursor=p.next_after; runId=p.run_id;
      setState('live', `Live · ${p.ram_only?'RAM only':'RAM + optional file'} · dropped/evicted: ${p.dropped} · sequence: ${cursor}`);
      if (p.entries.length || p.gap || p.reset) render();
    }
    function pause() { if(controller) controller.abort(); controller=null; setState('paused', 'Paused'); }
    async function start() {
      pause(); const ctl = new AbortController(); controller=ctl; setState('connecting', 'Connecting…');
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
              if(data && controller===ctl && !ctl.signal.aborted) consume(JSON.parse(data));
            }
          }
        } finally { await reader.cancel().catch(()=>{}); }
        if(controller===ctl && !ctl.signal.aborted) setState('disconnected', 'Disconnected — reconnect to resume');
      } catch(e) { if(controller===ctl && !ctl.signal.aborted) setState('error', 'Log stream: '+e.message); }
      finally { if(controller===ctl) controller=null; }
    }
    setState('paused', 'Paused');
    startButton.addEventListener('click',start); pauseButton.addEventListener('click',pause);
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
