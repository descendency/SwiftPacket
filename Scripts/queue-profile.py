"""Render one or more stage-bench --queue-profile JSON files. Python 3, no dependencies."""
import json
import sys
from pathlib import Path

def summarize(path):
    trace = json.loads(Path(path).read_text())
    windows = trace["windows"]
    n = len(trace["workerBusy"])
    def metrics(group):
        def total(k):
            return sum(w[k] for w in group)
        t = total("ns")
        def worker(k):
            return total(k) * 100 / (n * t)
        empty = sum(worker(k) for k in ("emptyCap", "emptyDrain", "emptyOther", "emptyAdmission"))
        assert abs(empty + worker("busy") + worker("ready") - 100) < 1e-6
        return [round(x, 8) for x in (
            total("packets") * 1000 / t, worker("busy"), worker("ready"),
            worker("emptyAdmission"), worker("emptyReceipt"),
            worker("emptyCap") + worker("emptyDrain") - worker("emptyReceipt"),
            worker("emptyOther"), total("archiveQueued") / t, total("receipt") * 100 / t,
            total("cap") * 100 / t, total("archiveEmpty") * 100 / t,
            total("backlog") / n / t, max(w["archivePeak"] for w in group),
            total("archiveActive") * 100 / t, total("drain") * 100 / t, empty)]
    t = sum(w["ns"] for w in windows)
    assert sum(trace["workerBusy"]) == sum(w["busy"] for w in windows)
    assert sum(trace["workerReady"]) == sum(w["ready"] for w in windows)
    assert sum(trace["workerQueued"]) == sum(w["backlog"] for w in windows)
    lanes = [[round(b*100/t, 3), round(r*100/t, 3), round(q/t, 3)]
             for b,r,q in zip(trace["workerBusy"],trace["workerReady"],trace["workerQueued"])]
    return dict(n=n, seconds=t/1e9, packets=sum(w["packets"] for w in windows),
                all=metrics(windows), lanes=lanes,
                zoom=[[round(w["archiveQueued"]/w["ns"],2),round(w["backlog"]/w["ns"]/n,2),
                       round(w["emptyReceipt"]*100/w["ns"]/n,1),
                       round(100-(w["busy"]+w["ready"])*100/w["ns"]/n,1)] for w in windows],
                series=[metrics(windows[i:i+100]) for i in range(0,len(windows)-99,100)])

data = sorted(map(summarize, sys.argv[1:]), key=lambda row: row["n"])
if not data:
    sys.exit("Usage: python3 Scripts/queue-profile.py TRACE.json ... > report.html")
print("""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SwiftPacket | Queue occupancy</title>
<style>
:root,body{color-scheme:light;background:#fff;color:#142c3c;font:16px/1.5 system-ui,sans-serif}
body{max-width:1090px;margin:auto;padding:3vw}h1,h2{line-height:1.15;letter-spacing:-.03em}h1{font-size:clamp(28px,4vw,48px);margin:.3em 0}
h2{margin-top:1.5em}p{max-width:86ch}small,th{color:#39536a}table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
td,th{text-align:right;padding:8px;border-bottom:1px solid #dae4ed}th{background:#f1f6fa}td:first-child,th:first-child{text-align:left}
section{overflow:auto}button{border:1px solid #647889;background:white;color:#142c3c;padding:9px 16px;font:inherit;cursor:pointer}
button[aria-pressed=true]{background:#15384d;color:white}svg{display:block;width:100%;min-width:690px}
span{display:inline-block;margin-right:1em;font-size:14px}i{display:inline-block;width:13px;height:13px;margin-right:5px}
#details{padding:10px;background:#eff6fa}input{width:98%}summary{cursor:pointer}
</style>
<small>SWIFTPACKET &nbsp; / &nbsp; CONTINUOUS PCAP REPLAY</small>
<h1>When do workers run out of work?</h1>
<p id="lead"></p><section id="summary"></section>
<h2>Worker time by state</h2><div id="key"></div><section id="states"></section>
<p>R1 denotes a repeat where present. Rows are sorted by worker count. Each bar spans all available worker time. Processing includes preemption. A queued job is waiting to enter analysis. Empty means no submitted job remains on that lane. The four empty categories show what the producer was doing at the same time.</p>
<section id="split"></section>
<h2>Where queues build up</h2><section id="pressure"></section>
<p>Depth is the time-weighted number of jobs waiting to start, excluding active work. The worker mean is per lane. Peak depth is the archive maximum. At cap measures time retiring the oldest batch at the in-flight limit. Receipt waits overlap cap or end-of-pass drain and include task wake-up. Archive active tracks dispatch blocks including rotation, sync and the close callback. The final standalone flush lies outside those blocks.</p>
<h2>Throughput and starvation over time</h2>
<div id="buttons"></div><section id="time"></section>
<label>Inspect a complete second <input type="range" id="slider" min="0" value="0"></label><div id="details"></div>
<h3>Selected second in 10 ms steps</h3>
<section id="zoom"></section>
<small>Each column is one 10 ms interval. Depth excludes jobs already running. Receipt gap is a subset of total empty time.</small>
<p>All panels share the same clock. The dashed line marks 4 million PPS. Each second combines 100 consecutive 10 ms windows. Totals include the final fraction of a second. Throughput counts delivery in capture order, with the final archive drain included in elapsed time.</p>
<h2>Individual worker lanes</h2><section id="lanes"></section>
<p>Each replay starts fresh flow state. Empty time during admission includes input reading, routing, batch construction and submission. Other gaps include setup and finalization. Receipt overlap is measured only after the retiring batch’s workers finish. These are wall-clock observations, not CPU utilization or proof of causation.</p>
<script>
const runs = """, json.dumps(data,separators=(',',':')), ";")
print(r"""
const el=id=>document.getElementById(id), f=(x,k=1)=>x.toFixed(k), pct=x=>f(x)+'%'
const colors=['#007769','#6f5ba4','#dd8c1d','#bb3e43','#4475ac','#9aaab8']
const labels=['Processing','Queued, awaiting start','Empty during admission','Empty during receipt wait','Empty during other retirement','Empty during other gaps']
function table(id,head,rows){
 el(id).innerHTML='<table><thead><tr>'+head.map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('')+'</tbody></table>'
}
runs.forEach((r,i)=>{const index=runs.slice(0,i).filter(x=>x.n===r.n).length
 r.name=String(r.n)+(index?' R'+index:'')})
const best=runs.reduce((a,b)=>a.all[0]>b.all[0]?a:b)
el('lead').textContent='Highest average throughput was '+f(best.all[0],3)+' million PPS with '+best.n+(best.n===1?' worker':' workers')+(best.name.includes(' R')?' (repeat)':'')+'. Across that run, '+pct(best.all[15])+' of worker time had no submitted work. '+pct(best.all[4])+' of all worker time was empty while the producer waited for archive receipts.'
table('summary',['Workers','Seconds','Packets','Million PPS','Speedup vs first','Seconds ≥ 4M','Lowest Mpps'],runs.map(({name,seconds,packets,all:a,series:s})=>[name,f(seconds,3),packets.toLocaleString('en-US'),f(a[0],3),f(a[0]/runs[0].all[0],2)+'×',s.filter(x=>x[0]>=4).length+' / '+s.length,s.length?f(Math.min(...s.map(x=>x[0])),3):'—']))
el('key').innerHTML=labels.map((l,i)=>'<span><i style="background:'+colors[i]+'"></i>'+l+'</span>').join('')
const svg=(h,body)=>'<svg viewBox="0 0 1000 '+h+'" xmlns="http://www.w3.org/2000/svg" fill="#142c3c" font-size="15">'+body+'</svg>'
const label=(x,y,t)=>`<text x="${x}" y="${y}">${t}</text>`
el('states').innerHTML=svg(42*runs.length+12,runs.map(({name,all:a},i)=>{
 let left=48,y=i*42+10
 return label(3,y+20,name)+colors.map((color,j)=>{
 let width=a[j+1]*9.4, x=left
 left+=width
 return `<rect x="${x}" y="${y}" width="${width}" height="30" fill="${color}"><title>${labels[j]} · ${pct(a[j+1])}</title></rect>`
 }).join('')
}).join(''))
table('split',['Workers','Processing','Queued idle','Admission gap','Receipt gap','Other retirement','Other gaps','Total empty'],runs.map(({name,all:a})=>[name,...a.slice(1,7).map(x=>pct(x)),pct(a[15])]))
table('pressure',['Workers','Worker depth','At cap','Pass drain','Receipt wait','Archive depth','Peak depth','Archive active','Archive empty'],runs.map(({name,all:a})=>[name,f(a[11],2),pct(a[9]),pct(a[14]),pct(a[8]),f(a[7],2),a[12],pct(a[13]),pct(a[10])]))
const slider=el('slider')
function select(run){
 const s=run.series
 Array.from(el('buttons').children).forEach((b,i)=>b.setAttribute('aria-pressed',runs[i]===run))
 table('lanes',['Lane','Processing','Queued idle','Empty','Mean waiting jobs'],run.lanes.map(([b,r,q],i)=>[i+1,pct(b),pct(r),pct(100-b-r),f(q,2)]))
 if(!s.length){el('time').innerHTML='No complete seconds';el('details').innerHTML='';el('zoom').innerHTML='';slider.disabled=true;return}
 slider.disabled=false
 slider.max=s.length-1
 slider.value=s.findIndex(a=>a[0]===Math.min(...s.map(x=>x[0])))
 const dx=830/s.length
 const charts=[['Million PPS',0,Math.max(5,Math.ceil(Math.max(...s.map(x=>x[0])))),colors[0]],['Archive depth',7,Math.max(1,run.all[12]),colors[4]],['Receipt gap %',4,100,colors[3]],['Admission gap %',3,100,colors[2]],['Total empty %',15,100,'#49566b']]
 el('time').innerHTML=svg(530,charts.map(([name,k,max,c],i)=>{
 const y=100*i+15
 return label(0,y+35,name)+label(0,y+59,'0 – '+max)+`<rect x="150" y="${y}" width="830" height="85" fill="#edf3f6"/>`+s.map((a,j)=>{
 const h=a[k]/max*85
 return `<rect x="${150+dx*j}" y="${y+85-h}" width="${dx*.95}" height="${h}" fill="${c}"><title>Second ${j+1} · ${f(a[k],2)}</title></rect>`
 }).join('')+(k===0?`<path d="M150 ${y+85-340/max}h830" stroke="#122837" stroke-width="2" stroke-dasharray="6 4"/>`:'')
 }).join('')+`<rect id="cursor" y="14" width="${dx}" height="487" stroke="#142c3c" fill="none"/>`+label(150,522,'0 s')+label(945,522,s.length+' s'))
 slider.oninput=()=>{
 const j=Number(slider.value),a=s[j]
 const steps=run.zoom.slice(j*100,j*100+100)
 const rows=[['Archive depth',Math.max(1,run.all[12]),colors[4]],['Worker depth',Math.max(1,Math.ceil(Math.max(...steps.map(x=>x[1])))),colors[0]],['Receipt gap %',100,colors[3]],['Total empty %',100,'#49566b']]
 el('zoom').innerHTML=svg(330,rows.map(([name,max,c],k)=>{
 const y=80*k+4
 return label(0,y+25,name)+label(0,y+49,'0 – '+max)+`<rect x="150" y="${y}" width="830" height="65" fill="#edf3f6"/>`+steps.map((v,i)=>{
 const h=v[k]/max*65
 return `<rect x="${150+8.3*i}" y="${y+65-h}" width="8" height="${h}" fill="${c}"><title>+${10*i} ms · ${v[k]}</title></rect>`
 }).join('')
 }).join('')+label(150,327,'0 ms')+label(910,327,'1000 ms'))
 el('cursor').setAttribute('x',150+j*dx)
 el('details').textContent=`${j}–${j+1} s  ·  ${f(a[0],3)} Mpps  ·  ${f(a[7],2)} batches waiting  ·  ${pct(a[15])} empty  ·  ${pct(a[4])} receipt gap  ·  ${pct(a[3])} admission gap`
 }
 slider.oninput()
}
runs.forEach(r=>{const b=document.createElement('button');b.textContent=r.n+(r.n===1?' worker':' workers')+r.name.slice(String(r.n).length);b.onclick=()=>select(r);el('buttons').appendChild(b)})
select(runs.find(r=>r.n===6)||best)
</script></html>""")
