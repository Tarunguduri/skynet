const $=id=>document.getElementById(id)
const icons={
pulse:'M2 12h5l3-9 4 18 3-9h5',inbox:'M3 14 7 4h10l4 10v6H3z M3 14h6l1 2h4l1-2h6',
file:'M5 3h10l4 4v14H5z M14 3v6h5 M9 12h6M9 16h6',bars:'M4 20V9M12 20V4M20 20v-6',
desktop:'M2 4h20v13H2z M12 17v4M7 21h10',eye:'M2 12Q12 -3 22 12Q12 27 2 12 M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0',
down:'M12 3v17M5 13l7 7 7-7',up:'M12 21V4M5 11l7-7 7 7',share:'M12 3h6v6h-6zM3 15h6v6H3zM15 15h6v6h-6zM15 9v3H6v3M15 12h3v3'}
document.querySelectorAll('i').forEach(i=>i.innerHTML='<svg viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"><path d="'+icons[i.dataset.icon]+'"/></svg>')
let current='live',paused=false,masked=true,live=null,ports=false,page=0,rows=[],batch=null,selected=null,busy=false
const node=(tag,text,cls='')=>{const el=document.createElement(tag);el.textContent=text;el.className=cls;return el}
const action=(text,fn)=>{const b=node('button',text,'link');b.onclick=fn;return b}
function table(target,head,body,empty){
 const box=$(target);box.replaceChildren()
 if(!body.length){box.append(node('p',empty));return}
 const t=document.createElement('table'),tr=t.createTHead().insertRow(),tb=t.createTBody()
 head.forEach(h=>tr.append(node('th',h)))
 body.forEach(r=>{let line=tb.insertRow();r.forEach(v=>line.insertCell().append(v??'—'))})
 box.append(t)
}
function message(id,msg){$(id).textContent=msg;$(id).hidden=!msg}
function pill(id,text,cls='good'){$(id).textContent=text;$(id).className='pill '+cls}
const stamp=t=>new Date(t*1000).toLocaleString()
const clock=t=>new Date(t*1000).toLocaleTimeString([],{hour12:false})
const pct=v=>(100*Number(v)).toFixed(2)+'%'
const ip=v=>masked?'•••.•••.•••.•••':v
const hideIPs=s=>masked?s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[a-fA-F0-9]{0,4}:){2,}[a-fA-F0-9]{0,4}/g,'[masked]'):s
async function api(path,data){
 const opts=data===undefined?{}:{method:'POST',headers:{'X-Skynet':'console'},body:data}
 if(data!==undefined && !(data instanceof FormData)){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(data)}
 const response=await fetch('/api/'+path,{...opts,signal:AbortSignal.timeout(90000)})
 if(!response.ok)throw Error((await response.json()).error||'Could not complete request')
 return response.json()
}
window.addEventListener('unhandledrejection',ev=>message('error',ev.reason.message))
function units(n){return n>=1e6?[(n/1e6).toFixed(2),'MB/s']:n>=1000?[(n/1000).toFixed(1),'KB/s']:[Math.round(n),'B/s']}
function chart(){
 if(!live||current!=='live')return
 const canvas=$('chart'),w=canvas.clientWidth,h=canvas.clientHeight,d=window.devicePixelRatio||1
 if(w<110)return
 canvas.width=w*d;canvas.height=h*d
 const c=canvas.getContext('2d');c.scale(d,d)
 const span=Number($('window').value),end=live.updated,start=end-span
 const points=live.samples.filter(p=>p.at>=start),max=Math.max(100,...points.map(p=>Math.max(p.down,p.up)))*1.12
 const x=t=>74+(w-94)*(t-start)/span,y=n=>h-29-(h-43)*n/max
 c.font='11px Segoe UI, sans-serif';c.fillStyle='#677b91'
 for(let i=0;i<=4;i++){
  let v=max*i/4;c.fillText(units(v).join(' '),1,y(v)+4)
  c.beginPath();c.strokeStyle='#e9eef4';c.moveTo(74,y(v));c.lineTo(w-18,y(v));c.stroke()
 }
 c.textAlign='center'
 for(let i=0;i<=4;i+=w<400?2:1){let t=start+i*span/4;c.fillText(i===4?'Now':clock(t),x(t),h-6)}
 if(!points.length){c.fillText('Collecting samples…',w/2,h/2);return}
 for(const [key,color] of [['down','#009a88'],['up','#537eea']]){
  c.beginPath();c.strokeStyle=color;c.lineWidth=2
  points.forEach(p=>c.lineTo(x(p.at),y(p[key])))
  c.stroke()
  const last=points.at(-1)
  c.lineTo(x(last.at),y(0));c.lineTo(x(points[0].at),y(0));c.closePath()
  const g=c.createLinearGradient(0,0,0,h);g.addColorStop(0,color+'40');g.addColorStop(1,color+'03');c.fillStyle=g;c.fill()
  c.beginPath();c.arc(x(last.at),y(last[key]),3,0,Math.PI*2);c.fillStyle=color;c.fill()
 }
}
function sockets(){
 if(!live)return
 const term=$('search').value.trim().toLowerCase()
 const all=(ports?live.listeners:live.connections).filter(r=>[r.app,r.port,r.remote_port,r.pid].join(' ').toLowerCase().includes(term))
 page=Math.max(0,Math.min(page,Math.ceil(all.length/12)-1))
 const part=all.slice(page*12,page*12+12)
 $('prev').disabled=page===0;$('next').disabled=(page+1)*12>=all.length
 $('count').textContent=all.length?(page*12+1)+'–'+(page*12+part.length)+' of '+all.length:'No matching sockets'
 if(ports)table('sockets',['Process','PID','Bind address','Local port','Protocol'],part.map(r=>[r.app,r.pid,ip(r.local),r.port,'TCP']),'No non-loopback listeners found.')
 else table('sockets',['Process','PID','Local port','Remote IP','Peer port','Scope','Action'],part.map(r=>[r.app,r.pid,r.port,ip(r.remote),r.remote_port,node('span',r.scope,'pill'),action('Review →',async()=>{message('error','');await showCase((await api('flag',r)).id)})]),'No matching established TCP connections.')
}
function draw(){
 if(!live)return
 const p=live.samples.at(-1)
 for(const key of ['down','up']){
  const [num,unit]=p?units(p[key]):['—','']
  $(key).replaceChildren(num,node('span',' '+unit))
 }
 $('when').textContent='This PC · 3 sec interval · '+(live.updated?'Observed '+clock(live.updated):'Starting')
 $('tcp').textContent=live.issues.some(v=>v.includes('TCP'))?'—':live.connections.length
 $('pending').textContent=live.pending
 const ready=live.samples.length>=22,limited=live.issues.some(v=>!v.includes('Suricata'))
 pill('hostState',limited?'Limited':'Active',limited?'warn':'good')
 pill('ruleState',limited?'Limited':ready?'Active':'Warm-up',limited?'warn':ready?'good':'')
 $('warm').textContent=ready?'Upload spike · Public peers':'Upload baseline · '+live.samples.length+'/22'
 pill('eve',live.eve,['Listening','Capturing'].includes(live.eve)?'good':live.eve==='Off'?'':'warn')
 $('eveHint').textContent=live.skipped?live.skipped+' invalid events':'Optional network sensor'
 drawSensor(live.sensor)
 drawFlows(live.inference)
 message('issues',live.issues.join(' · '))
 chart();sockets()
}
async function poll(){
 if(busy)return
 busy=true
 try{
  const data=await api('live')
  const stale=!data.updated||Date.now()/1000-data.updated>12
  pill('status',paused&&current==='live'?'View paused':stale?'No recent sample':'Live',stale||paused&&current==='live'?'warn':'good')
  $('badge').textContent=data.pending
  if(!paused){live=data;if(current==='live')draw()}
  if(current==='cases'){rows=await api('cases');renderQueue()}
 }catch(e){pill('status','Disconnected','warn')}
 finally{busy=false}
}
window.onresize=chart
$('window').onchange=chart
$('freeze').onclick=()=>{paused=!paused;$('freeze').textContent=paused?'Resume view':'Pause view';poll()}
$('privacy').onclick=()=>{masked=!masked;$('privacy').querySelector('span').textContent=masked?'Show IPs':'Hide IPs';sockets();renderQueue();drawFlows(live?.inference)}
$('search').oninput=()=>{page=0;sockets()}
$('prev').onclick=()=>{page--;sockets()}
$('next').onclick=()=>{page++;sockets()}
for(const id of ['peers','ports'])$(id).onclick=()=>{ports=id==='ports';page=0;$('peers').classList.toggle('selected',!ports);$('ports').classList.toggle('selected',ports);sockets()}

function renderQueue(){
 const list=rows.filter(r=>$('filter').selectedIndex===0||r.status===$('filter').value)
 table('caseList',['Case','Priority','Finding','Source','Count','Last seen','Status',''],list.map(r=>[
  '#'+r.id,node('span',r.priority,'pill '+(r.priority==='High'?'high':r.priority==='Medium'?'warn':'')),hideIPs(r.title),r.source,r.hits,stamp(r.seen),r.status,action('Open →',()=>showCase(r.id))
 ]),'No matching cases. Review a connection from Live monitor or explain a CSV record to create one.')
}
$('filter').onchange=renderQueue
function info(pairs){
 $('info').replaceChildren()
 for(const [key,value] of pairs)$('info').append(node('strong',key),node('p',value))
}
$('coverage').onclick=()=>{
 $('kind').textContent='MONITORING SCOPE';$('caseTitle').textContent='What triggers a case?';$('decision').hidden=true
 info([['This computer','System traffic rates across interfaces and non-loopback TCP sockets are sampled every three seconds. Brief connections can be missed. No packet contents are read.'],
 ['Public peers','A process has at least 40 distinct public TCP peers in two consecutive observations. Browsers can trigger this rule.'],
 ['Upload spike','Two consecutive upload readings exceed both 2 MB/s and eight times the median of the preceding 20 to 40 readings. Backups can cause spikes.'],
 ['Network sensor','If configured, Skynet follows new Suricata EVE alerts. Only traffic the sensor can observe is covered.'],
 ['Review','Repeated rule matches within five minutes are grouped. No connections are blocked. Cases are retained locally for 30 days after last observation, with cleanup on startup.']])
 $('drawer').showModal()
}
$('close').onclick=()=>$('drawer').close()
async function showCase(id){
 const r=await api('cases/'+id)
 selected=id;$('kind').textContent='#'+id+' · '+r.source+' · '+r.priority
 $('caseTitle').textContent=hideIPs(r.title)
 info([['Last observed',stamp(r.seen)+' · '+r.hits+' observation(s)'],[r.source.endsWith('CSV')?'SHAP evidence · Local template':'Evidence',hideIPs(r.evidence)],['Next check',r.advice]])
 drawPrediction(r.prediction)
 showSummary(r.summary)
 $('decision').hidden=false;$('state').value=r.status;$('notes').value=r.note;$('saved').textContent=''
 $('history').replaceChildren(...r.history.map(v=>node('p',stamp(v.at)+' · '+v.status+'\n'+v.note)))
 if(!$('drawer').open)$('drawer').showModal()
 poll()
}
$('decision').onsubmit=async e=>{
 e.preventDefault()
 try{
  await api('cases/'+selected,{status:$('state').value,note:$('notes').value})
  await showCase(selected);$('saved').textContent='Review saved.'
 }catch(e){$('saved').textContent=e.message}
}
async function analyze(file){
 const data=new FormData()
 if(file)data.append('file',file)
 else data.append('sample','yes')
 $('scored').hidden=true;$('progress').textContent='Preparing features and scoring records…'
 $('score').disabled=$('sample').disabled=true
 try{
  batch=await api('score',data)
  $('scoreTitle').textContent=(file?'Uploaded CSV':'Held-out sample')+' · '+batch.flagged+' flagged of '+batch.total
  $('resultText').textContent='Top '+batch.rows.length+' by attack score. All rows · '+Object.entries(batch.counts).map(([name,n])=>name+' '+n).join(' · ')
  $('progress').textContent=batch.unknown?batch.unknown+' records have unfamiliar categories. Interpret scores with care.':'Scoring complete.'
  table('batch',['Data row','Protocol','Service','State','Attack score','Suggested family',''],batch.rows.map(r=>[
   r.row,r.proto,r.service,r.state,pct(r.score),familyLabel(r.family),action('Explain & save',async e=>{
    const btn=e.currentTarget;btn.disabled=true;btn.textContent='Computing SHAP…'
    try{await showCase((await api('explain',{token:batch.token,row:r.row})).id)}
    catch(err){$('progress').textContent=err.message;message('error',err.message)}
    finally{btn.disabled=false;btn.textContent='Explain & save'}
   })
  ]),'No records')
  $('scored').hidden=false
 }catch(e){$('progress').textContent=e.message}
 finally{$('score').disabled=$('sample').disabled=false}
}
$('sample').onclick=()=>analyze()
$('score').onclick=()=>{const file=$('file').files[0];if(file)analyze(file);else $('progress').textContent='Select a CSV first.'}
document.querySelectorAll('[data-tab]').forEach(btn=>btn.onclick=async()=>{
 current=btn.dataset.tab
 message('error','')
 document.querySelectorAll('[data-tab]').forEach(b=>b.classList.toggle('active',b===btn))
 document.querySelectorAll('main section').forEach(s=>s.hidden=s.id!==current)
 $('heading').textContent=btn.childNodes[1].textContent.trim()
 if(current==='network')refreshNetwork()
 $('eyebrow').textContent=['models','lab'].includes(current)?'OFFLINE ANALYSIS':'NETWORK SECURITY'
 if(current==='live')draw()
 if(current==='models'){
  const list=await api('benchmarks')
  await drawMetrics()
  table('results',['Model','Accuracy','Precision','Recall','F1','False positives','ROC AUC'],list.map(r=>[r.Model,pct(r.Accuracy),pct(r.Precision),pct(r.Recall),pct(r.F1),pct(r.FPR),r.ROC_AUC]),'No saved scores')
  const rf=list.find(r=>r.Model==='Random Forest')
  if(rf)$('fpr').textContent='The Random Forest flagged '+pct(rf.FPR)+' of normal test records. Review each finding before taking action.'
 }
 poll()
})
function drawSensor(s){
 $('sensorPanel').hidden=!s
 if(!s)return
 const active=!['Stopped','Failed'].includes(s.mode)
 $('eveHint').textContent=s.adapter+' · Local capture'
 $('toggleSensor').textContent=active?'Stop sensor':'Start sensor'
 $('toggleSensor').disabled=paused
 $('checkSensor').disabled=paused||s.mode!=='Capturing'||(s.requested>s.checked&&Date.now()/1000-s.requested<10)
 $('sensorInfo').textContent=s.adapter+' · '+s.mode+' · '+s.packets.toLocaleString()+' packets processed · '+s.rules.toLocaleString()+' rules loaded'
 const success=s.checked>0&&s.checked>=s.requested
 $('sensorEvidence').hidden=!success
 $('sensorEvidence').onclick=()=>showCase(s.check_id)
 if(success&&selected===s.check_id&&$('drawer').open&&!$('decision').hidden&&!$('prediction').childElementCount){
  const observed=live.inference?.rows.find(r=>r.case===s.check_id)
  if(observed)drawPrediction(observed.prediction)
 }
 $('sensorResult').textContent=s.mode==='Starting'?'Loading rules and waiting for capture statistics…':
  s.mode==='Failed'?'Check the Wi-Fi connection and sensor log.':
  !active?'Capture stopped.':success?'Live marker detected at '+clock(s.checked):
  s.requested?(Date.now()/1000-s.requested>15?'No matching alert yet. Verify Wi-Fi and retry.':'Waiting for Suricata to detect the packet…'):''
}
async function controlSensor(action){
 message('error','')
 try{
  const s=await api('sensor/'+action,{})
  drawSensor(s)
 }catch(e){message('error',e.message)}
}
$('toggleSensor').onclick=()=>controlSensor($('toggleSensor').textContent==='Start sensor'?'start':'stop')
$('checkSensor').onclick=()=>controlSensor('check')
poll();setInterval(poll,3000)
let networkData, example=false, netPage=0, netRevision=0
function showDevice(r){
 $('decision').hidden=true
 $('kind').textContent=example?'SIMULATED LAB · NO LIVE INCIDENT':'SENSOR EVENTS · LAST 24 HOURS'
 $('caseTitle').textContent=hideIPs(r.name)+' · '+ip(r.ip)
 info([['Investigation',r.source+' source events across '+r.targets+' destinations. '+r.destination+' destination events. Check the device assignment at the time of each event against the DHCP lease or controller. An IP match alone cannot establish the cause.']])
 if(!r.recent.length)$('info').append(node('p','No matched alerts in the last 24 hours.'))
 for(const event of r.recent){
  $('info').append(node('strong',hideIPs(event.title)),node('p',stamp(event.at)+' · '+event.priority+' · '+event.role+' · Peer '+ip(event.other)))
  if(event.case)$('info').append(action('Open case #'+event.case,()=>showCase(event.case)))
 }
 $('drawer').showModal()
}
function drawNetwork(){
 const n=networkData
 if(!n||n.demo!==example)return
 $('netTime').textContent=example?'Simulated data · No changes to your saved cases':n.warning||'Windows snapshot · '+stamp(n.updated)+' · Updates every 30 seconds'
 $('localNet').hidden=example
 $('inventoryControls').hidden=example
 $('realNet').classList.toggle('selected',!example)
 $('demoNet').classList.toggle('selected',example)
 const peers=n.adapters.flatMap(a=>a.peers.map((p,i)=>[a.adapter,'Neighbor '+(i+1),ip(p.ip),p.state]))
 table('adapters',['Adapter','Network profile','Connectivity','This PC','Subnet','Gateway'],n.adapters.map(a=>[a.adapter,masked?'Hidden':a.network||'—',a.connectivity,ip(a.ip),ip(a.subnet),a.gateway?ip(a.gateway):'—']),'No active IPv4 adapter information.')
 table('neighbors',['Adapter','Cached neighbor','IPv4 address','Cache state'],peers,'No other IPv4 neighbors in the local cache. The Wi-Fi client count is unknown.')
 $('netMode').className=example?'example':''
 $('netMode').textContent=example?'Simulated example · Select LAB-12 to review events involving three other workstations.':'Suricata feed · '+(live?.eve||'Waiting')+'  |  '+(n.imported?'Inventory snapshot · '+stamp(n.imported):'Import a controller snapshot to match alert IPs to device names and rooms.')
 $('netCounts').textContent=n.count+' inventory devices  ·  '+n.alerts+' alerts  ·  '+n.matched+' devices matched by IP'
 const term=$('findDevice').value.toLowerCase().trim()
 const list=n.rows.filter(r=>[r.name,r.room,masked?'':r.ip].join(' ').toLowerCase().includes(term))
 netPage=Math.max(0,Math.min(netPage,Math.ceil(list.length/20)-1))
 const start=netPage*20
 $('netBack').disabled=!netPage;$('netNext').disabled=start+20>=list.length
 $('netPage').textContent=list.length?(start+1)+'–'+Math.min(start+20,list.length)+' of '+list.length:''
 table('deviceTable',['Device','Room','IP','As source','Distinct targets','As destination',''],list.slice(start,start+20).map(r=>[
 hideIPs(r.name),hideIPs(r.room),ip(r.ip),node('span',r.source,'pill '+(r.source?'warn':'')),r.targets,r.destination,action('Inspect →',()=>showDevice(r))
 ]),term?'No matching devices.':'No inventory or recent alerts. Choose Lab example for a simulated investigation.')
}
async function refreshNetwork(){
 const rev=++netRevision
 const n=await api('network'+(example?'?example=1':''))
 if(rev!==netRevision)return
 networkData=n;drawNetwork()
}
for(const id of ['realNet','demoNet'])$(id).onclick=()=>{
 example=id==='demoNet';netPage=0;$('findDevice').value=''
 $('deviceTable').replaceChildren();$('netMode').textContent='Loading…';$('netCounts').textContent=''
 refreshNetwork()
}
$('netRefresh').onclick=refreshNetwork
$('privacy').addEventListener('click',drawNetwork)
$('findDevice').oninput=()=>{netPage=0;drawNetwork()}
$('netNext').onclick=()=>{netPage++;drawNetwork()}
$('netBack').onclick=()=>{netPage--;drawNetwork()}
async function saveInventory(clear){
 const payload=new FormData()
 if(clear){
  if(!confirm('Remove the saved device inventory from Skynet? Cases will stay available.'))return
  payload.append('clear','yes')
 }else{
  const file=$('inventoryFile').files[0]
  if(!file)return message('netNotice','Select a CSV first.')
  payload.append('file',file)
 }
 try{
  await api('inventory',payload)
  $('inventoryFile').value='';$('findDevice').value=''
  message('netNotice',clear?'Inventory cleared.':'Inventory saved locally.')
  await refreshNetwork()
 }catch(e){message('netNotice',e.message)}
}
$('importNet').onclick=()=>saveInventory(false)
$('clearNet').onclick=()=>saveInventory(true)
setInterval(()=>{if(current==='network'&&!example)refreshNetwork()},6000)
function familyLabel(f){
 return f.score===null?f.name:f.name+' · '+pct(f.score)
}
function drawFlows(data){
 if(!data)return
 pill('flowBadge',data.error?'Unavailable':data.processed?data.processed.toLocaleString()+' scored':'Waiting for flows',data.error?'warn':data.processed?'good':'')
 $('flowStats').textContent=data.error||[data.flagged+' above '+pct(data.threshold),data.backlog+' queued',data.skipped+' unsupported or incomplete',data.dropped+' dropped',data.last?'Last scored '+clock(data.last):'Waiting for EVE records'].join(' · ')
 table('flowTable',['Time','Source','Protocol','Packets','Mean score','Suggested family',''],data.rows.slice(0,8).map(r=>[
  clock(r.at),r.kind,r.proto.toUpperCase(),r.spkts+r.dpkts,
  node('span',r.prediction.stage==='harmless marker'?'Check':pct(r.prediction.mean),'pill '+(r.prediction.flag?'warn':'')),
  familyLabel(r.prediction.family),action(r.case?'Open case':'Review & save',async()=>{
   const id=r.case||(await api('flows/'+r.id,{})).id
   await showCase(id)
  })
 ]),'Completed flows appear after Suricata closes them. Run live check for an alert snapshot.')
}
function drawPrediction(p){
 const box=$('prediction');box.replaceChildren()
 if(!p)return
 const label=p.stage==='harmless marker'?'Known harmless check · Scores excluded from decisions':
 (p.flag?'Flagged for review':'Below alert threshold')+' · '+familyLabel(p.family)
 box.append(node('h3',label),node('p',p.stage+' · '+(Object.keys(p.scores).length>1?'Mean score ':'Attack score ')+pct(p.mean)))
 if(p.conditional_family)box.append(node('p','Only if an attack is independently confirmed, the closest family is '+familyLabel(p.conditional_family)+'.'))
 for(const [key,v] of Object.entries(p.scores)){
  const line=node('div','','row')
  line.append(node('span',key),node('strong',pct(v)))
  box.append(line)
 }
 if(p.forest_effects){
  box.append(node('p','Random Forest · Largest changes in attack score along tree paths'))
  for(const [key,value] of Object.entries(p.forest_effects)){
   const line=node('div','','row')
   line.append(node('span',key.replaceAll('_',' ')),node('strong',(value>0?'+':'')+(100*value).toFixed(1)+' pp'))
   box.append(line)
  }
 }
 box.append(node('p','Family scores compare nine attack types conditional on a suspected attack. Verify with independent evidence.'))
}
function showSummary(ai){
 $('generate').disabled=false
 $('generate').textContent=ai?'Regenerate':'Generate summary'
 $('aiText').textContent=ai?hideIPs(ai.text):'Ask the local language model to interpret this case. Verify its draft against the evidence.'
 $('aiModel').textContent=ai?ai.model+' · Draft · '+stamp(ai.generated):'Qwen3 · On this PC'
}
$('generate').onclick=async()=>{
 const id=selected
 $('generate').disabled=true
 $('aiText').textContent='Generating locally… The first response can take a minute.'
 try{
  const result=await api('cases/'+id+'/summary',{})
  if(selected===id)showSummary(result)
 }catch(e){if(selected===id){$('aiText').textContent=e.message;$('generate').disabled=false}}
}
async function drawMetrics(){
 const d=await api('flow_metrics')
 $('metricIntro').textContent=d.training.toLocaleString()+' training rows · '+d.test.toLocaleString()+' test rows. Real Wi-Fi traffic can differ from the benchmark.'
 if(d.eligible)$('metricIntro').textContent+=' Individual rows use 50%. At the pilot threshold of '+pct(d.threshold)+', the ensemble on '+d.eligible.rows.toLocaleString()+' TCP, UDP and ICMP records had F1 '+pct(d.eligible.F1)+', recall '+pct(d.eligible.Recall)+' and a false positive rate of '+pct(d.eligible.FPR)+'.'
 table('flowResults',['Model','F1','Recall','False positive rate'],Object.entries(d.binary).map(([k,v])=>[k,pct(v.F1),pct(v.Recall),pct(v.FPR)]),'No results')
 table('familyResults',['Family','Test records','Flow F1','CSV F1'],Object.keys(d.flow).filter(k=>!['accuracy','weighted avg'].includes(k)).map(k=>[
  k,d.flow[k].support,pct(d.flow[k]['f1-score']),pct(d.csv[k]['f1-score'])
 ]),'No results')
}
