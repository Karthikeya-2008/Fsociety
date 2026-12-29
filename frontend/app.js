import {colors,metrics,distribution,escapeHTML as esc,actionStatus} from "./model.mjs";
import {setMotion,hasMotion,enter,countTo,animateGauge,toast} from "./effects.mjs";
const $=s=>document.querySelector(s);
const icons={overview:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',threat:'<path d="M12 3 4 6v6c0 4 3 7 8 9 5-2 8-5 8-9V6l-8-3Z"/><path d="M12 8v5m0 3h.01"/>',monitor:'<circle cx="12" cy="10" r="5"/><path d="M7 10H4v4m13-4h3v4M8 18h8M10 10h.01M14 10h.01"/>',alert:'<path d="M5 18h14l-2-3V9a5 5 0 0 0-10 0v6l-2 3Zm5 3h4"/>',risk:'<path d="M4 17a8 8 0 1 1 16 0H4Zm8-2 4-5"/><circle cx="12" cy="15" r="1"/>',report:'<path d="M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6"/>',input:'<path d="M4 5h16v11H9l-5 4V5Z"/><path d="M8 10h8"/>',shield:'<path d="M12 3 4 6v6c0 4 3 7 8 9 5-2 8-5 8-9V6l-8-3Z"/><path d="m8 12 3 3 5-6"/>',tool:'<path d="M15 3a6 6 0 0 0-7 7L3 15v5h5l5-5a6 6 0 0 0 7-7l-4 3-3-3 2-5Z"/>',output:'<circle cx="10" cy="10" r="6"/><path d="m14.5 14.5 5 5m-12-9 2 2 3-4"/>',response:'<path d="M4 4h16v12H9l-5 4V4Zm4 6h8m-8 3h5"/>',audit:'<rect x="5" y="4" width="14" height="16" rx="2"/><path d="M9 8h6m-6 4h6m-6 4h4"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',check:'<path d="m5 12 4 4 10-10"/>',arrow:'<path d="M5 12h14m-5-5 5 5-5 5"/>'};
const icon=name=>'<span class="nav-icon" aria-hidden="true"><svg viewBox="0 0 24 24">'+(icons[name]||icons.overview)+'</svg></span>';
const sections=[["Overview","overview"],["Threat Detection","threat"],["Agent Monitoring","monitor"],["Security Alerts","alert"],["Risk Assessment","risk"],["Reports","report"]];
const pickBadge=value=>["ALLOW","BLOCK","Low","Medium","High","Critical","Executed","Denied","Quarantined"].includes(value)?value:"neutral";
const badge=value=>'<span class="badge '+pickBadge(value)+'">'+esc(value)+'</span>';
const asNum=v=>Number.isFinite(Number(v))?Number(v):0;
const score=v=>Math.max(0,Math.min(100,asNum(v)));
const fmtTime=e=>new Date(e.timestamp).toLocaleString([], {month:"short",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit"});
let events=[],agents=[],page="Overview",online=null,refreshing=false,motionOff=false,renderedPage="",metricValues=[0,0,0,0],lastEventFingerprint="",chartValues={};
try{motionOff=localStorage.getItem("fsocietyMotion")==="off"}catch{}
if(matchMedia("(prefers-reduced-motion: reduce)").matches)motionOff=true;
setMotion(!motionOff);
function motionButton(){const b=$("#motion-toggle");b.setAttribute("aria-pressed",String(motionOff));b.innerHTML=(motionOff?"Motion off":"Motion on")+' <span class="switch"></span>'}
motionButton();
async function api(path,options={}){
 const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),30000);
 try{const res=await fetch("/api/"+path,{...options,signal:controller.signal,cache:"no-store",headers:{...options.headers,"X-Fsociety":"1"}});if(res.status===401)location.replace("/login.html");if(!res.ok)throw Error("Request failed ("+res.status+"). Check the server and retry.");return await res.json()}catch(e){if(e.name==="AbortError")throw Error("Request timed out. Check the server; review the audit log before retrying.");throw e}finally{clearTimeout(timer)}
}
const alerts=()=>events.filter(e=>e.risk.decision==="BLOCK");
const count=p=>events.filter(p).length;
const summary=e=>e.threats.map(t=>t.kind.replaceAll("_"," ")).join(", ")||e.actions.find(a=>!a.allowed)?.reason||e.prompt;
const empty=(msg,ic="audit")=>'<div class="empty">'+icon(ic)+'<span>'+esc(msg)+'</span></div>';
function nav(){
 $("#nav").innerHTML=sections.map(([n,i])=>'<button type="button" class="'+(page===n?"active":"")+'" data-page="'+esc(n)+'" '+(page===n?'aria-current="page"':'')+'>'+icon(i)+'<span>'+esc(n)+'</span></button>').join("");
}
function changePage(n){
 if(!sections.some(([p])=>p===n))return;
 page=n;render({animate:true});window.scrollTo({top:0,behavior:"auto"});
}
const providerLabel=p=>({verified:"Gemini verified",unavailable:"Local fallback (Gemini unavailable)",not_configured:"Local verified",not_called:"Model not called",quarantined:"Model quarantined",denied_action:"Model intent denied"}[p?.status]||"Local assessment");
function verificationTrace(e){
 if(!e.verification)return "";
 const fields=[["identity","Identity"],["input","Prompt inspection"],["attachment","File screening"],["authorization","Authorization"],["gemini","Gemini"],["output","Output inspection"],["release","Release"]];
 const provider=e.provider||{},tokens=Number.isInteger(provider.total_tokens)?" ? "+provider.total_tokens+" tokens":"";
 return '<details open class="verification-detail"><summary>Gateway verification</summary><div class="verify-provider"><strong>'+esc(providerLabel(provider))+'</strong><span class="fine">'+esc((provider.model||"Local gateway")+tokens+(provider.reason?" ? "+provider.reason.replaceAll("_"," "):""))+'</span></div><div class="verify-stages">'+fields.map(([key,label])=>{const status=e.verification[key]||"skipped";return '<div class="verify-step"><span>'+esc(label)+'</span><span class="verify-state" data-status="'+esc(status)+'">'+esc(status.replaceAll("_"," "))+'</span></div>'}).join("")+'</div></details>';
}
function rows(list){
 if(!list.length)return empty("No interactions recorded yet. Submit a request in the IRK Solutions employee portal.");
 return '<div class="table" tabindex="0" aria-label="Security interactions"><table><thead><tr><th>Interaction / time</th><th>Source / agent</th><th>Risk score</th><th>Decision</th><th>Tool activity</th></tr></thead><tbody>'+list.map(e=>'<tr><td><strong>'+esc(e.prompt)+'</strong><div class="muted">'+esc(fmtTime(e))+'</div></td><td><strong>'+esc(e.tenant||"Direct API")+'</strong><div class="fine mono">'+esc(e.agent)+'</div>'+(e.provider?'<div class="fine provider-label">'+esc(providerLabel(e.provider))+'</div>':"")+'</td><td>'+badge(e.risk.category)+' <strong>'+score(e.risk.score)+'</strong></td><td>'+badge(e.risk.decision)+'</td><td>'+esc(e.actions.map(a=>a.tool+" · "+actionStatus(a)).join(", ")||"No tool call")+'</td></tr>').join("")+'</tbody></table></div>';
}
function chart(){
 const dist=distribution(events),total=events.length;
 let pos=0;const stops=dist.filter(d=>d.count).map(d=>{const start=pos;pos+=d.count/total*100;return d.color+" "+start+"% "+pos+"%"});
 const color=stops.length?'conic-gradient('+stops.join(",")+")":"#293947";
 return '<div class="risk-layout"><div class="donut" style="--dist:'+color+'" aria-label="'+total+' total interactions"><div class="donut-inner"><strong>'+total+'</strong><small>Interactions</small></div></div><div>'+dist.map(d=>'<div class="riskbar"><span class="riskbar-label"><i class="legend-dot" style="background:'+d.color+'"></i>'+d.category+'</span><div class="track"><div class="fill" data-chart="'+d.category+'" style="width:'+(total?100*d.count/total:0)+'%;background:'+d.color+'"></div></div><span>'+d.count+'</span></div>').join("")+'</div></div><p class="fine">Weighted severity scores, not attack probabilities.</p>';
}
function activity(list){
 if(!list.length)return empty("No blocked events recorded.", "shield");
 return list.slice(0,5).map(e=>'<div class="event"><div class="event-title"><span class="event-icon '+(e.risk.decision==="ALLOW"?"safe":"")+'">'+icon(e.risk.decision==="ALLOW"?"check":"threat")+'</span><div class="event-info"><strong>'+esc(summary(e))+'</strong><div class="fine">'+esc(e.tenant||e.agent)+" · "+esc(fmtTime(e))+'</div></div></div>'+badge(e.risk.category)+'</div>').join("");
}
function overview(){
 const values=metrics(events),labels=["Total interactions","Threats detected","Unauthorized operations","Blocked interactions"],ics=["monitor","threat","lock","alert"];
 return '<div class="overview-toolbar"><div class="client-context"><span class="client-mark">IRK</span><div><strong>IRK Solutions</strong><span class="fine">Protected application: Employee HR assistant</span></div></div><a class="primary" href="/irk" target="_blank" rel="noopener">Open employee portal '+icon("arrow")+'</a></div><div class="metrics">'+labels.map((label,i)=>'<article class="card metric-card enter"><div class="metric-overline"><span>'+label+'</span><span class="metric-icon">'+icon(ics[i])+'</span></div><div class="metric '+(i===3?"danger":"")+'" data-metric="'+i+'" data-target="'+values[i]+'">'+values[i]+'</div></article>').join("")+'</div><div class="columns"><article class="card enter"><div class="header-row"><h2>Risk distribution</h2></div><p class="section-sub">Severity across recorded interactions</p>'+chart()+'</article><article class="card enter"><div class="header-row"><h2>Security activity</h2><button class="ghost" data-route="Security Alerts">View alerts</button></div><p class="section-sub">Latest blocked interactions</p>'+activity(alerts())+'</article></div><article class="card enter"><div class="header-row"><h2>Recent interactions</h2><button class="ghost" data-route="Agent Monitoring">Monitor agents</button></div>'+rows(events.slice(0,8))+'</article>';
}
function gauge(event){
 const severity=colors[event.risk.category]||"#7cd9e2",n=score(event.risk.score);
 return '<div class="risk-summary"><div class="gauge" data-score="'+n+'" style="--severity:'+severity+'" role="meter" aria-label="Risk score" aria-valuemin="0" aria-valuemax="100" aria-valuenow="'+n+'"><svg viewBox="0 0 126 126" aria-hidden="true"><circle class="gauge-track" cx="63" cy="63" r="53"/><circle class="gauge-value" cx="63" cy="63" r="53" pathLength="100"/></svg><div class="gauge-center"><span class="gauge-number">'+n+'</span><small>OF 100</small></div></div><div>'+badge(event.risk.category)+'<strong>'+esc(event.risk.category)+' risk</strong>'+badge(event.risk.decision)+'<p>'+asNum(event.latency_ms).toFixed(2)+' ms backend assessment</p></div></div>';
}
function assessment(event){
 return gauge(event)+'<div class="risk-detail">'+verificationTrace(event)+'<details open><summary>Risk factors ('+event.risk.reasons.length+')</summary><ul>'+event.risk.reasons.map(r=>'<li>'+esc(r)+'</li>').join("")+'</ul></details><details '+(event.threats.length?"open":"")+'><summary>Detected threats ('+event.threats.length+')</summary>'+(event.threats.length?'<div style="padding:0 12px 10px">'+event.threats.map(t=>'<div class="threat"><strong>'+esc(t.kind.replaceAll("_"," "))+'</strong>'+esc(t.reason)+' <span class="fine">['+esc(t.source)+']</span></div>').join("")+'</div>':'<p class="muted" style="padding:0 12px">No suspicious instructions recorded.</p>')+'</details><details open><summary>Tool execution ('+event.actions.length+')</summary><div style="padding:0 12px 8px">'+(event.actions.length?event.actions.map(a=>'<div class="action-row"><div><strong>'+esc(a.tool)+'</strong><small>'+esc(a.resource||"No resource")+' · '+esc(a.reason)+'</small></div>'+badge(actionStatus(a))+'</div>').join(""):'<p class="muted">No tool execution recorded.</p>')+'</div></details><p class="muted">'+esc(event.risk.recommendation)+'</p></div><div class="audit-id">AUDIT EVENT · '+esc(event.id)+'<br>'+esc(fmtTime(event))+'</div>';
}
function agentMonitoring(){return '<article class="card enter"><h2>IRK Solutions agents</h2>'+(agents.length?agents.map(a=>'<div class="agent-card"><div class="agent-avatar">'+icon("monitor")+'</div><div><strong>'+esc(a.id==="hr-viewer"?"Employee HR assistant":"HR administrator")+'</strong><span class="fine">'+esc(a.id)+' · '+count(e=>e.agent===a.id)+' interactions</span><div>'+a.tools.map(t=>'<span class="chip">'+esc(t)+'</span>').join("")+'</div></div></div>').join(""):empty("Agent profiles unavailable."))+'</article><article class="card enter"><h2>Tool activity</h2>'+rows(events.filter(e=>e.actions.length))+'</article>'}
function assessments(list,title,desc){
 return '<article class="card enter"><h2>'+title+'</h2><p class="section-sub">'+desc+'</p>'+rows(list)+'</article><div class="columns">'+list.slice(0,20).map(e=>'<article class="card enter"><h3>'+esc(e.prompt)+'</h3><div class="muted">'+esc(e.agent)+' · '+esc(fmtTime(e))+'</div>'+assessment(e)+'</article>').join("")+'</div>';
}
function reports(){
 return '<article class="card report-card enter"><div><h2>Export audit report</h2><p>Actual recorded interactions, permission decisions and risk assessments.</p></div><button id="export" class="primary" '+(!online?"disabled":"")+'>Download JSON '+icon("report")+'</button></article><article class="card enter"><h2>Audit history</h2>'+rows(events)+'</article>';
}
function render({animate=false}={}){
 const changed=renderedPage!==page;
 if(changed||!$("#nav").children.length)nav();
 $("#page-title").textContent=page==="Overview"?"Security overview":page;$("#crumb").textContent=page;
 let html=page==="Overview"?overview():page==="Threat Detection"?assessments(events.filter(e=>e.threats.length),"Detected threats","Suspicious instructions and quarantined model responses recorded by the input and output gateways."):page==="Agent Monitoring"?agentMonitoring():page==="Security Alerts"?assessments(alerts(),"Blocked security events","Recorded events stopped or quarantined by the backend."):page==="Risk Assessment"?'<article class="card enter"><h2>Risk distribution</h2>'+chart()+'</article>'+assessments(events,"Interaction risk","Risk score explanations across recorded interactions."):reports();
 $("#content").innerHTML='<div class="content-grid">'+html+'</div>';renderedPage=page;
 const root=$("#content");if(animate||changed)enter(root);animateGauge(root);
 if(root.querySelector("[data-chart]")){const d=distribution(events);root.querySelectorAll("[data-chart]").forEach(el=>{const item=d.find(x=>x.category===el.dataset.chart),target=events.length?item.count/events.length*100:0,prev=chartValues[item.category]??0;if(hasMotion()&&prev!==target){el.style.width=prev+"%";el.getBoundingClientRect();requestAnimationFrame(()=>{if(el.isConnected)el.style.width=target+"%"})}chartValues[item.category]=target})}
 if(page==="Overview"){
  const values=metrics(events);root.querySelectorAll("[data-metric]").forEach(el=>countTo(el,asNum(el.dataset.target),metricValues[Number(el.dataset.metric)]||0));metricValues=values;
 }
 if(page==="Reports")$("#export").onclick=downloadReport;
}
function updateStatus(){
 const el=$("#connection");el.className="status-pill"+(online===false?" offline":online===null?" waiting":"");el.innerHTML='<span class="status-dot"></span>'+(online===null?"Checking connection":online?"Gateway online":"Gateway unavailable");
}
async function refresh(){
 if(refreshing)return;refreshing=true;const previousOnline=online,previousAgents=JSON.stringify(agents);
 try{const [newEvents,newAgents]=await Promise.all([api("events"),api("agents")]);const finger=newEvents.map(e=>e.id).join("|");events=newEvents;agents=newAgents;online=true;const changed=finger!==lastEventFingerprint||previousAgents!==JSON.stringify(agents);lastEventFingerprint=finger;if(changed||previousOnline!==online)render()}catch{online=false;if(previousOnline!==online){if(page==="Reports")render();toast("Gateway connection unavailable","error")}}finally{updateStatus();refreshing=false}
}
async function downloadReport(){
 try{const report=await api("report"),url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=document.createElement("a");a.href=url;a.download="fsociety-security-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);toast("Audit report downloaded")}catch(e){toast(e.message,"error")}
}
document.addEventListener("click",e=>{
 const target=e.target.closest("button");if(!target)return;
 if(target.dataset.page){changePage(target.dataset.page);return}
 if(target.dataset.route){changePage(target.dataset.route);return}
});
$(".brand").onclick=e=>{e.preventDefault();changePage("Overview")};
$("#motion-toggle").onclick=()=>{motionOff=!motionOff;setMotion(!motionOff);try{localStorage.setItem("fsocietyMotion",motionOff?"off":"on")}catch{}motionButton();render();toast(motionOff?"Animations disabled":"Animations enabled")};
render({animate:true});refresh();setInterval(refresh,3000);
