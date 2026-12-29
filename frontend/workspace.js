import {api} from "./session.js";
const $=s=>document.querySelector(s),me=await api("/api/me");
$("#identity").textContent=me.role+" / HR operations";
const admin=me.role==="admin";
$("#admin").hidden=!admin;
async function refresh(){
 const [dir,events]=await Promise.all([api("/api/directory"),api("/api/events")]);
 $("#source").textContent=dir.source+" · "+dir.count+" employees";
 const reviews=$("#reviews");reviews.replaceChildren();
 const reviewed=new Set(events.map(e=>e.original));
 for(const e of events.filter(e=>e.reviewable&&e.directory===dir.version&&!reviewed.has(e.id)&&Date.now()-Date.parse(e.timestamp)<600000)){
 const row=document.createElement("article");
 row.textContent=e.actions[0].resource+" · "+e.actor+" · "+new Date(e.timestamp).toLocaleTimeString();
 if(admin){
 const reason=document.createElement("input"),button=document.createElement("button");
 reason.placeholder="Enter a justification (10+ characters)";reason.maxLength=300;reason.setAttribute("aria-label","Justification");
 button.textContent="Authorize one admin read";
 button.onclick=async()=>{
 button.disabled=true;
 try{
 const r=await api("/api/review/"+encodeURIComponent(e.id),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({reason:reason.value})});
 row.textContent=r.event.risk.decision+" · "+JSON.stringify(r.output)+"\nAudit "+r.event.id;
 }catch(err){$("#error").textContent=err.message;button.disabled=false}
 };
 row.append(reason,button);
 }
 reviews.append(row);
 }
 if(!reviews.children.length)reviews.textContent="No eligible requests.";
}
async function replace(reset){
 if(!confirm("Replace the current employee directory for all users?"))return;
 try{await api("/api/directory?reset="+reset,{method:"POST",body:reset?null:$("#file").files[0]});$("#error").textContent="";await refresh()}catch(err){$("#error").textContent=err.message}
}
$("form").onsubmit=e=>{e.preventDefault();replace(false)};
$("#reset").onclick=()=>replace(true);$("#refresh").onclick=refresh;await refresh();