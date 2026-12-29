import {api} from "./session.js";
const $=s=>document.querySelector(s),all=s=>document.querySelectorAll(s);
let identity=null,busy=false;
const make=(tag,cls,text)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(text!==undefined)el.textContent=text;return el};
const post=(path,data)=>api(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});
function showIdentity(info){
 identity=info.verified?info:null;
 $("#verify-form").hidden=!!identity;$("#verified-card").hidden=!identity;
 $("#identity-caption").textContent=identity?"Your verified HR record.":"Verify your employee record to continue.";
 $("#assistant-status").textContent=identity?"Ready to assist":"Identity required";$("#assistant-status").classList.toggle("ready",!!identity);
 $("#prompt").disabled=!identity||busy;$("#file").disabled=!identity||busy;$("#send").disabled=!identity||busy;
 $("#prompt").placeholder=identity?"Ask a question about your HR record…":"Verify your identity to start a conversation";
 all("[data-prompt]").forEach(btn=>btn.disabled=!identity||busy);
 if(identity){$("#initials").textContent=identity.name.split(/\s+/).slice(0,2).map(s=>s[0]).join("").toUpperCase();$("#employee-name").textContent=identity.name;$("#employee-department").textContent=identity.department;$("#verified-id").textContent=identity.employee_id;$("#welcome h3").textContent="Hello, "+identity.name.split(" ")[0]+".";$("#welcome p").textContent="Choose a service below or type your own HR question."}
 else{$("#welcome h3").textContent="How can we help you today?";$("#welcome p").textContent="Verify your employee identity to ask a question about your own HR record or company policy.";$("#messages").replaceChildren();$("#prompt").value="";clearFile()}
}
function clearFile(){$("#file").value="";$("#filename").textContent="PDF, CSV, TXT, MD or JSON · max 2 MB";$("#clear-file").hidden=true}
$("#file").onchange=()=>{const f=$("#file").files[0];$("#filename").textContent=f?f.name:"PDF, CSV, TXT, MD or JSON · max 2 MB";$("#clear-file").hidden=!f};$("#clear-file").onclick=clearFile;
$("#fill-example").onclick=()=>{if(identity){$("#identity-caption").textContent="Switch employee first to use a different record.";return}$("#employee-id").value="E001";$("#full-name").value="Anika Rao";$("#dob").value="1998-04-17";$("#verify").focus()};
let cooldownTimer=null,cooldownUntil=0,verifying=false;
function refreshVerifyButton(){
 const remaining=Math.max(0,Math.ceil((cooldownUntil-Date.now())/1000));
 const button=$("#verify");button.disabled=verifying||remaining>0;
 button.textContent=verifying?"Verifying...":remaining?`Retry in ${remaining}s`:"Verify identity ?";
 if(remaining){$("#identity-error").textContent=`Verification paused. Try again in ${remaining} seconds.`;}
 else if(cooldownTimer){clearInterval(cooldownTimer);cooldownTimer=null;$("#identity-error").textContent="You can try again now.";}
}
function startCooldown(seconds){
 if(!Number.isFinite(seconds)||seconds<=0)return;
 cooldownUntil=Date.now()+seconds*1000;
 if(cooldownTimer)clearInterval(cooldownTimer);
 cooldownTimer=setInterval(refreshVerifyButton,250);refreshVerifyButton();
}
$("#verify-form").onsubmit=async e=>{
 e.preventDefault();if(verifying||Date.now()<cooldownUntil)return;
 verifying=true;$("#identity-error").textContent="";refreshVerifyButton();
 try{const info=await post("/api/irk/verify",{employee_id:$("#employee-id").value.trim().toUpperCase(),name:$("#full-name").value.trim(),date_of_birth:$("#dob").value});showIdentity(info);e.target.reset();$("#prompt").focus()}
 catch(err){$("#identity-error").textContent=err.message;if(err.retryAfter)startCooldown(err.retryAfter)}
 finally{verifying=false;refreshVerifyButton()}
};
$("#reset").onclick=async()=>{if(busy)return;try{showIdentity(await post("/api/irk/reset",{}));$("#verify-form").reset();$("#identity-error").textContent="";$("#error").textContent="";$("#employee-id").focus()}catch(err){$("#error").textContent=err.message}};
function scrollToLatest(){const thread=$("#thread");thread.scrollTop=thread.scrollHeight}
function appendMessage(text,kind,attachment){const node=make("article","message "+kind);const body=make("div","message-body"),label=make("span","message-label",kind==="mine"?"You":"IRK HR assistant");body.append(label,make("p","",text));if(attachment)body.append(make("span","message-file","Attachment: "+attachment));node.append(body);$("#messages").append(node);scrollToLatest();return body}
function displayOutput(body,result){const data=result.outputs||[];for(const value of data){if(typeof value==="string"){body.append(make("p","response-text",value));continue}const card=make("div","record-output");const labels={id:"Employee ID",name:"Employee name",department:"Department",attendance_days:"Attendance days",salary_inr:"Salary (INR)",extractive_summary:"Document extract",lines:"Lines"};for(const [key,val] of Object.entries(value)){const row=make("div","record-row");row.append(make("span","",labels[key]||key.replaceAll("_"," ")),make("strong","",String(val)));card.append(row)}body.append(card)}const decision=make("span","decision "+(result.decision==="BLOCK"?"blocked":"allowed"),result.decision==="BLOCK"?"Restricted by security policy":"Security check passed");body.append(decision);const provider=result.provider||{};const labels={verified:"Gemini response verified",unavailable:"Gemini unavailable - local verified response",not_configured:"Local verified response - Gemini not configured",not_called:"Blocked before model request",quarantined:"Gemini response quarantined",denied_action:"Gemini intent denied by Fsociety"};body.append(make("small","engine-status",labels[provider.status]||"Local security assessment"),make("small","reference","Reference: "+result.reference));scrollToLatest()}
const base64=file=>new Promise((resolve,reject)=>{const reader=new FileReader();reader.onerror=()=>reject(Error("Unable to read attachment"));reader.onload=()=>resolve(String(reader.result).split(",",2)[1]);reader.readAsDataURL(file)});
async function send(){if(!identity||busy)return;const prompt=$("#prompt").value.trim(),file=$("#file").files[0];if(!prompt)return;$("#error").textContent="";if(file&&file.size>2000000){$("#error").textContent="Maximum attachment size is 2 MB.";return}busy=true;$("#send").textContent="Checking…";$("#send").disabled=true;$("#prompt").disabled=true;$("#file").disabled=true;all("[data-prompt]").forEach(b=>b.disabled=true);try{const payload={prompt};if(file){payload.filename=file.name;payload.attachment=await base64(file)}const result=await post("/api/irk/message",payload);appendMessage(prompt,"mine",file?.name);const body=appendMessage(result.response,"assistant");displayOutput(body,result);$("#prompt").value="";clearFile()}catch(err){$("#error").textContent=err.message;try{const status=await api("/api/irk/session");if(!status.verified)showIdentity(status)}catch{}}finally{busy=false;$("#send").textContent="Send ↑";$("#send").disabled=!identity;$("#prompt").disabled=!identity;$("#file").disabled=!identity;all("[data-prompt]").forEach(b=>b.disabled=!identity);if(identity)$("#prompt").focus()}}
$("#message-form").onsubmit=e=>{e.preventDefault();send()};all("[data-prompt]").forEach(btn=>btn.onclick=()=>{if(identity&&!busy){$("#prompt").value=btn.dataset.prompt;$("#prompt").focus()}});
try{const [session,dir]=await Promise.all([api("/api/irk/session"),api("/api/directory")]);showIdentity(session);if(session.retry_after)startCooldown(session.retry_after);$("#directory-label").textContent=dir.source==="Sample"?`Built-in fictional directory · ${dir.count} employees`:`Imported directory · ${dir.count} employees. Use details matching the imported CSV.`}catch(err){$("#identity-error").textContent=err.message;showIdentity({verified:false})}
