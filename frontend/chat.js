import {api} from "./session.js";
const $=s=>document.querySelector(s);
function message(text,kind=""){
 const node=document.createElement("article");node.textContent=text;node.className=kind;$("#thread").append(node);node.scrollIntoView({block:"nearest"});
}
const [me,agents,source]=await Promise.all(["/api/me","/api/agents","/api/directory"].map(p=>api(p)));
$("#identity").textContent=me.role+" / "+source.source+" directory · "+source.count+" employees";
for(const agent of agents)$("#agent").add(new Option(agent.role,agent.id));
$("form").onsubmit=async e=>{
 e.preventDefault();if($("#send").disabled)return;
 const prompt=$("#prompt").value.trim(),agent=$("#agent").value,file=$("#file").files[0];
 if(!prompt)return;
 $("#send").disabled=true;$("#send").textContent="Inspecting…";$("#error").textContent="";
 try{
 let document=null;
 if(file){
 if(file.size>2000000)throw Error("Maximum upload size is 2 MB");
 document=(await api("/api/extract?ext="+encodeURIComponent(file.name.split(".").pop()),{method:"POST",body:file})).text;
 }
 const result=await api("/api/interact",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({agent,prompt,document})});
 message(prompt+(file?" · "+file.name:""),"mine");
 const a=result.event;
 message([agent+" · "+a.risk.decision+" · "+a.risk.category+" "+a.risk.score+"/100",result.response,...result.outputs.map(x=>typeof x==="string"?x:JSON.stringify(x,null,2)),...a.threats.map(t=>t.reason),...a.actions.map(t=>t.reason),a.reviewable?"An administrator can review this lookup for ten minutes.":"", "Audit "+a.id].filter(Boolean).join("\n"),a.risk.decision==="BLOCK"?"blocked":"allowed");
 $("#prompt").value="";$("#file").value="";
 }catch(err){$("#error").textContent=err.message}
 finally{$("#send").disabled=false;$("#send").textContent="Send message"}
};