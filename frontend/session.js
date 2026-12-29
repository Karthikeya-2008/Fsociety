export async function api(path,options={}){
 const response=await fetch(path,{...options,headers:{"X-Fsociety":"1",...options.headers}});
 if(response.status===401){location.replace("/login.html");throw Error("Session expired")}
 const data=await response.json();
 if(!response.ok){const error=Error(typeof data.detail==="string"?data.detail:"Check the submitted fields.");error.status=response.status;error.retryAfter=Number(response.headers.get("Retry-After"))||0;throw error}
 return data;
}
let meRequest;
export function getMe(){return meRequest??=api("/api/me")}
const make=(tag,cls,text)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(text!==undefined)el.textContent=text;return el};
function avatar(me,name,large=false){
 const el=make("span","account-avatar"+(large?" large":""));
 const initials=name.trim().split(/\s+/).slice(0,2).map(p=>Array.from(p)[0]?.toUpperCase()).join("")||"?";
 el.textContent=initials;el.setAttribute("aria-hidden","true");
 if(me.picture){const image=make("img");image.alt="";image.referrerPolicy="no-referrer";image.addEventListener("error",()=>image.remove());image.src=me.picture;el.append(image)}
 return el;
}
async function mountAccount(){
 const slot=document.querySelector("#account");if(!slot)return;
 slot.textContent="Loading account…";
 try{
 const me=await getMe(),role=me.role==="admin"?"Administrator":"SOC analyst",name=me.name||me.email||role,google=me.provider==="google"||me.actor?.startsWith("google-");
 const menu=make("details","account-menu"),trigger=make("summary","account-trigger"),identity=make("span","account-identity");
 identity.append(make("strong","account-name",name),make("span","account-role",role));
 trigger.append(avatar(me,name),identity,make("span","account-chevron","⌄"));
 trigger.setAttribute("aria-label","Signed in as "+name+", "+role+". Account menu");
 const panel=make("div","account-panel"),profile=make("div","account-profile"),details=make("div","account-profile-text");
 details.append(make("strong","account-full-name",name),make("span","account-email",me.email||(google?"Sign in again to refresh your profile":"Local workspace account")));
 profile.append(avatar(me,name,true),details);
 const meta=make("div","account-meta");meta.append(make("span","account-meta-label","Workspace role"),make("strong","account-meta-value",role),make("span","account-meta-label","Sign-in method"),make("strong","account-meta-value",google?"Google":"Workspace access code"));
 const button=make("button","account-logout","Sign out");button.type="button";button.id="logout";
 const notice=make("p","account-error");notice.setAttribute("role","alert");
 button.onclick=async()=>{button.disabled=true;notice.textContent="";try{await api("/api/logout",{method:"POST"});location.replace("/login.html")}catch(err){button.disabled=false;notice.textContent=err.message}};
 panel.append(profile,meta,button,notice);menu.append(trigger,panel);slot.replaceChildren(menu);
 document.addEventListener("click",e=>{if(menu.open&&!menu.contains(e.target))menu.open=false});
 document.addEventListener("keydown",e=>{if(e.key==="Escape"&&menu.open){menu.open=false;trigger.focus()}});
 }catch{slot.textContent="Account unavailable";}
}
mountAccount();
