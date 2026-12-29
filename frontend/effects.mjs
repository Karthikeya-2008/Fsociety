// Small, native browser animations; no external libraries or CDN.
let motion=true,liveAnimations=new Set();
export function setMotion(enabled){motion=enabled;document.documentElement.classList.toggle("no-motion",!enabled);if(!enabled){for(const a of liveAnimations){a.finish?.()}liveAnimations.clear()}}
export function hasMotion(){return motion&&!matchMedia("(prefers-reduced-motion: reduce)").matches}
function keep(animation){liveAnimations.add(animation);animation.finished.catch(()=>{}).finally(()=>liveAnimations.delete(animation));return animation}
export function enter(root){
 if(!hasMotion())return;
 root.querySelectorAll(".enter").forEach((el,i)=>keep(el.animate([{opacity:0,transform:"translateY(12px)"},{opacity:1,transform:"translateY(0)"}],{duration:430,delay:Math.min(i,5)*45,easing:"cubic-bezier(.2,.75,.3,1)"})));
}
export function countTo(el,target,from=0){
 if(!el)return;
 if(!hasMotion()||from===target){el.textContent=String(target);return}
 const start=performance.now(),duration=600;
 const tick=t=>{if(!el.isConnected)return;const p=hasMotion()?Math.min((t-start)/duration,1):1;el.textContent=String(Math.round(from+(target-from)*(1-Math.pow(1-p,3))));if(p<1)requestAnimationFrame(tick)};
 requestAnimationFrame(tick);
}
export function animateGauge(root){root.querySelectorAll("[data-score]").forEach(g=>{const n=Number(g.dataset.score),arc=g.querySelector(".gauge-value"),text=g.querySelector(".gauge-number");if(!hasMotion()){arc.style.strokeDashoffset=String(100-n);text.textContent=String(n);return}arc.getBoundingClientRect();requestAnimationFrame(()=>{if(arc.isConnected)arc.style.strokeDashoffset=String(100-n)});countTo(text,n);})}
let traceAnimations=[];
export function stopTrace(){for(const a of traceAnimations)a.cancel();traceAnimations=[]}
export function pauseTrace(paused){for(const a of traceAnimations){if(paused&&a.playState==="running")a.pause();else if(!paused&&a.playState==="paused")a.play()}}
export function playTrace(root,trace){
 stopTrace();root.dataset.decision=trace.decision;
 const nodes=[...root.querySelectorAll(".pipeline-node")],links=[...root.querySelectorAll(".pipeline-link")];
 if(!hasMotion()){nodes.forEach((n,i)=>n.dataset.state=trace.steps[i]);return}
 const assign=(node,i,status)=>{node.dataset.state=status;node.setAttribute("aria-label",node.querySelector("strong").textContent+": "+status);node.querySelector(".node-state").textContent=status};
 nodes.forEach((n,i)=>assign(n,i,"idle"));links.forEach(l=>l.dataset.state="idle");
 let offset=0;
 nodes.forEach((node,i)=>{
   const status=trace.steps[i];
   if(!["passed","blocked","unknown"].includes(status)){assign(node,i,status);return}
   const delay=offset;offset+=180;
   const a=keep(node.animate([{transform:"translateY(4px)",opacity:.62},{transform:"translateY(0)",opacity:1}],{duration:280,delay,easing:"ease-out"}));
   traceAnimations.push(a);a.finished.then(()=>{if(node.isConnected)assign(node,i,status)}).catch(()=>{});
   if(i>0&&trace.steps[i-1]==="passed"){
     const l=links[i-1];const packet=l?.querySelector("i");
     if(packet){l.dataset.state=status;const b=keep(packet.animate([{transform:"translateX(-12px)",opacity:0},{transform:"translateX(0)",opacity:1},{transform:"translateX(12px)",opacity:0}],{delay:Math.max(0,delay-110),duration:420,easing:"ease-in-out"}));traceAnimations.push(b);}
   }
 });
}
export function intro(){
 const el=document.querySelector("#intro");let seen=false;try{seen=sessionStorage.getItem("fsocietyIntro")==="1";sessionStorage.setItem("fsocietyIntro","1")}catch{}
 if(seen||!hasMotion())return;el.hidden=false;const background=[document.querySelector("main"),document.querySelector(".sidebar")];background.forEach(n=>n.inert=true);document.querySelector("#intro-skip").focus({preventScroll:true});
 const phrases=["Establishing the interface","Preparing security visualization","Opening the command center"];
 let idx=0;const timer=setInterval(()=>{idx++;if(idx<phrases.length)document.querySelector("#intro-status").textContent=phrases[idx]},690);
 const close=()=>{clearInterval(timer);clearTimeout(timeout);el.hidden=true;background.forEach(n=>n.inert=false);document.querySelector("#motion-toggle").focus({preventScroll:true})};
 const timeout=setTimeout(close,2450);document.querySelector("#intro-skip").onclick=close;
}
let toastId;
export function toast(text,kind="info"){
 const node=document.querySelector("#toast-root");node.textContent=text;node.dataset.kind=kind;node.classList.add("visible");clearTimeout(toastId);toastId=setTimeout(()=>node.classList.remove("visible"),4200);
}
export function spotlight(event){
 const card=event.target.closest(".card,.hero"); if(!card||!hasMotion())return;
 const r=card.getBoundingClientRect();card.style.setProperty("--mx",(event.clientX-r.left)+"px");card.style.setProperty("--my",(event.clientY-r.top)+"px");
}
