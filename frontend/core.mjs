// Canvas-projected 3D geometry. Illustrative only, never a live network topology.
import {hasMotion} from "./effects.mjs";
export function attachCore(canvas,tone="idle"){
 const ctx=canvas?.getContext("2d");if(!ctx)return ()=>{};
 let running=true,frame=0,visible=true,mouse=[0,0],angle=0,last=0;
 const points=[],rings=5,segs=18;
 for(let j=0;j<=rings;j++){const phi=Math.PI*j/rings;for(let k=0;k<segs;k++){const theta=2*Math.PI*k/segs;points.push([Math.sin(phi)*Math.cos(theta),Math.cos(phi),Math.sin(phi)*Math.sin(theta)])}}
 const orbit=Array.from({length:9},(_,i)=>[Math.cos(i*Math.PI*2/9)*1.62,Math.sin(i*2.4)*.33,Math.sin(i*Math.PI*2/9)*1.62]);
 function project(p,w,h,scale){let [x,y,z]=p;const c=Math.cos(angle+mouse[0]*.23),s=Math.sin(angle+mouse[0]*.23);let X=x*c-z*s,Z=x*s+z*c;const tilt=.32+mouse[1]*.16;let Y=y*Math.cos(tilt)-Z*Math.sin(tilt);Z=y*Math.sin(tilt)+Z*Math.cos(tilt);const depth=3.5/(4.3-Z);return [w/2+X*scale*depth,h/2+Y*scale*depth,Z]}
 function draw(t=0){
  if(!running||!canvas.isConnected)return;
  if(!visible||document.hidden){frame=0;return}
  const w=canvas.clientWidth,h=canvas.clientHeight;if(w<1||h<1){frame=0;return}
  const dpr=Math.min(devicePixelRatio||1,2);if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr)}
  ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,w,h);
  if(hasMotion())angle+=(last?Math.min(t-last,40):16)*.00036;last=t;
  const scale=Math.min(w*.245,h*.39),col=tone==="BLOCK"?"255,100,128":tone==="ALLOW"?"73,238,177":"83,218,213";
  const g=ctx.createRadialGradient(w/2,h/2,0,w/2,h/2,scale*1.8);g.addColorStop(0,"rgba("+col+",.12)");g.addColorStop(1,"rgba("+col+",0)");ctx.fillStyle=g;ctx.fillRect(0,0,w,h);
  const pp=points.map(p=>project(p,w,h,scale));function line(a,b,alpha){ctx.beginPath();ctx.moveTo(a[0],a[1]);ctx.lineTo(b[0],b[1]);ctx.strokeStyle="rgba("+col+","+alpha+")";ctx.lineWidth=.8;ctx.stroke()}
  for(let j=0;j<=rings;j++)for(let k=0;k<segs;k++){const i=j*segs+k,a=pp[i];line(a,pp[j*segs+(k+1)%segs],.13+(a[2]+1)*.15);if(j<rings)line(a,pp[(j+1)*segs+k],.11+(a[2]+1)*.16)}
  orbit.forEach((p,i)=>{const a=project(p,w,h,scale);const b=pp[(i*13)%pp.length];line(a,b,.24);ctx.beginPath();ctx.arc(a[0],a[1],2.2,0,Math.PI*2);ctx.fillStyle="rgba("+col+",.8)";ctx.fill();ctx.beginPath();ctx.arc(a[0],a[1],6,0,Math.PI*2);ctx.strokeStyle="rgba("+col+",.23)";ctx.stroke()});
  ctx.beginPath();ctx.ellipse(w/2,h/2,scale*1.48,scale*.36,-.22,0,Math.PI*2);ctx.strokeStyle="rgba("+col+",.18)";ctx.stroke();
  ctx.beginPath();ctx.arc(w/2,h/2,scale*.22,0,Math.PI*2);ctx.strokeStyle="rgba("+col+",.65)";ctx.lineWidth=1.5;ctx.stroke();
  ctx.fillStyle="rgba("+col+",.9)";ctx.font="bold 16px system-ui";ctx.textAlign="center";ctx.textBaseline="middle";ctx.fillText("F",w/2,h/2);
  frame=hasMotion()?requestAnimationFrame(draw):0;
 }
 const kick=()=>{if(!frame&&running&&visible&&!document.hidden)frame=requestAnimationFrame(draw)};
 const intersection=new IntersectionObserver(entries=>{visible=entries[0].isIntersecting;if(visible)kick();else{cancelAnimationFrame(frame);frame=0}});
 intersection.observe(canvas);
 const resize=new ResizeObserver(kick);resize.observe(canvas);
 const pointer=e=>{const r=canvas.getBoundingClientRect();mouse=[(e.clientX-r.left)/r.width*2-1,(e.clientY-r.top)/r.height*2-1];kick()};
 canvas.addEventListener("pointermove",pointer);document.addEventListener("visibilitychange",kick);kick();
 return ()=>{running=false;cancelAnimationFrame(frame);intersection.disconnect();resize.disconnect();canvas.removeEventListener("pointermove",pointer);document.removeEventListener("visibilitychange",kick)};
}
