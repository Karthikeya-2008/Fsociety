const $=s=>document.querySelector(s);
fetch("/auth/config").then(r=>r.json()).then(c=>$("#google").hidden=!c.google);
$("form").onsubmit=async e=>{
 e.preventDefault();
 try{
 const r=await fetch("/auth/login",{method:"POST",headers:{"X-Fsociety":"1","Content-Type":"application/json"},body:JSON.stringify({role:$("#role").value,code:$("#code").value})});
 if(r.ok) location.replace("/");
 else $("#error").textContent=(await r.json()).detail;
 }catch{$("#error").textContent="Server unavailable"}
};