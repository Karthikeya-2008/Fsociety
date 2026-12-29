export async function api(path,options={}){
 const response=await fetch(path,{...options,headers:{"X-Fsociety":"1",...options.headers}});
 if(response.status===401){location.replace("/login.html");throw Error("Session expired")}
 const data=await response.json();
 if(!response.ok)throw Error(typeof data.detail==="string"?data.detail:"Check the submitted fields.");
 return data;
}
document.querySelector("#logout").onclick=async()=>{await api("/api/logout",{method:"POST"});location.replace("/login.html")};