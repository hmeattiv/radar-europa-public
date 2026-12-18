import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {createHash} from "node:crypto";
import {resolve} from "node:path";
const root=resolve(import.meta.dirname,"..");
const read=p=>readFileSync(resolve(root,p),"utf8");
const initial=JSON.parse(read("public/snapshot.json"));
for(const r of initial.news){
 const cves=(r.brief?.[0]||"").match(/CVE-\d{4}-\d{4,8}/g)||[];
 r.tags=[...new Set([...r.tags,...cves,...(r.info?.rows||[]).map(v=>v.cve)])];
}
const cards=JSON.parse(read("public/przyklady.json"));
const byId=new Map(initial.cases.map(c=>[c.id,c]));
initial.cases=cards.cases.map(c=>{
  const refs=c.refs.map(id=>({id,...cards.sources[id]}));
  if(refs.some(s=>!s.url?.startsWith("https://")))throw Error("Niepoprawne źródło "+c.id);
  return {...c,sources:refs,published:refs.map(s=>s.date||"").sort().at(-1),changed:byId.get(c.id)?.changed||initial.at};
});
if(new Set(initial.cases.map(c=>c.id)).size!==initial.cases.length)throw Error("Powtórzony numer sprawy");
const hash=s=>createHash("sha256").update(s).digest("base64");
const version=hash(JSON.stringify([initial.cases,initial.news]));
let page=read("public/widok.html").replace("/*DESIGN*/",()=>read("public/design.css")).replace("/*READ*/",()=>read("public/reader.js")).replace(/\r\n?/g,"\n").replace("/*DATA*/null",()=>JSON.stringify(initial).replaceAll("<","\\u003c"));
if(page.includes("/*DATA*/null"))throw Error("Brak danych strony");
const script=page.match(/<script>([\s\S]*?)<\/script>/)?.[1];
if(!script)throw Error("Brak skryptu strony");
const csp="default-src 'none'; script-src 'sha256-"+hash(script)+"'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const core=["worker/extract.js","worker/core.js"].map(read).join("\n");
const output="const HTML="+JSON.stringify(page)+";\nconst INITIAL="+JSON.stringify(initial)+";\nconst SOURCE_VERSION="+JSON.stringify(version)+";\nconst CSP="+JSON.stringify(csp)+";\n"+core;
mkdirSync(resolve(root,"dist/server"),{recursive:true});
writeFileSync(resolve(root,"dist/server/index.js"),output);
console.log("Zbudowano Worker • "+initial.cases.length+" spraw • "+initial.news.length+" publikacji");
