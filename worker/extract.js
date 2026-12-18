// Publiczne sygnały. Przechowujemy krótkie opisy i fakty techniczne, bez HTML.
function clean(s) {
  return plain(decode(s.trim())).replace(/\s*(?:\[\.\.\.\]|The post .*? appeared first on .*|Artykuł .+? pochodzi z serwisu .*|Czytaj dalej.*)$/i,"").trim();
}
function excerpt(s) {
  const cleaned=clean(s);
  if(cleaned.length<=420)return cleaned;
  const prefix=cleaned.slice(0,420);
  return prefix.slice(0,Math.max(prefix.lastIndexOf(". ")+1,prefix.lastIndexOf(" ",390)))+"…";
}
function certRows(html) {
  const out=[];
  for(const [table] of html.matchAll(/<tbody\b[^>]*>[\s\S]*?<\/tbody>/gi)) {
    const cells=[...table.matchAll(/<td\b[^>]*>([\s\S]*?)<\/td>/gi)].map(x=>clean(x[1]));
    const get=label=>{const i=cells.findIndex(c=>c.startsWith(label));return i===-1?"":cells[i+1]||""};
    const cve=get("CVE ID").match(/^CVE-\d{4}-\d{4,8}$/)?.[0];
    const versions=get("Podatne wersje").slice(0,240);
    const product=get("Nazwa podatnego").slice(0,100);
    const weakness=get("Typ podatności").slice(0,180);
    if(cve&&(versions||weakness))out.push({cve,product,versions,weakness});
  }
  return out.slice(0,24);
}
function articleFacts(html,r) {
  if(r.source==="CERT Polska"){
    const rows=certRows(html);
    if(rows.length)return {rows};
  }
  const doc=html.replace(/<(script|style|nav|footer|aside|form)\b[^>]*>[\s\S]*?<\/\1>/gi," ");
  const section=doc.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i)?.[1]||doc.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i)?.[1]||"";
  const sentences=[...section.matchAll(/<p\b[^>]*>([\s\S]*?)<\/p>/gi)].slice(0,24)
    .flatMap(m=>clean(m[1]).split(/(?<=[.!?])\s+(?=[A-ZĄĆĘŁŃÓŚŻŹ0-9])/))
    .filter(x=>x.length>55&&x.length<310&&!/cookies|newsletter|polityk[ai] prywat|sponsored|subscribe|https?:|czytaj też|reklama|copyright|zaloguj|sign up/i.test(x)
      && !r.lead.includes(x.slice(0,42)) && x!==r.title);
  const fact=sentences.find(x=>/CVE-|KB\d{5,}|fixe[ds]|patched|affected|version |wersj|aktualizacj|ujawni|dane |potwierdz|wykry|[0-9]{2,}/i.test(x))||sentences[0];
  return fact?{fact}:{};
}
async function supplement(r){
  const u=new URL(r.url);
  if(u.origin!==new URL(F[r.source]).origin||u.search||!/^\/[a-z0-9][a-z0-9_\-./%]+$/i.test(u.pathname))return {};
  try{return articleFacts(await download(r.url,900000),r)}catch{return {}}
}
export {certRows,articleFacts};
