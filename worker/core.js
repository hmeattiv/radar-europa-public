// Publiczny odczyt. Adresy źródeł są stałe. Brak tras do modyfikacji danych.
const F = {
  "CERT Polska": "https://cert.pl/rss.xml",
  "CyberDefence24": "https://cyberdefence24.pl/_rss",
  "Sekurak": "https://sekurak.pl/feed/",
  "NCSC UK": "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml",
  "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
  "SecurityWeek": "https://www.securityweek.com/feed/"
};
const K = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
const delay = 15 * 60 * 1000;
const kevDelay = 6 * 60 * 60 * 1000;
const stamp = () => new Date().toISOString();
async function digest(text) {
  const bytes = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text));
  return [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
const prep = (db, sql, ...values) => db.prepare(sql).bind(...values);
async function batch(db, statements) {
  for (let i = 0; i < statements.length; i += 40) await db.batch(statements.slice(i, i + 40));
}
function decode(text) {
  return String(text ?? "").replace(/^<!\[CDATA\[|\]\]>$/g, "")
    .replace(/&#(x[0-9a-f]+|\d+);/gi, (_, code) => {
      const n = code[0].toLowerCase() === "x" ? parseInt(code.slice(1), 16) : parseInt(code, 10);
      return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "";
    }).replace(/&(amp|lt|gt|quot|apos|nbsp);/gi, (_, n) =>
      ({amp:"&",lt:"<",gt:">",quot:'"',apos:"'",nbsp:" "})[n.toLowerCase()]);
}
function plain(s) { return decode(s).replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim(); }
function field(item, name) {
  const found = item.match(new RegExp("<" + name + "(?:\\s[^>]*)?>([\\s\\S]*?)<\\/" + name + ">","i"));
  return found ? found[1] : "";
}
function parse(xml, feedName, feedUrl) {
  if (/<!DOCTYPE|<!ENTITY|\0/i.test(xml)) throw Error("Niedozwolony XML");
  const items = [...xml.matchAll(/<item(?:\s[^>]*)?>([\s\S]*?)<\/item>/gi)].slice(0, 150);
  const out = new Map(), host = new URL(feedUrl).hostname;
  for (const [, item] of items) {
    const title = plain(field(item,"title")).slice(0, 320), href = decode(field(item,"link")).trim();
    if (!title || !href) continue;
    let url;
    try {
      url = new URL(href, feedUrl);
      if (url.protocol !== "https:" || url.hostname !== host || url.port || url.username || url.password) continue;
      url.hash = "";
      for (const key of [...url.searchParams.keys()])
        if (/^(utm_|fbclid$|gclid$)/i.test(key)) url.searchParams.delete(key);
    } catch { continue; }
    const when = Date.parse(plain(field(item,"pubDate"))), published = Number.isFinite(when) ? new Date(when).toISOString() : null;
    const description = plain(field(item,"description")).slice(0, 2500);
    const tags = [...new Set(((title + " " + description).toUpperCase().match(/\b(?:CVE-\d{4}-\d{4,8}|APT[- ]?\d{1,3}|RANSOMWARE|PHISHING|DDOS|WIPER|MALWARE|VPN|FORTIGATE|EXCHANGE|VMWARE|CISCO|LINUX|WINDOWS|ANDROID|IVANTI|MICROSOFT)\b/g) || []))].sort();
    out.set(url.href, {url:url.href,title,published,tags,lead:excerpt(description),hash:title+"|"+description,source:feedName});
  }
  if (!out.size) throw Error("Kanał nie zawiera poprawnych publikacji");
  return [...out.values()];
}
async function download(url, max) {
  const response = await fetch(url, {redirect:"manual",signal:AbortSignal.timeout(12000),headers:{"user-agent":"RadarEuropa/1.0 (public metadata reader)"}});
  if (!response.ok) throw Error("HTTP " + response.status);
  const size = +(response.headers.get("content-length") || 0);
  if (size > max) throw Error("Limit rozmiaru źródła");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let body = "";
  try {
    while (true) {
      const {done,value} = await reader.read();
      if (done) return body + decoder.decode();
      bytes += value.byteLength;
      if (bytes > max) {
        await reader.cancel();
        throw Error("Limit rozmiaru źródła");
      }
      body += decoder.decode(value,{stream:true});
    }
  } finally { reader.releaseLock(); }
}
async function seed(db) {
  const saved = await prep(db,"SELECT value FROM meta WHERE key='source_version'").first();
  if (saved?.value === SOURCE_VERSION) return;
  const at = stamp(), ops = [];
  for (const c of INITIAL.cases)
    ops.push(prep(db,"INSERT INTO incidents VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record,changed=excluded.changed WHERE incidents.record<>excluded.record",c.id,JSON.stringify(c),at));
  {
    for (const r of INITIAL.news)
      ops.push(prep(db,"INSERT OR IGNORE INTO signals VALUES(?,?,?,?,?,?,?,?)",r.url,r.title,r.published,JSON.stringify(r.tags),r.hash,r.source,r.first_seen,r.changed));
  }
  for (const r of INITIAL.feeds)
    ops.push(prep(db,"INSERT OR IGNORE INTO feeds VALUES(?,?,?,?,?)",r.name,r.attempt,r.success,r.count,r.error));
  for (const [id,v] of Object.entries(INITIAL.kev))
    ops.push(prep(db,"INSERT OR IGNORE INTO kev VALUES(?,?,?,?)",id,v.vendor,v.product,v.added));
  await batch(db,ops);
  await batch(db,[
    prep(db,"INSERT INTO meta VALUES('refresh',?) ON CONFLICT(key) DO NOTHING",INITIAL.at),
    prep(db,"INSERT INTO meta VALUES('kev_refresh',?) ON CONFLICT(key) DO NOTHING",INITIAL.at),
    prep(db,"INSERT INTO meta VALUES('updated',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",at),
    prep(db,"INSERT INTO meta VALUES('source_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",SOURCE_VERSION)
  ]);
}
async function refresh(db) {
  const now = stamp(), limit = new Date(Date.now() - delay).toISOString();
  const claim = await prep(db,"UPDATE meta SET value=? WHERE key='refresh' AND value<?",now,limit).run();
  if (!claim.meta.changes) return;
  await Promise.all(Object.entries(F).map(async ([name,url]) => {
    const attempt = stamp();
    try {
      const rows = parse(await download(url,750000),name,url);
      const ops=[];
      const existing = new Map((await prep(db,"SELECT b.url,b.digest FROM briefs b JOIN signals s ON s.url=b.url WHERE s.source=? ORDER BY s.published DESC LIMIT 300",name).all()).results.map(b=>[b.url,b.digest]));
      let budget=2;
      for(const r of rows){
        const id=await digest(r.hash);
        if(existing.get(r.url)===id)continue;
        const saved=archive.get(r.url);
        const extra=saved?.hash===id?saved.info:(budget-- > 0)?await supplement(r):{};
        const info={lead:r.lead,...extra};
        r.tags=[...new Set([...r.tags,...(info.rows||[]).map(x=>x.cve),...(saved?.hash===id?saved.tags:[])])];
        ops.push(prep(db,"INSERT INTO signals VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET title=excluded.title,published=excluded.published,tags=excluded.tags,hash=excluded.hash,changed=excluded.changed WHERE signals.hash<>excluded.hash",r.url,r.title,r.published,JSON.stringify(r.tags),id,r.source,attempt,attempt),
          prep(db,"INSERT INTO briefs VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET digest=excluded.digest,content=excluded.content",r.url,id,JSON.stringify(info)));
      }
      await batch(db,ops);
      await prep(db,"INSERT INTO feeds VALUES(?,?,?,?,NULL) ON CONFLICT(name) DO UPDATE SET attempt=excluded.attempt,success=excluded.success,count=excluded.count,error=NULL",name,attempt,attempt,rows.length).run();
    } catch (e) {
      await prep(db,"INSERT INTO feeds VALUES(?,?,NULL,0,?) ON CONFLICT(name) DO UPDATE SET attempt=excluded.attempt,error=excluded.error",name,attempt,String(e).slice(0,120)).run();
    }
  }));
  const old = await prep(db,"SELECT value FROM meta WHERE key='kev_refresh'").first();
  if (!old || Date.now()-Date.parse(old.value)>kevDelay) {
    try {
      const doc = JSON.parse(await download(K,2500000));
      if (!Array.isArray(doc.vulnerabilities) || doc.vulnerabilities.length !== doc.count) throw Error("Niepełny katalog KEV");
      const oldCVEs = (await prep(db,"SELECT record FROM incidents").all()).results.flatMap(x => JSON.parse(x.record).cve.map(y => y[0]));
      const newCVEs = (await prep(db,"SELECT tags FROM signals ORDER BY published DESC LIMIT 2000").all()).results.flatMap(x => JSON.parse(x.tags).filter(y => y.startsWith("CVE-")));
      const wanted = new Set([...oldCVEs,...newCVEs,...INITIAL.news.flatMap(x=>x.tags)]);
      await batch(db,doc.vulnerabilities.filter(x => wanted.has(x.cveID)).map(x =>
        prep(db,"INSERT INTO kev VALUES(?,?,?,?) ON CONFLICT(cve) DO UPDATE SET vendor=excluded.vendor,product=excluded.product,added=excluded.added",x.cveID,x.vendorProject,x.product,x.dateAdded)));
      await prep(db,"UPDATE meta SET value=? WHERE key='kev_refresh'",now).run();
      await prep(db,"INSERT INTO feeds VALUES('CISA KEV',?,?,?,NULL) ON CONFLICT(name) DO UPDATE SET attempt=excluded.attempt,success=excluded.success,count=excluded.count,error=NULL",now,now,doc.count).run();
    } catch(e) {
      await prep(db,"INSERT INTO feeds VALUES('CISA KEV',?,NULL,0,?) ON CONFLICT(name) DO UPDATE SET attempt=excluded.attempt,error=excluded.error",now,String(e).slice(0,120)).run();
    }
  }
  await prep(db,"UPDATE meta SET value=? WHERE key='updated'",stamp()).run();
}
const archive=new Map(INITIAL.news.map(r=>[r.url,r]));
async function readData(db) {
  const [a,b,c,d,e] = await Promise.all([
    prep(db,"SELECT record,changed FROM incidents").all(),
    prep(db,"SELECT s.*,b.content,a.content AS interpretation,a.model AS analysis_model,a.created AS analyzed_at FROM signals s LEFT JOIN briefs b ON s.url=b.url AND s.hash=b.digest LEFT JOIN analysis a ON s.url=a.url AND s.hash=a.digest ORDER BY published DESC LIMIT 2000").all(),
    prep(db,"SELECT * FROM feeds ORDER BY name").all(),
    prep(db,"SELECT * FROM kev").all(),
    prep(db,"SELECT value FROM meta WHERE key='updated'").first()
  ]);
  const cases=a.results.map(r=>({...JSON.parse(r.record),changed:r.changed}));
  const news=b.results.map(({content,interpretation,analysis_model,analyzed_at,...r})=>{
    const archived=archive.get(r.url);
    const same=archived?.title===r.title;
    const info=content?JSON.parse(content):same?archived.info:{};
    const brief=same&&(!content||r.hash===archived.hash)?archived.brief:null;
    return {...r,tags:[...new Set([...JSON.parse(r.tags),...(brief?archived.tags:[])])],info,brief,analysis:interpretation?{...JSON.parse(interpretation),model:analysis_model,at:analyzed_at}:null};
  });
  const kev=Object.fromEntries(d.results.map(r=>[r.cve,{cve:r.cve,vendor:r.vendor,product:r.product,added:r.added}]));
  return {cases,news,feeds:c.results.map(r=>({...r,url:F[r.name] || (r.name==="CISA KEV"?K:null)})),kev,changes:[],at:e?.value || INITIAL.at};
}
const common = {
  "x-content-type-options":"nosniff",
  "x-frame-options":"DENY",
  "referrer-policy":"no-referrer",
  "permissions-policy":"camera=(), microphone=(), geolocation=()",
  "cache-control":"no-store"
};
export default {
  async fetch(request,env) {
    const u = new URL(request.url);
    if (request.method !== "GET" && request.method !== "HEAD") return new Response("Method not allowed",{status:405,headers:common});
    if (u.pathname!=="/" && u.pathname!=="/index.html" && u.pathname!=="/dane.json") return new Response("Not found",{status:404,headers:common});
    if (u.pathname!=="/dane.json") return new Response(request.method==="HEAD"?null:HTML,{headers:{...common,"content-type":"text/html; charset=utf-8","content-security-policy":CSP}});
    try {
      if (!env.DB) throw Error("Brak bazy");
      await seed(env.DB);
      const data=await readData(env.DB);
      return new Response(request.method==="HEAD"?null:JSON.stringify(data),{headers:{...common,"content-type":"application/json; charset=utf-8","content-security-policy":"default-src 'none'"}});
    } catch {
      return new Response(JSON.stringify({error:"Baza chwilowo niedostępna"}),{status:503,headers:{...common,"content-type":"application/json; charset=utf-8"}});
    }
  }
};
export {parse,download,seed,refresh,readData,F};
