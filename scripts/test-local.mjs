import assert from "node:assert/strict";
import {spawnSync} from "node:child_process";
import {createContext,runInContext} from "node:vm";
import {openDatabase} from "./database.mjs";
import {completionRequest,generate,settings} from "./providers.mjs";
import {normalizeAnalysis,choose} from "./analysis-request.mjs";

const build=spawnSync(process.execPath,["scripts/build.mjs"],{stdio:"inherit"});
assert.equal(build.status,0);
const {default:app,seed,refresh,readData,F}=await import("../dist/server/index.js");
const DB=openDatabase(":memory:");
const original=globalThis.fetch;
globalThis.fetch=async (url)=>{
  if(url.includes("kev-data"))return Response.json({count:0,vulnerabilities:[]});
  const source=new URL(url);
  return new Response("<rss><channel><item><title>Test publicznego opisu</title><link>"+source.origin+"/test-radar</link><description>Przykład informacji o aktualizacji</description><pubDate>Fri, 18 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>");
};
try{
  const request=(path,method="GET")=>new Request("http://127.0.0.1:8080"+path,{method});
  await seed(DB);
  assert.equal((await app.fetch(request("/"),{DB})).status,200);
  assert.equal((await app.fetch(request("/zadania/analiza","POST"),{DB})).status,405);
  await refresh(DB);
  const {news}=await readData(DB);
  assert.equal(news.length,Object.keys(F).length);
  assert.ok(news[0].info.lead.includes("aktualizacji"));
  assert.equal(choose(news,2).length,2);
  const html=await (await app.fetch(request("/"),{DB})).text();
  const publications=Array.from({length:17},(_,index)=>({...news[0],url:"https://example.test/article/"+index}));
  const pageScript=html.match(/<script>([\s\S]*?)<\/script>/)[1]
    .replace(/^const data=.*;$/m,()=>`const data=${JSON.stringify({cases:[],news:publications,feeds:[],kev:{},at:new Date().toISOString()})};`);
  const storage=new Map();
  function profile(preferences=new Map()){
    const elements=new Map();
    const element=id=>{
      if(!elements.has(id))elements.set(id,{dataset:{},events:{},value:"",
        setAttribute(){},focus(){},querySelectorAll(){return []},
        addEventListener(name,fn){this.events[name]=fn}});
      return elements.get(id);
    };
    const vm=createContext({URL,location:{protocol:"file:"},
      document:{getElementById:element,addEventListener(){}},
      localStorage:{getItem:key=>preferences.get(key),setItem:(key,value)=>preferences.set(key,value)}});
    runInContext(pageScript,vm);
    return {element,run:code=>runInContext(code,vm)};
  }
  const {element,run}=profile(storage);
  const select=(index,checked)=>element("results").events.change({target:{checked,
    dataset:{selectPublication:publications[index].url}}});
  assert.equal(element("readSelection").hidden,true);
  assert.match(html,/<button[^>]+id="moveSelectedRead">Przenieś do odczytanych<\/button>/);
  assert.equal((element("results").innerHTML.match(/type="checkbox"/g)||[]).length,15);
  select(0,true);
  assert.equal(element("readSelection").hidden,false);
  assert.equal(run("currentPublication"),null);
  assert.equal(run("newsList(4).length"),0);
  select(0,false);
  assert.equal(element("readSelection").hidden,true);
  select(0,true);
  run("page=1;render()");
  select(15,true);
  assert.equal(element("readSelectionCount").textContent,"Zaznaczono 2");
  element("moveSelectedRead").onclick();
  assert.equal(element("readSelection").hidden,true);
  assert.equal(run("newsList(4).length"),2);
  assert.equal(run("newsList(1).length"),15);
  assert.equal(profile(storage).run("newsList(4).length"),2);
  assert.equal(profile().run("newsList(4).length"),0);
  run("setTab(4)");
  assert.doesNotMatch(element("results").innerHTML,/type="checkbox"/);
  const fakeKey="placeholder-test";
  const openai=settings({RADAR_AI_PROVIDER:"openai",RADAR_API_KEY:fakeKey});
  const deepseek=settings({RADAR_AI_PROVIDER:"deepseek",RADAR_API_KEY:fakeKey});
  assert.equal(completionRequest(openai,news[0],[]).body.text.format.type,"json_schema");
  assert.equal(completionRequest(deepseek,news[0],[]).body.thinking.type,"disabled");
  assert.throws(()=>settings({RADAR_AI_PROVIDER:"compatible",RADAR_AI_MODEL:"test",RADAR_AI_BASE_URL:"http://example.org/v1"}));
  assert.equal(settings({RADAR_AI_PROVIDER:"compatible",RADAR_AI_MODEL:"test",RADAR_AI_BASE_URL:"http://127.0.0.1:1234/v1"}).key,"");
  const mock=async (url,options)=>{
    assert.equal(options.headers.Authorization,"Bearer "+fakeKey);
    const message={summary:"Sprawdzone podsumowanie przykładu",impact:"Zależne od wersji",action:"Porównaj z inwentarzem",comparisons:[]};
    if(url.pathname.endsWith("/input_tokens"))return Response.json({input_tokens:100});
    if(url.pathname.endsWith("/responses"))return Response.json({status:"completed",output:[{content:[{type:"output_text",text:JSON.stringify(message)}]}]});
    return Response.json({choices:[{finish_reason:"stop",message:{content:JSON.stringify(message)}}]});
  };
  for (const config of [openai,deepseek]){
    const result=await generate(config,news[0],[],mock);
    assert.ok(normalizeAnalysis(result.analysis,[]).summary.startsWith("Sprawdzone"));
  }
  console.log("OK • lokalna baza, źródła, dashboard, OpenAI Responses i DeepSeek JSON");
}finally{
  globalThis.fetch=original;
  DB.close();
}
