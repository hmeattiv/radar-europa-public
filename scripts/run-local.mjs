import {openDatabase} from "./database.mjs";
import {seed,refresh,readData,F} from "../dist/server/index.js";
import {choose,candidates,normalizeAnalysis} from "./analysis-request.mjs";
import {settings,generate} from "./providers.mjs";

const assign=(db,sql,...params)=>db.prepare(sql).bind(...params);
const mode=process.argv[2];
if(!["refresh","analyze"].includes(mode))throw Error("Użyj polecenia refresh lub analyze");

async function analyze(db,config){
  const input=Number(process.env.RADAR_ANALYSIS_LIMIT||30);
  const limit=Number.isInteger(input)&&input>=1&&input<=30?input:30;
  const state=await readData(db);
  let saved=0, failed=0, tokensIn=0, tokensOut=0;
  for(const item of choose(state.news,limit)){
    try{
      const related=candidates(item,state.news);
      const result=await generate(config,item,related);
      tokensIn+=Number(result.usage.input_tokens??result.usage.prompt_tokens??0);
      tokensOut+=Number(result.usage.output_tokens??result.usage.completion_tokens??0);
      const analysis=normalizeAnalysis(result.analysis,related);
      const now=new Date().toISOString();
      const resultWrite=assign(db,"INSERT OR IGNORE INTO analysis (url,digest,model,content,created) SELECT url,hash,?,?,? FROM signals WHERE url=? AND hash=?",
        config.model,JSON.stringify(analysis),now,item.url,item.hash).run();
      if(resultWrite.meta.changes){
        saved++;
        assign(db,"UPDATE meta SET value=? WHERE key='updated'",now).run();
      }
    }catch(error){
      failed++;
      // Nie zapisujemy treści odpowiedzi dostawcy ani danych konfiguracji.
      console.warn("Pominięta analiza "+item.hash.slice(0,12)+(error.status?" (HTTP "+error.status+")":""));
      if([400,401,403,404,429].includes(error.status))break;
    }
  }
  console.log("Zapisane analizy: "+saved+" · Błędy: "+failed+" · Tokeny wejścia/wyjścia: "+tokensIn+"/"+tokensOut);
  if(failed)process.exitCode=1;
}
let db;
try{
  const config=mode==="analyze"?settings():null;
  db=openDatabase();
  await seed(db);
  if(mode==="refresh"){
    await refresh(db);
    const data=await readData(db);
    for(const feed of data.feeds)console.log(feed.name+" · "+(feed.error?feed.error:feed.count+" publikacji"));
    console.log("Adresy RSS: "+Object.keys(F).length+" · Łącznie publikacji w bazie: "+data.news.length);
  }else await analyze(db,config);
}catch(error){
  if(error instanceof TypeError && error.code==="ERR_INVALID_URL")console.error("Ustaw poprawny adres RADAR_AI_BASE_URL.");
  else if(/^(Ustaw|RADAR_AI_PROVIDER|Adres API)/.test(error.message))console.error(error.message);
  else console.error("Operacja Radaru nie powiodła się.");
  process.exitCode=1;
}finally{db?.close()}
