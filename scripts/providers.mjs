import {buildRequest} from "./analysis-request.mjs";

const maxInput=4000;
const providers={
  openai:{base:"https://api.openai.com/v1/",model:"gpt-6-luna"},
  deepseek:{base:"https://api.deepseek.com/",model:"deepseek-v4-pro"},
  compatible:{base:"",model:""}
};

export function settings(env=process.env){
  const name=env.RADAR_AI_PROVIDER||"openai";
  const config=Object.hasOwn(providers,name)?providers[name]:null;
  if(!config)throw Error("RADAR_AI_PROVIDER musi mieć wartość openai, deepseek lub compatible");
  const base=new URL(name==="compatible"?(env.RADAR_AI_BASE_URL||""):config.base);
  const local=["localhost","127.0.0.1","[::1]"].includes(base.hostname);
  if((base.protocol!=="https:"&&!(local&&base.protocol==="http:"))||base.username||base.password||base.search||base.hash)
    throw Error("Adres API musi używać HTTPS albo HTTP na loopback i nie może zawierać poświadczeń");
  if(!base.pathname.endsWith("/"))base.pathname+="/";
  const model=env.RADAR_AI_MODEL?.trim()||config.model;
  if(!model || model.length>120)throw Error("Ustaw RADAR_AI_MODEL");
  const key=env.RADAR_API_KEY?.trim()||"";
  if(!key && !(name==="compatible"&&local))throw Error("Ustaw własny RADAR_API_KEY w lokalnym pliku .env");
  return {name,base,model,key};
}
export function completionRequest(config,article,related){
  const request={...buildRequest(article,related),model:config.model};
  if(config.name==="openai")return {path:"responses",body:request};
  const fields=request.text.format.schema.required;
  const example=Object.fromEntries(fields.map(field=>[field,field==="comparisons"?[]:""]));
  const body={
    model:config.model,
    response_format:{type:"json_object"},
    max_tokens:request.max_output_tokens,
    messages:[
      {role:"system",content:request.instructions+"\nZwróć wyłącznie JSON. Użyj kluczy z przykładu: "+JSON.stringify(example)+"\nElement comparisons zawiera klucze url, relation i note. Dozwolone relation: wspólny temat, uzupełnienie, rozbieżność."},
      {role:"user",content:request.input}
    ]
  };
  if(config.name==="deepseek")body.thinking={type:"disabled"};
  return {path:"chat/completions",body};
}
async function requestAPI(config,path,body,fetcher){
  const headers={"content-type":"application/json"};
  if(config.key)headers.Authorization="Bearer "+config.key;
  const response=await fetcher(new URL(path,config.base),{
    method:"POST",headers,redirect:"error",signal:AbortSignal.timeout(45000),
    body:JSON.stringify(body)
  });
  if(!response.ok){
    const error=Error("Dostawca analizy zwrócił HTTP "+response.status);
    error.status=response.status;
    throw error;
  }
  return response.json();
}
export async function generate(config,article,related,fetcher=fetch){
  const {path,body}=completionRequest(config,article,related);
  if(config.name==="openai"){
    const {store,service_tier,max_output_tokens,...input}=body;
    const count=await requestAPI(config,"responses/input_tokens",input,fetcher);
    if(!Number.isInteger(count.input_tokens)||count.input_tokens>maxInput)throw Error("Publikacja przekracza limit wejścia");
  }
  const reply=await requestAPI(config,path,body,fetcher);
  const complete=config.name==="openai"?reply.status==="completed":reply.choices?.[0]?.finish_reason==="stop";
  const content=config.name==="openai"?
    reply.output?.flatMap(item=>item.content||[]).find(c=>c.type==="output_text")?.text:
    reply.choices?.[0]?.message?.content;
  if(!complete||typeof content!=="string"||!content.trim())throw Error("Model nie zwrócił kompletnego JSON");
  return {analysis:JSON.parse(content),usage:reply.usage||{}};
}
