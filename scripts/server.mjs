import {createServer} from "node:http";
import {openDatabase} from "./database.mjs";
import app from "../dist/server/index.js";

const port=Number(process.env.RADAR_PORT||8080);
if(!Number.isInteger(port)||port<1||port>65535)throw Error("Niepoprawny RADAR_PORT");
const DB=openDatabase();
const server=createServer(async (req,res)=>{
  try{
    if(!req.url?.startsWith("/")||req.url.startsWith("//")){res.writeHead(400).end();return}
    const result=await app.fetch(new Request("http://127.0.0.1:"+port+req.url,{method:req.method||"GET"}),{DB});
    res.writeHead(result.status,Object.fromEntries(result.headers));
    res.end(result.body?Buffer.from(await result.arrayBuffer()):undefined);
  }catch{
    if(!res.headersSent)res.writeHead(500);
    res.end("Błąd lokalnego serwera");
  }
});
server.listen(port,"127.0.0.1",()=>console.log("Radar Europa: http://127.0.0.1:"+port));
for(const signal of ["SIGINT","SIGTERM"])process.once(signal,()=>server.close(()=>DB.close()));
