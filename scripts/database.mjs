import {DatabaseSync} from "node:sqlite";
import {mkdirSync,readFileSync,readdirSync} from "node:fs";
import {resolve} from "node:path";

const root=resolve(import.meta.dirname,"..");

export function openDatabase(file=resolve(root,".radar","radar.sqlite")){
  if(file!==":memory:")mkdirSync(resolve(file,".."),{recursive:true,mode:0o700});
  const sqlite=new DatabaseSync(file);
  sqlite.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL");
  sqlite.exec("BEGIN IMMEDIATE");
  try{
    sqlite.exec("CREATE TABLE IF NOT EXISTS _radar_migrations(name TEXT PRIMARY KEY)");
    const has=sqlite.prepare("SELECT name FROM _radar_migrations WHERE name=?");
    const add=sqlite.prepare("INSERT INTO _radar_migrations(name) VALUES (?)");
    for(const name of readdirSync(resolve(root,"drizzle")).filter(n=>/^\d+_.*\.sql$/.test(n)).sort()){
      if(has.get(name))continue;
      sqlite.exec(readFileSync(resolve(root,"drizzle",name),"utf8"));
      add.run(name);
    }
    sqlite.exec("COMMIT");
  }catch(error){
    sqlite.exec("ROLLBACK");
    sqlite.close();
    throw error;
  }
  return {
    prepare(sql){
      const stmt=sqlite.prepare(sql);
      return {bind(...values){
        return {
          first:()=>stmt.get(...values)||null,
          all:()=>({results:stmt.all(...values)}),
          run:()=>({meta:{changes:Number(stmt.run(...values).changes)}})
        };
      }};
    },
    batch(rows){
      sqlite.exec("BEGIN IMMEDIATE");
      try{
        const results=rows.map(row=>row.run());
        sqlite.exec("COMMIT");
        return results;
      }catch(error){
        sqlite.exec("ROLLBACK");
        throw error;
      }
    },
    close:()=>sqlite.close()
  };
}
