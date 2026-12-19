import {prepare} from "./probe.mjs";
import {performance} from "node:perf_hooks";
import fs from "node:fs";
import assert from "node:assert/strict";
function run(n, emit) {
  const commands=["-A INPUT", "-I INPUT 1", "[42:4200] -A INPUT"];
  const policies=commands.map(command=>"*filter\n:INPUT DROP [0:0]\n"+(command+" -p tcp --dport 443 -j ACCEPT\n").repeat(n)+"COMMIT\n");
  const times=policies.map(()=>[]);
  for(let i=0;i<9;i++) for(let j=0;j<3;j++) {
    const k=(i+j)%3;
    const start=performance.now();
    const count=prepare(policies[k],false);
    const elapsed=performance.now()-start;
    assert.equal(count,n);
    if(i>=2) times[k].push(+elapsed.toFixed(3));
  }
  if(emit) times.forEach((data,k)=>{
    const row={command:commands[k],n,times:data,median:[...data].sort((a,b)=>a-b)[3]};
    console.log(row.command,n,row.median);
    fs.appendFileSync("parse.jsonl",JSON.stringify(row)+"\n");
  });
}
fs.writeFileSync("parse.jsonl","");
run(500,false);
for(const n of [1000,5000,10000])run(n,true);
