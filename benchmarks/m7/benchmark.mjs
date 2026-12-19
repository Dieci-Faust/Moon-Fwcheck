import {prepare,measure,countNodes} from "./probe.mjs";
import assert from "node:assert/strict";
import fs from "node:fs";
import {performance} from "node:perf_hooks";
function generate(kind,n) {
  const rules = ["*filter",":INPUT DROP [0:0]"];
  for(let i=0;i<n;i++){
    const dst=" -d 10.1."+Math.floor(i/256)+"."+i%256+"/32";
    const bySport=kind.startsWith("sport");
    const ip=kind==="fixed-src"? " -s 192.0.2.0/24"+dst :kind==="any-src"?dst:kind==="src-v6"?" -s 2001:db8::"+(i+1).toString(16)+"/128":"";
    const sport=bySport?" --sport "+(1000+2*i)+":"+(1001+2*i):"";
    const dport=kind==="dport"?10000+i:443;
    rules.push("-A INPUT"+ip+" -p tcp"+sport+" --dport "+dport+" -j "+(kind==="sport-mix"&&i%2?"DROP":"ACCEPT"));
  }
  return rules.join("\n")+"\nCOMMIT\n";
}
function run(kind,n,reps,emit){
  const r=generate(kind,n);
  assert.equal(prepare(r,kind==="src-v6"),n);
  const [portNodes,trieNodes]=countNodes().split(",").map(Number);
  const times=[];
  const ref=measure();
  for(let j=0;j<reps;j++){
    const t=performance.now();
    const current=measure();
    times.push(+(performance.now()-t).toFixed(3));
    assert.equal(current,ref);
  }
  const [findings,visits,cover,overlap,steps]=ref.split(",").map(Number);
  assert.equal(findings,0);
  assert.equal(visits,kind.startsWith("sport")||kind==="fixed-src"?n*(n-1)/2:0);
  assert.equal(cover,kind==="fixed-src"?n*(n-1)/2:0);
  assert.equal(overlap,kind==="sport-mix"?n*n/4:0);
  const median=[...times].sort((a,b)=>a-b)[Math.floor(reps/2)];
  if(emit) {
    const data={kind,n,median,times,portNodes,trieNodes,visits,cover,overlap,steps,findings};
    console.log(kind,n,median,portNodes,trieNodes,visits,cover,overlap);
    fs.appendFileSync("results.jsonl",JSON.stringify(data)+"\n");
  }
}
fs.writeFileSync("results.jsonl","");
const kinds=["dport","any-src","src-v6","sport","fixed-src","sport-mix"];
for(let i=0;i<3;i++)for(const k of kinds)run(k,400,2,false);
for(const k of kinds)for(const n of [1000,5000,10000])run(k,n,3,true);
