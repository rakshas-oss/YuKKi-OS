const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const html = fs.readFileSync(require('node:path').join(__dirname, '../assets/alerts.html'), 'utf8');
class Element {
  children = [];
  value = '';
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute(k,v) { this[k] = v; }
  getBoundingClientRect() { return {right:100,left:10,top:0,height:48}; }
  querySelector() { return ids.svg; }
}
const ids = {};
const document = {
  createElement: () => new Element(),
  createElementNS: () => new Element(),
  getElementById: id => ids[id] ??= new Element(),
};
function open(data) {
  ids.svg = new Element();
  document.getElementById('snapshot').textContent = JSON.stringify(data);
  vm.runInNewContext(html.split('<script>')[1].split('</script>')[0], {
    document, window:{addEventListener(){}}
  });
}
const rows=Array.from({length:13},(_,i)=>({target:'Edge '+(1+Math.floor(i/4)),asset:'Node '+(1+Math.floor(i/2)),cve:'CVE-2026-'+(1000+i%3),priority:96-i*4}));
open({ok:true,generated:1780000000,total:13,rows});
const assets=()=>ids.map.children[2].children;
assert.equal(assets().length,4);
assert.equal(ids.svg.children.length,12);
ids.map.children[1].children[0].onclick();
assert.equal(assets().length,2);
ids.reset.onclick(); ids.next.onclick(); assert.equal(assets().length,3);
ids.prev.onclick(); ids.priority.value='80'; ids.priority.onchange();
assert.equal(assets().length,3);
ids.query.value='Node 1'; ids.query.oninput(); assert.equal(assets().length,1);
ids.reset.onclick(); ids.heads.children[2].onclick();
assert.equal(assets()[0].title,'Node 7');
open({ok:false,rows:[]});assert.match(ids.empty.textContent,/unavailable/);
open({ok:true,rows:[],total:0});assert.match(ids.empty.textContent,/No affected/);
console.log('Map interaction tests passed');
