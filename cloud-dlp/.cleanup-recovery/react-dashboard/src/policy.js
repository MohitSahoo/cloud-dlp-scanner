export const seeds=[
 ['card','Payment card',String.raw`\b[0-9](?:[ -]?[0-9]){12,18}\b`,'luhn'],
 ['aadhaar','Aadhaar',String.raw`\b[2-9][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}\b`,'verhoeff'],
 ['pan','PAN',String.raw`\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b`,'pan_entity'],
 ['aws','AWS access key ID',String.raw`\bAKIA[A-Z0-9]{16}\b`,'format'],
 ['github','GitHub classic token',String.raw`\bghp_[A-Za-z0-9]{36}\b`,'format']
].map(([id,name,pattern,validator])=>({id,name,pattern,validator}));
export const storageKey="cloud-dlp.policy.v1";
export function customPattern(s){
 if(!s||s.length>256||/[^\x20-\x7e]/.test(s))throw Error('Use 1–256 printable ASCII characters.');
 const atom=/(?:\[(?:\^)?(?:[A-Za-z0-9 _-]|\\[.\-\]])+\]|\\[b.\\+*?(){}\[\]|^-]|[A-Za-z0-9 _:@#\/-])(?:[+*?]|\{\d{1,3}(?:,\d{1,3})?\})?/gy;
 let at=0;while(at<s.length){atom.lastIndex=at;const m=atom.exec(s);if(!m)throw Error('Unsupported syntax. Example: EMP-[0-9]{6}');at=atom.lastIndex}
 if(new RegExp(s).test('')||!s.replace(/\\b/g,''))throw Error('A rule must consume at least one character.');
 // Word boundaries alone must never yield a zero-width match.
 if(new RegExp(s.replace(/\\b/g,'')).test(''))throw Error('Include a required literal or character class.');
}
export function checkPolicy(list){
 if(!Array.isArray(list)||list.length>100)throw Error();
 const ids=new Set(), names=new Set();
 for(const r of list){
 if(!r||typeof r.name!=='string'||!r.name.trim()||r.name.length>60||typeof r.pattern!=='string'||ids.has(r.id)||names.has(r.name.toLowerCase()))throw Error();
 const base=seeds.find(x=>x.id===r.id);
 if(base){if(['name','pattern','validator'].some(k=>r[k]!==base[k]))throw Error()}
 else{if(!/^custom-[a-f0-9-]{36}$/.test(r.id)||r.validator!=='format')throw Error();customPattern(r.pattern)}
 ids.add(r.id);names.add(r.name.toLowerCase())}
}
