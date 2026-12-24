// Regenerate vectors.json:  node conformance/fixtures/rfc8785/generate.mjs
//
// RFC 8785 defines number and string output as ECMAScript's JSON.stringify and key order as UTF-16
// code units, so Node is an oracle that shares no code with the Rust implementation. The number
// samples are RFC 8785 appendix B, checked here against the strings printed in the RFC.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const canonical = (v) =>
  Array.isArray(v)
    ? `[${v.map(canonical).join(',')}]`
    : v && typeof v === 'object'
      ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
      : JSON.stringify(v);

const APPENDIX_B = {
  '0000000000000000': '0',
  '8000000000000000': '0',
  '0000000000000001': '5e-324',
  '8000000000000001': '-5e-324',
  '7fefffffffffffff': '1.7976931348623157e+308',
  ffefffffffffffff: '-1.7976931348623157e+308',
  '4340000000000000': '9007199254740992',
  c340000000000000: '-9007199254740992',
  '4430000000000000': '295147905179352830000',
  '44b52d02c7e14af5': '9.999999999999997e+22',
  '44b52d02c7e14af6': '1e+23',
  '44b52d02c7e14af7': '1.0000000000000001e+23',
  '444b1ae4d6e2ef4e': '999999999999999700000',
  '444b1ae4d6e2ef4f': '999999999999999900000',
  '444b1ae4d6e2ef50': '1e+21',
  '3eb0c6f7a0b5ed8c': '9.999999999999997e-7',
  '3eb0c6f7a0b5ed8d': '0.000001',
  '41b3de4355555553': '333333333.3333332',
  '41b3de4355555554': '333333333.33333325',
  '41b3de4355555555': '333333333.3333333',
  '41b3de4355555556': '333333333.3333334',
  '41b3de4355555557': '333333333.33333343',
  becbf647612f3696: '-0.0000033333333333333333',
  '43143ff3c1cb0959': '1424953923781206.2',
};
const numbers = Object.entries(APPENDIX_B).map(([bits, text]) => {
  assert.equal(canonical(Buffer.from(bits, 'hex').readDoubleBE(0)), text, bits);
  return { bits, canonical: text };
});

const DOCUMENTS = {
  'section 3.2.2':
    '{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}',
  'section 3.2.3 key order':
    '{"\\u20ac":"Euro Sign","\\r":"Carriage Return","\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control","\\u00f6":"Latin Small Letter O With Diaeresis"}',
  'nested keys, whitespace and negative zero': '{ "b" : { "z" : -0.0 , "a" : [ ] } , "a" : { } , "" : 1.0 }',
};
assert.equal(
  canonical(JSON.parse(DOCUMENTS['section 3.2.2'])),
  '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}',
);
const documents = Object.entries(DOCUMENTS).map(([name, input]) => {
  const text = canonical(JSON.parse(input));
  return { name, input, canonical: text, sha256: createHash('sha256').update(text, 'utf8').digest('hex') };
});
writeFileSync(new URL('vectors.json', import.meta.url), `${JSON.stringify({ numbers, documents }, null, 2)}\n`);
