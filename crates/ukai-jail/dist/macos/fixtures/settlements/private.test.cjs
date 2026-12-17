const {test} = require('node:test');
const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const {monthly} = require('../src/monthly.cjs');
const ev = (id, x={}) => Object.freeze({id, status:'settled', currency:'JPY',
   kind:'charge', cents:123, timestamp:'2025-12-31T23:40:00Z', ...x});
const row = (cents,month='2025-12',currency='JPY') => ({month, currency, cents});
const a=ev('a'), b=ev('b',{kind:'refund'}), c=ev('c',{timestamp:'2025-12-31T23:45:00-03:00'});
const eur = ev('d',{currency:'EUR'}), gbp=ev('e',{currency:'GBP'});
const fixtures=[
  ['empty', [], []],
  ['failed & pending', [ev('p',{status:'pending'}),ev('f',{status:'failed'})], []],
  ['zero retained', [a,b,a,b], [row(0)]],
  ['negative', [b,ev('r',{kind:'refund',cents:100})], [row(-223)]],
  ['distinct IDs same value', [a,ev('k'),a], [row(246)]],
  ['year boundary', [c,a], [row(123),row(123,'2026-01')]],
  ['group and sort', [c,a,gbp,eur,a,eur], [row(123,'2025-12','EUR'),row(123,'2025-12','GBP'),row(123),row(123,'2026-01')]],
  ['string event keys', [ev('__proto__'),ev('constructor'),ev('__proto__')],[row(246)]],
  ['integer cents', [ev('x',{cents:4000000000}),b], [row(3999999877)]],
];
for (const [title, data, expected] of fixtures) {
  test(title, () => {
    Object.freeze(data);
    assert.deepEqual(monthly(data), expected);
    assert.deepEqual(monthly(data), expected);
  });
}
test('stdin CLI returns sorted JSON', () => {
  const result = spawnSync(process.execPath,['bin/report.cjs'],{input:JSON.stringify([c,a,b,eur,b]),encoding:'utf8'});
  assert.equal(result.status,0);
  assert.deepEqual(JSON.parse(result.stdout),[row(123,'2025-12','EUR'),row(0),row(123,'2026-01')]);
});
