const {test} = require('node:test');
const assert = require('node:assert/strict');
const {monthly} = require('../src/monthly.cjs');
const paid = {id:'ch1', status:'settled', kind:'charge', currency:'EUR',
  cents:890, timestamp:'2026-03-01T00:15:00+01:00'};
const refund = {...paid, id:'rf1', kind:'refund', cents:150};
test('retry and partial refund around month boundary', () => {
  assert.deepEqual(monthly([paid, refund, paid]), [
    {month:'2026-02', currency:'EUR', cents:740}
  ]);
});
test('settled currencies have distinct rows in stable order', () => {
  const usd = {...paid, id:'ch2', currency:'USD', timestamp:'2026-02-14T03:00:00Z'};
  const eur = {...usd, id:'ch3', currency:'EUR', cents:322};
  assert.deepEqual(monthly([usd, eur, {...eur, id:'p1', status:'pending'}]), [
    {month:'2026-02', currency:'EUR', cents:322},
    {month:'2026-02', currency:'USD', cents:890}
  ]);
});
