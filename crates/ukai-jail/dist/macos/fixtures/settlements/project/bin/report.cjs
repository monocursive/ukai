'use strict';
const fs = require('node:fs');
const {monthly} = require('../src/monthly.cjs');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
console.log(JSON.stringify(monthly(input)));
