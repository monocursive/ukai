'use strict';

function monthly(events) {
  const buckets = new Map();
  for (const event of events) {
    if (event.status !== 'settled') continue;
    const month = event.timestamp.slice(0, 7);
    if (!buckets.has(month)) {
      buckets.set(month, {month, currency: event.currency, cents: 0});
    }
    buckets.get(month).cents += event.cents;
  }
  return [...buckets.values()];
}

module.exports = {monthly};
