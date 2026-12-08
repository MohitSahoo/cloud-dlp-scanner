
 const d=['0123456789','1234067895','2340178956','3401289567','4012395678','5987604321','6598710432','7659821043','8765932104','9876543210'];
 const p=['0123456789','1576283094','5803796142','8916043527','9453126870','4286573901','2793806415','7046913258'];

export function matches(rules, sample) {
  const results = [];
  for (const rule of rules) {
    let count = 0;
    for (const match of sample.matchAll(new RegExp(rule.pattern, 'g'))) {
      if (rule.validator === 'luhn' || rule.validator === 'verhoeff') {
        const digits = match[0].replace(/[^0-9]/g, '').split('').reverse().map(Number);
        if (rule.validator === 'luhn') {
          const sum = digits.reduce((total, digit, index) => {
            const value = index % 2 ? digit * 2 : digit;
            return total + (value > 9 ? value - 9 : value);
          }, 0);
          if (sum % 10) continue;
        } else {
          const checksum = digits.reduce((value, digit, index) => Number(d[value][p[index % 8][digit]]), 0);
          if (checksum) continue;
        }
      }
      count++;
    }
    if (count) results.push(rule.name + ' · ' + count);
  }
  return results;
}
