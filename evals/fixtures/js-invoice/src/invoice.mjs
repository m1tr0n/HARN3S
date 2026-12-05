// Invoice totals. A line is { price, qty } with the price in dollars (at most two decimals);
// the tax rate is in basis points (750 = 7.5 %). Results are dollars rounded to whole cents,
// tax rounded half up on the subtotal. Sums run in integer cents so no float error builds up.

const cents = (dollars) => Math.round(dollars * 100);

function subtotalCents(lines) {
  return lines.reduce((sum, line) => sum + cents(line.price) * line.qty, 0);
}

function taxCents(lines, rateBp) {
  return Math.floor((subtotalCents(lines) * rateBp + 5000) / 10000);
}

export function subtotal(lines) {
  return subtotalCents(lines) / 100;
}

export function tax(lines, rateBp) {
  return taxCents(lines, rateBp) / 100;
}

export function total(lines, rateBp) {
  return (subtotalCents(lines) + taxCents(lines, rateBp)) / 100;
}
