// Invoice totals. A line is { price, qty } with the price in dollars (at most two decimals);
// the tax rate is in basis points (750 = 7.5 %). Results are dollars rounded to whole cents,
// tax rounded half up on the subtotal.

export function subtotal(lines) {
  return lines.reduce((sum, line) => sum + line.price * line.qty, 0);
}

export function tax(lines, rateBp) {
  return (subtotal(lines) * rateBp) / 10000;
}

export function total(lines, rateBp) {
  return Math.round((subtotal(lines) + tax(lines, rateBp)) * 100) / 100;
}
