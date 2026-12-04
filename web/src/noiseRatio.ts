export function noisePercent(ratio: number | null | undefined, locale: string) {
  if (
    ratio === null ||
    ratio === undefined ||
    !Number.isFinite(ratio) ||
    ratio < 0 ||
    ratio > 1
  ) {
    return undefined;
  }
  const formatter = new Intl.NumberFormat(locale, {
    style: "percent",
    maximumFractionDigits: 1,
  });
  return ratio > 0 && ratio < 0.001
    ? `<${formatter.format(0.001)}`
    : formatter.format(ratio);
}
