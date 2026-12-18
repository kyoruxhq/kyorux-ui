/**
 * Minimal parser for the Prometheus text exposition format (what the gateway's
 * prometheus plugin serves). Comments and unknown lines are skipped; label
 * values are unescaped (\\, \", \n). Only what the metrics collector needs.
 */
export type Sample = { name: string; labels: Record<string, string>; value: number };

const NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*/;

export function parseProm(text: string, keep?: (name: string) => boolean): Sample[] {
  const out: Sample[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = NAME.exec(line);
    if (!m) continue;
    const name = m[0];
    if (keep && !keep(name)) continue;
    let i = name.length;
    const labels: Record<string, string> = {};
    if (line[i] === "{") {
      i++;
      for (;;) {
        while (line[i] === " " || line[i] === ",") i++;
        if (line[i] === "}") { i++; break; }
        const eq = line.indexOf("=", i);
        if (eq < 0 || line[eq + 1] !== '"') { i = -1; break; }
        const key = line.slice(i, eq).trim();
        let j = eq + 2;
        let v = "";
        while (j < line.length && line[j] !== '"') {
          if (line[j] === "\\" && j + 1 < line.length) {
            const c = line[j + 1];
            v += c === "n" ? "\n" : c;
            j += 2;
          } else v += line[j++];
        }
        if (j >= line.length) { i = -1; break; }
        labels[key] = v;
        i = j + 1;
      }
      if (i < 0) continue;
    }
    const rest = line.slice(i).trim().split(/\s+/)[0] ?? "";
    const value = rest === "+Inf" ? Infinity : rest === "-Inf" ? -Infinity : Number(rest);
    if (rest === "" || Number.isNaN(value)) continue;
    out.push({ name, labels, value });
  }
  return out;
}
