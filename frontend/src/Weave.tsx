import { memo } from "react";

// Three interlacing bundles form the Naseej motif. The threads are decorative,
// never a substitute for measured traffic or sensor health.
const ribbons = [
  { colors: ["#6053de", "#ad92ff", "#6454f2", "#cbadff"], paths: [
    [130, 60, 55, 179, 122, 306, 166, 490, -74, 750, 74],
    [122, 0, 249, 179, 167, 306, 13, 500, 223, 750, -82],
  ] },
  { colors: ["#4550ea", "#428ffe", "#57f3da", "#4d77ff"], paths: [
    [137, 100, 218, 222, 95, 389, -59, 486, 246, 750, 87],
    [147, 100, 98, 235, 152, 395, 216, 494, -20, 750, 163],
  ] },
  { colors: ["#97bcff", "#99f3ff", "#9388ff", "#697eff"], paths: [
    [36, 165, 25, 193, 152, 330, 200, 554, 55, 750, 15],
    [110, 85, 145, 205, 51, 355, 4, 542, 202, 750, 119],
  ] },
];

function thread([a, b]: number[][], f: number) {
  const p = a.map((v, i) => v + f * (b[i] - v));
  const [y, x1, y1, x2, y2, x3, y3, x4, y4, end, last] = p;
  // Join at the midpoint so the tangent stays continuous through the crossover.
  return `M-20 ${y} C${x1} ${y1} ${x2} ${y2} ${(x2 + x3) / 2} ${(y2 + y3) / 2} S${x4} ${y4} ${end} ${last}`;
}

export const Weave = memo(function Weave() {
  return <svg className="ribbons" viewBox="0 0 720 210" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      {ribbons.map(({ colors }, n) => <linearGradient key={n} id={"silk" + n}>
        {colors.map((color, i) => <stop key={i} offset={i / 3} stopColor={color} />)}
      </linearGradient>)}
    </defs>
    {ribbons.map(({ paths }, n) => (
      <g key={n} fill="none" stroke={`url(#silk${n})`}>
        {Array.from({ length: 32 }, (_, i) => {
          const d = thread(paths, i / 31);
          return <path key={i} d={d} opacity={i === 0 || i === 31 ? 0.95 : n === 2 ? 0.28 : 0.54} strokeWidth={i % 7 === 0 ? 1.25 : 0.7} />;
        })}
        {[0.04, 0.58, 0.94].map((f, i) => <path className="glint" key={i} pathLength="1000" strokeWidth="2.2"
          strokeLinecap="round" strokeDasharray="2 998" stroke="white" d={thread(paths, f)}
          style={{ animationDelay: `-${i * 2.5 + n * 3.2}s`, animationDuration: `${8 + n * 2 + i}s` }} />)}
      </g>
    ))}
  </svg>;
});
