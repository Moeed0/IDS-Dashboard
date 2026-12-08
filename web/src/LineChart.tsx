// A line chart of counts per time step, one line per series: 2px lines, the
// series named at their ends (or, for a short chart, in a legend along the
// top), and a crosshair with the values. Given a
// domain it shows that span of time instead of the series' own, so a chart
// whose domain follows the clock moves with it. Times the machine was off
// are shaded, and the lines leave out the steps wholly inside them instead
// of drawing 0.
import { useState, type PointerEvent } from "react";
import { count } from "./api";
import { PKT_OFFSET_MS, hourLabel, stamp } from "./time";

export interface Series {
  name: string;
  /** Counts at startMs, startMs + stepMs, …; a shorter line ends earlier. */
  values: number[];
  color: string;
}

// The drawing's width when none is given: it then scales with the page.
const WIDTH = 960;
// Narrower than this, a legend leaves out its caption.
const CAPTION_WIDTH = 560;
const MARGIN = { top: 12, right: 84, bottom: 30, left: 48 };
// With a legend along the top, the lines need no room at their ends.
const LEGEND_MARGIN = { ...MARGIN, top: 24, right: 16 };
// Each series' place in the legend, from the right.
const LEGEND_SLOT = 96;
// Only one chart is on a screen.
const CLIP_ID = "chart-plot";

/**
 * The count between grid lines: the smallest 1, 2, 2.5 or 5 times a power of
 * ten for which `spaces` of them reach `value`. It is a whole number (25 but
 * not 2.5), so every grid line is a whole count.
 */
function gridStep(value: number, spaces: number): number {
  const needed = Math.max(1, value / spaces);
  const magnitude = 10 ** Math.floor(Math.log10(needed));
  for (const step of [1, 2, 2.5, 5]) {
    if (Number.isInteger(step * magnitude) && step * magnitude >= needed) return step * magnitude;
  }
  return 10 * magnitude;
}

export function LineChart({
  startMs,
  stepMs,
  series,
  yLabel,
  height = 300,
  domain,
  tickEveryMs = 3 * 60 * 60 * 1000,
  tickLabel = hourLabel,
  off = [],
  legend,
  width = WIDTH,
}: {
  startMs: number;
  stepMs: number;
  series: Series[];
  /** What the values count, for screen readers. */
  yLabel: string;
  /** For a drawing `width` wide; it scales with the page's width. */
  height?: number;
  /** The span of time shown, [from, to]; points outside it are cut off. */
  domain?: [number, number];
  /** A time label at each multiple of this, in PKT. */
  tickEveryMs?: number;
  tickLabel?: (ms: number) => string;
  /** When the machine was off, as [from, to]. */
  off?: [number, number][];
  /** A caption for the top left: the series are then named in a legend at
   * the top right instead of at their ends. */
  legend?: string;
  /** The drawing's width: the chart's width on the page, to draw it at its
   * real size (its text then doesn't grow or shrink with the page). */
  width?: number;
}) {
  const margin = legend === undefined ? MARGIN : LEGEND_MARGIN;
  const plotWidth = width - margin.left - margin.right;
  // Where the pointer is across the plot, from 0 to 1.
  const [hover, setHover] = useState<number | null>(null);
  const steps = Math.max(0, ...series.map((line) => line.values.length));
  if (!steps && !domain) return null;

  const timeAt = (index: number) => startMs + index * stepMs;
  const [from, to] = domain ?? [startMs, timeAt(Math.max(0, steps - 1))];
  const plotHeight = height - margin.top - margin.bottom;
  // At most 3 grid lines on a small chart and 5 on a tall one; the top line
  // is the first at or above the highest count.
  const highest = Math.max(1, ...series.flatMap((line) => line.values));
  const spacing = gridStep(highest, plotHeight < 180 ? 2 : 4);
  const spaces = Math.ceil(highest / spacing);
  const top = spaces * spacing;
  const gridLines = Array.from({ length: spaces + 1 }, (_, index) => index * spacing);
  const x = (ms: number) => margin.left + (to > from ? ((ms - from) / (to - from)) * plotWidth : plotWidth / 2);
  const y = (value: number) => margin.top + plotHeight - (value / top) * plotHeight;
  // A step wholly inside a time the machine was off has no count to show.
  const offAt = (index: number) =>
    off.some(([offFrom, offTo]) => offFrom <= timeAt(index) && timeAt(index) + stepMs <= offTo);
  const bands = off
    .map(([offFrom, offTo]) => [x(Math.max(offFrom, from)), x(Math.min(offTo, to))])
    .filter(([left, right]) => right > left);
  // Each line, lifting the pen over the steps the machine was off.
  const linePath = (values: number[]) => {
    let path = "";
    let drawing = false;
    values.forEach((value, index) => {
      if (offAt(index)) {
        drawing = false;
        return;
      }
      path += `${drawing ? "L" : "M"}${x(timeAt(index))},${y(value)}`;
      drawing = true;
    });
    return path;
  };
  const ticks: number[] = [];
  const firstTick = Math.ceil((from + PKT_OFFSET_MS) / tickEveryMs) * tickEveryMs - PKT_OFFSET_MS;
  for (let ms = firstTick; ms <= to; ms += tickEveryMs) ticks.push(ms);
  // Each line's name at its end, while that is in view: the higher line's
  // above it, the lower one's below. A legend names them instead.
  const ends = series
    .filter((line) => legend === undefined && line.values.length && timeAt(line.values.length - 1) >= from)
    .map((line) => ({
      name: line.name,
      ms: timeAt(line.values.length - 1),
      value: line.values[line.values.length - 1],
    }))
    .sort((a, b) => a.value - b.value);
  // The step under the pointer, while it is in view, and the lines that reach it.
  const pointed =
    hover !== null && steps
      ? Math.max(0, Math.min(steps - 1, Math.round((from + hover * (to - from) - startMs) / stepMs)))
      : null;
  const hovered = pointed !== null && timeAt(pointed) >= from && timeAt(pointed) <= to ? pointed : null;
  const hoveredOff = hovered !== null && offAt(hovered);
  const reached = hovered === null || hoveredOff ? [] : series.filter((line) => hovered < line.values.length);

  function onPointerMove(event: PointerEvent<SVGRectElement>) {
    const box = event.currentTarget.getBoundingClientRect();
    setHover(Math.max(0, Math.min(1, (event.clientX - box.left) / box.width)));
  }

  return (
    <figure className="chart">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`${yLabel}: ${series.map((line) => line.name).join(" and ")}`}
      >
        {domain && (
          <defs>
            <clipPath id={CLIP_ID}>
              <rect x={margin.left} y={0} width={plotWidth} height={height} />
            </clipPath>
          </defs>
        )}
        {bands.map(([left, right]) => (
          <g key={left}>
            <rect className="off-band" x={left} y={margin.top} width={right - left} height={plotHeight} />
            {right - left >= 28 && (
              <text className="off-label" x={(left + right) / 2} y={margin.top + 14} textAnchor="middle">
                Off
              </text>
            )}
          </g>
        ))}
        {gridLines.map((value) => (
          <g key={value}>
            <line className="grid" x1={margin.left} x2={margin.left + plotWidth} y1={y(value)} y2={y(value)} />
            <text className="axis" x={margin.left - 8} y={y(value)} textAnchor="end" dominantBaseline="middle">
              {count(value)}
            </text>
          </g>
        ))}
        {ticks.map((ms) => (
          <text key={ms} className="axis" x={x(ms)} y={height - margin.bottom + 20} textAnchor="middle">
            {tickLabel(ms)}
          </text>
        ))}
        <g clipPath={domain ? `url(#${CLIP_ID})` : undefined}>
          {series.map((line) => (
            <path
              key={line.name}
              d={linePath(line.values)}
              fill="none"
              strokeWidth={2}
              strokeLinejoin="round"
              style={{ stroke: line.color }}
            />
          ))}
        </g>
        {legend !== undefined && (
          <g>
            {width >= CAPTION_WIDTH && (
              <text className="axis" x={margin.left} y={14}>
                {legend}
              </text>
            )}
            {series.map((line, index) => {
              const left = width - margin.right - (series.length - index) * LEGEND_SLOT;
              return (
                <g key={line.name}>
                  <line x1={left} x2={left + 16} y1={10} y2={10} strokeWidth={2} style={{ stroke: line.color }} />
                  <text className="end-label" x={left + 22} y={14}>
                    {line.name}
                  </text>
                </g>
              );
            })}
          </g>
        )}
        {ends.map((end, position) => (
          <text
            key={end.name}
            className="end-label"
            x={x(end.ms) + 6}
            y={y(end.value) + (position === ends.length - 1 ? -6 : 12)}
          >
            {end.name}
          </text>
        ))}
        {hovered !== null && (
          <>
            <line
              className="crosshair"
              x1={x(timeAt(hovered))}
              x2={x(timeAt(hovered))}
              y1={margin.top}
              y2={margin.top + plotHeight}
            />
            {reached.map((line) => (
              <circle
                key={line.name}
                className="dot"
                cx={x(timeAt(hovered))}
                cy={y(line.values[hovered])}
                r={4}
                style={{ fill: line.color }}
              />
            ))}
          </>
        )}
        <rect
          x={margin.left}
          y={margin.top}
          width={plotWidth}
          height={plotHeight}
          fill="transparent"
          onPointerMove={onPointerMove}
          onPointerLeave={() => setHover(null)}
        />
      </svg>
      {hovered !== null && (
        <div
          className="tooltip"
          style={{
            left: `${(x(timeAt(hovered)) / width) * 100}%`,
            transform: x(timeAt(hovered)) > width * 0.7 ? "translateX(calc(-100% - 12px))" : "translateX(12px)",
          }}
        >
          <strong>{stamp(timeAt(hovered))}</strong>
          {hoveredOff && <span>Machine off</span>}
          {reached.map((line) => (
            <span key={line.name}>
              <i style={{ background: line.color }} />
              {line.name} {count(line.values[hovered])}
            </span>
          ))}
        </div>
      )}
    </figure>
  );
}
