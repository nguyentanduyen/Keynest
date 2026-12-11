import { Table2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useI18n } from '../i18n';
import { Table } from './table';
import { Button } from './ui';

export type StackSeries<K extends string> = { key: K; label: string; color: string };

/**
 * Stacked column chart: one column per day, one segment per series, stacked in the
 * order given (first at the baseline), so the column height is the day's total.
 * Status hues sit next to each other here, so segments are split by a 1px seam and
 * every value is also in the tooltip and the table view: colour is never the only cue.
 * Marks: ≤24px columns, 4px rounded data-end on the top segment, hairline grid.
 */
export function StackedColumnChart<K extends string>({
  data,
  series,
  totalLabel,
  keyLabel,
}: {
  data: Array<{ key: string; label: string; values: Record<K, number> }>;
  series: Array<StackSeries<K>>;
  totalLabel: string;
  /** Heading of the first column in the table view (default: "Day"). */
  keyLabel?: string;
}) {
  const { t, fmt } = useI18n();
  const [asTable, setAsTable] = useState(false);
  const [hover, setHover] = useState<number | null>(null);
  const width = 1000;
  const height = 180;
  const pad = { top: 12, right: 8, bottom: 22, left: 40 };
  /** Height of the stack: the series on screen. */
  const sum = (d: (typeof data)[number]) => series.reduce((acc, s) => acc + d.values[s.key], 0);
  /** The day's total across every value, hidden series included. */
  const total = (d: (typeof data)[number]) => (Object.values(d.values) as number[]).reduce((acc, v) => acc + v, 0);
  const max = Math.max(1, ...data.map(sum));
  const ticks = useMemo(() => niceTicks(max), [max]);
  const top = ticks[ticks.length - 1]!;
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const slot = plotW / Math.max(1, data.length);
  const barW = Math.min(24, Math.max(2, slot - 2));
  const y = (v: number) => pad.top + plotH - (v / top) * plotH;
  const labelEvery = Math.max(1, Math.ceil(data.length / 12));

  if (asTable) {
    return (
      <div>
        <div className="row" style={{ justifyContent: 'flex-end', marginBottom: 6 }}>
          <Button variant="ghost" icon={<Table2 />} aria-pressed onClick={() => setAsTable(false)}>{t('chart.showChart')}</Button>
        </div>
        <div style={{ maxHeight: 220, overflow: 'auto' }}>
          <Table id="chart-days">
            <thead>
              <tr>
                <th>{keyLabel ?? t('chart.day')}</th>
                {series.map((s) => (
                  <th key={s.key} className="num">{s.label}</th>
                ))}
                <th className="num">{totalLabel}</th>
              </tr>
            </thead>
            <tbody>
              {data.map((d) => (
                <tr key={d.key}>
                  <td className="mono">{d.label}</td>
                  {series.map((s) => (
                    <td key={s.key} className="num">{fmt.number(d.values[s.key])}</td>
                  ))}
                  <td className="num"><b>{fmt.number(total(d))}</b></td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      </div>
    );
  }

  const hovered = hover !== null ? data[hover] : undefined;
  const describe = (d: (typeof data)[number]) => `${d.label}: ${totalLabel} ${total(d)} (${series.map((s) => `${s.label} ${d.values[s.key]}`).join(', ')})`;
  return (
    <div className="chart" style={{ position: 'relative' }}>
      <div className="row" style={{ justifyContent: 'flex-end', marginBottom: 2 }}>
        <Button variant="ghost" icon={<Table2 />} aria-label={t('chart.showTable')} title={t('chart.showTable')} onClick={() => setAsTable(true)} />
      </div>
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={data.map(describe).join('; ')} onMouseLeave={() => setHover(null)}>
        <g className="grid">
          {ticks.map((tick) => (
            <line key={tick} x1={pad.left} x2={width - pad.right} y1={y(tick)} y2={y(tick)} />
          ))}
        </g>
        <g className="axis">
          {ticks.map((tick) => (
            <text key={tick} x={pad.left - 8} y={y(tick) + 3} textAnchor="end">{fmt.compact(tick)}</text>
          ))}
          {data.map((d, i) =>
            i % labelEvery === 0 || i === data.length - 1 ? (
              <text key={d.key} x={pad.left + slot * i + slot / 2} y={height - 6} textAnchor="middle">{d.label}</text>
            ) : null,
          )}
        </g>
        {data.map((d, i) => {
          const x = pad.left + slot * i + (slot - barW) / 2;
          const visible = series.filter((s) => d.values[s.key] > 0);
          let base = 0;
          return (
            <g key={d.key} onMouseEnter={() => setHover(i)} className={`bar ${hover !== null && hover !== i ? 'dim' : ''}`}>
              {/* hit target larger than the mark */}
              <rect x={pad.left + slot * i} y={pad.top} width={slot} height={plotH} fill="transparent" />
              {visible.map((s, j) => {
                const y0 = y(base);
                base += d.values[s.key];
                const y1 = y(base);
                const isTop = j === visible.length - 1;
                // 1px seam between stacked segments (kept off tiny segments)
                const h = Math.max(0, y0 - y1 - (j > 0 && y0 - y1 > 2 ? 1 : 0));
                return <path key={s.key} d={isTop ? roundedTop(x, y0 - h, barW, h, Math.min(4, barW / 2)) : `M${x},${y0}V${y0 - h}H${x + barW}V${y0}Z`} fill={s.color} />;
              })}
            </g>
          );
        })}
      </svg>
      {hovered && hover !== null && (
        <div
          className="tooltip"
          style={{
            ...(hover > data.length / 2
              ? { right: `calc(${100 - ((pad.left + slot * hover + slot / 2) / width) * 100}% + 8px)` }
              : { left: `calc(${((pad.left + slot * hover + slot / 2) / width) * 100}% + 8px)` }),
            top: 24,
          }}
        >
          <div className="mono">{hovered.label}</div>
          <div>
            {totalLabel}: <b>{fmt.number(total(hovered))}</b>
          </div>
          {[...series].reverse().map((s) => (
            <div key={s.key} className="tip-row">
              <span className="pip" style={{ background: s.color }} aria-hidden />
              {s.label}: <b>{fmt.number(hovered.values[s.key])}</b>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function roundedTop(x: number, y: number, w: number, h: number, r: number): string {
  if (h <= r) return `M${x},${y + h}V${y}H${x + w}V${y + h}Z`;
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

function niceTicks(max: number): number[] {
  const rough = max / 4;
  const pow = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= rough) ?? pow * 10;
  const out: number[] = [];
  for (let v = 0; v <= max + step * 0.001; v += step) out.push(v);
  if (out[out.length - 1]! < max) out.push(out[out.length - 1]! + step);
  return out;
}

/** Horizontal bar list: one series, value at the tip, label in text ink. */
export function BarList({ items, color, empty }: { items: Array<{ key: string; label: React.ReactNode; value: number; title?: string }>; color: string; empty: string }) {
  const { fmt } = useI18n();
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <div className="hbars muted small">{empty}</div>;
  return (
    <div className="hbars">
      {items.map((item) => (
        <div key={item.key} className="hbar" title={item.title ?? `${item.value}`}>
          <span className="label ellipsis mono">{item.label}</span>
          <span className="track">
            <span className="fill" style={{ width: `${(item.value / max) * 100}%`, background: color }} />
          </span>
          <span className="val">{fmt.compact(item.value)}</span>
        </div>
      ))}
    </div>
  );
}
