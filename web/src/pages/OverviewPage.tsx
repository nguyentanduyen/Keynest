import { Ban, FolderKanban, KeyRound, ShieldCheck, TriangleAlert, Zap } from 'lucide-react';
import { useState, type CSSProperties, type ReactNode } from 'react';
import { BarList, StackedColumnChart } from '../components/charts';
import { Topbar } from '../components/Shell';
import { Segmented, Spinner } from '../components/ui';
import type { StackSeries } from '../components/charts';
import { useI18n } from '../i18n';
import { api, errorMessage } from '../lib/api';
import { useApp, useLoad } from '../lib/app';
import { groupProjects } from '../lib/projects';
import type { Stats } from '../lib/types';

type Series = 'all' | 'success' | 'denied' | 'error';
type Outcome = Exclude<Series, 'all'>;
const OUTCOMES: Outcome[] = ['success', 'denied', 'error'];
const SERIES_COLOR: Record<Series, string> = {
  all: 'var(--blue)',
  success: 'var(--green)',
  denied: 'var(--amber)',
  error: 'var(--red)',
};
/** One hue per breakdown panel, so the three bar lists read apart at a glance. */
const PANEL_COLOR = {
  connections: 'var(--blue)',
  agents: 'var(--violet)',
  projects: 'var(--teal)',
};
/** "09:00" in the viewer's clock. */
const hourLabel = (ts: number) => `${String(new Date(ts).getHours()).padStart(2, '0')}:00`;
const tone = (color: string) => ({ '--tone': color }) as CSSProperties;

export function OverviewPage() {
  const { t, fmt } = useI18n();
  const { projects, refreshProjects } = useApp();
  const [days, setDays] = useState('30');
  const today = days === 'today';
  const [projectId, setProjectId] = useState('');
  const [shown, setShown] = useState<Outcome[]>(OUTCOMES);
  const { data, error, reload } = useLoad(
    // "Today" starts at the viewer's local midnight, which only the browser knows.
    () => api.get<Stats>(`/stats?${today ? `since=${new Date().setHours(0, 0, 0, 0)}` : `days=${days}`}${projectId ? `&projectId=${projectId}` : ''}`),
    [days, projectId],
  );

  const seriesLabel: Record<Series, string> = {
    all: t('dash.requests'),
    success: t('dash.allowed'),
    denied: t('dash.denied'),
    error: t('dash.errors'),
  };
  const total = data ? data.totals.success + data.totals.denied + data.totals.error : 0;
  const last24 = data ? data.last24h.success + data.last24h.denied + data.last24h.error : 0;

  return (
    <>
      <Topbar
        title={t('nav.overview')}
        sub={
          data
            ? `${data.perHour ? `${t('dash.today')}, ${fmt.date(data.range.from)}` : `${fmt.date(data.range.from)} – ${fmt.date(data.range.to)}`} · ${t('dash.requestsN', { n: total })}`
            : undefined
        }
        onRefresh={() => Promise.all([reload(), refreshProjects()])}
      />
      <div className="scroll">
        <div className="dash">
          <div className="dash-bar">
            <Segmented
              label={t('dash.range')}
              value={days}
              onChange={setDays}
              options={[
                { value: 'today', label: t('dash.today') },
                { value: '7', label: t('dash.days', { n: 7 }) },
                { value: '30', label: t('dash.days', { n: 30 }) },
                { value: '90', label: t('dash.days', { n: 90 }) },
                { value: '365', label: t('dash.days', { n: 365 }) },
              ]}
            />
            <select className="select" style={{ width: 200 }} value={projectId} onChange={(e) => setProjectId(e.target.value)} aria-label={t('nav.projects')}>
              <option value="">{t('dash.allProjects')}</option>
              {groupProjects(projects).map((g) =>
                g.name ? (
                  <optgroup key={`g:${g.name}`} label={g.name}>
                    {g.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                  </optgroup>
                ) : (
                  g.projects.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)
                ),
              )}
            </select>
          </div>

          {error ? <div className="callout bad" style={{ margin: 16 }}>{errorMessage(error)}</div> : null}
          {!data ? (
            <div className="empty"><Spinner /></div>
          ) : (
            <>
              <div className="kpis">
                <Kpi tone="var(--teal)" icon={<FolderKanban />} label={t('nav.projects')} value={fmt.number(data.inventory?.projects ?? 0)} note={t('dash.connectionsN', { n: data.inventory?.connections ?? 0 })} />
                <Kpi tone="var(--violet)" icon={<KeyRound />} label={t('nav.secrets')} value={fmt.number(data.inventory?.secrets ?? 0)} note={t('dash.encrypted')} />
                <Kpi tone="var(--pink)" icon={<ShieldCheck />} label={t('dash.activeTokens')} value={fmt.number(data.inventory?.tokens ?? 0)} note={t('dash.agentsN', { n: data.byAgent.length })} />
                <Kpi tone={SERIES_COLOR.all} icon={<Zap />} label={t('dash.requests')} value={fmt.compact(total)} note={t('dash.last24', { n: fmt.number(last24) })} />
                <Kpi tone={SERIES_COLOR.denied} icon={<Ban />} label={t('dash.denied')} value={fmt.compact(data.totals.denied)} note={t('dash.last24', { n: fmt.number(data.last24h.denied) })} strong={data.totals.denied > 0} />
                <Kpi tone={SERIES_COLOR.error} icon={<TriangleAlert />} label={t('dash.errors')} value={fmt.compact(data.totals.error)} note={t('dash.last24', { n: fmt.number(data.last24h.error) })} strong={data.totals.error > 0} />
              </div>

              <div className="panel-head">
                <span className="caps pip-head" style={tone(SERIES_COLOR.all)}>{data.perHour ? t('dash.activityPerHour') : t('dash.activityPerDay')}</span>
                <span className="desc grow">{t('dash.activityDesc')}</span>
                <div className="segmented" role="group" aria-label={t('dash.series')}>
                  {OUTCOMES.map((o) => {
                    const on = shown.includes(o);
                    return (
                      <button
                        key={o}
                        type="button"
                        aria-pressed={on}
                        // keep at least one series on screen
                        disabled={on && shown.length === 1}
                        onClick={() => setShown(on ? shown.filter((s) => s !== o) : OUTCOMES.filter((s) => s === o || shown.includes(s)))}
                      >
                        <span className="pip" style={{ background: SERIES_COLOR[o] }} aria-hidden />
                        {seriesLabel[o]}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="chart-wrap">
                <StackedColumnChart
                  totalLabel={seriesLabel.all}
                  series={shown.map((o): StackSeries<Outcome> => ({ key: o, label: seriesLabel[o], color: SERIES_COLOR[o] }))}
                  keyLabel={data.perHour ? t('chart.hour') : undefined}
                  data={
                    data.perHour
                      ? data.perHour.map((h) => ({
                          key: String(h.hour),
                          label: hourLabel(h.hour),
                          values: { success: h.success, denied: h.denied, error: h.error },
                        }))
                      : data.perDay.map((d) => ({
                          key: d.day,
                          label: fmt.date(d.day),
                          values: { success: d.success, denied: d.denied, error: d.error },
                        }))
                  }
                />
              </div>

              <div className="cols-2">
                <section>
                  <div className="panel-head">
                    <span className="caps pip-head" style={tone(PANEL_COLOR.connections)}>{t('nav.connections')}</span>
                    <span className="desc">{t('dash.byCalls')}</span>
                  </div>
                  <BarList
                    color={PANEL_COLOR.connections}
                    empty={t('dash.noTraffic')}
                    items={data.byConnection.slice(0, 8).map((c) => ({
                      key: `${c.projectId}:${c.slug}`,
                      label: projectId ? c.slug : `${c.project ?? '?'}/${c.slug}`,
                      value: c.calls,
                      title: t('dash.connTooltip', { calls: c.calls, denied: c.denied, errors: c.errors }),
                    }))}
                  />
                </section>
                <section>
                  <div className="panel-head">
                    <span className="caps pip-head" style={tone(PANEL_COLOR.agents)}>{t('dash.agents')}</span>
                    <span className="desc">{t('dash.byCalls')}</span>
                  </div>
                  <BarList color={PANEL_COLOR.agents} empty={t('dash.noTraffic')} items={data.byAgent.map((a) => ({ key: a.name, label: a.name, value: a.calls }))} />
                </section>
              </div>
              {!projectId && (
                <section style={{ borderTop: '1px solid var(--seam)' }}>
                  <div className="panel-head">
                    <span className="caps pip-head" style={tone(PANEL_COLOR.projects)}>{t('nav.projects')}</span>
                    <span className="desc">{t('dash.byCalls')}</span>
                  </div>
                  <BarList color={PANEL_COLOR.projects} empty={t('dash.noTraffic')} items={data.byProject.map((p) => ({ key: p.id, label: p.slug, value: p.calls }))} />
                </section>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}

function Kpi({ label, value, note, icon, tone: color, strong }: { label: string; value: string; note?: string; icon: ReactNode; tone: string; strong?: boolean }) {
  return (
    <div className="kpi" style={tone(color)}>
      <div className="label row">
        <span className="kpi-icon" aria-hidden>{icon}</span>
        {label}
      </div>
      <div className={strong ? 'value toned' : 'value'}>{value}</div>
      {note && <div className="note">{note}</div>}
    </div>
  );
}
